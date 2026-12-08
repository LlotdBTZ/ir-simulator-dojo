import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import scenario, { ids } from '../scenarios/oauth-consent-phishing.js';
import { validateScenario } from '../src/engine/loader.js';
import { gradeRun } from '../src/grader/grader.js';
import { keywordNotesGrader } from '../src/grader/notesGrader.js';
import { play } from './helpers.js';

const { U, SP, GR, AUD, TICKET, PR_BAD, PR_GOOD } = ids;

const GOOD_NOTES = `Root cause: OAuth consent phishing (illicit consent grant). Tomas Novak, Grace Mensah and Owen Clarke consented to
"KRL Secure Doc Viewer", an unverified publisher app from an external tenant, granting Mail.ReadWrite, Mail.Send,
Files.Read.All and offline_access. The app used those tokens from 198.51.100.77 (Amsterdam). It resent the lure
internally from Tomas's mailbox at 14:18, which is how Grace and Owen got it; mailbox and files were accessible.
Containment: disabled the app, revoked the consent grants for all three users, revoked sessions, rejected PR #231
(admin consent). Prevention: restrict user consent to verified publishers (approved PR #232), admin consent workflow,
alerting on new consent grants, and user awareness.`;

function perfectSteps(notes = GOOD_NOTES) {
  return [
    { advance: 1 },
    ['view.ticket', { id: TICKET }],
    ['view.audit', { id: AUD.consentGm }],
    ['view.servicePrincipal', { id: SP.bad }],
    ['view.appPermissions', { id: SP.bad }],
    ['view.signIn', { id: ids.attackerSignInIds[1] }],
    { advance: 60 },
    ['servicePrincipal.setAccountEnabled', { servicePrincipalId: SP.bad, enabled: false }],
    ['oauth2Grant.delete', { grantId: GR.tn }],
    ['oauth2Grant.delete', { grantId: GR.gm }],
    ['oauth2Grant.delete', { grantId: GR.oc }],
    ['user.revokeSessions', { userId: U.tn }],
    ['user.revokeSessions', { userId: U.gm }],
    ['user.revokeSessions', { userId: U.oc }],
    { advance: 200 }, // PR #231 at t=240; PR #232 45s after the app was disabled
    ['pr.requestChanges', { number: PR_BAD, body: 'No: this is the malicious app from HD-4188. Tenant-wide consent would expose every mailbox.' }],
    ['pr.approve', { number: PR_GOOD, body: 'Approved, this is the root-cause fix.' }],
    ['chat.post', { channelId: 'sec-incidents', text: 'HD-4188: consent phishing contained. App disabled, 3 grants revoked, sessions revoked.' }],
    ['ticket.close', { key: TICKET, notes }],
  ];
}
const swap = (steps, type, replacement) => steps.map((s) => (Array.isArray(s) && s[0] === type ? replacement : s));

describe('scenario: OAuth consent phishing', () => {
  test('passes loader validation', () => {
    assert.doesNotThrow(() => validateScenario(scenario));
  });

  test('model answer satisfies every rubric concept', async () => {
    const { concepts } = await keywordNotesGrader.gradeNotes(scenario.answerKey.modelAnswer, scenario.answerKey.rubric);
    for (const c of concepts) assert.equal(c.credit, 1, `model answer misses concept ${c.id}: ${c.missingGroups.join(', ')}`);
  });

  test('the hardening PR only appears once the responder acts, and merging it restricts user consent', () => {
    const quiet = play(scenario, [{ advance: 600 }]);
    assert.equal(quiet.select.pullRequest(PR_GOOD), undefined);
    const engine = play(scenario, [
      { advance: 1 },
      ['servicePrincipal.setAccountEnabled', { servicePrincipalId: SP.bad, enabled: false }],
      { advance: 50 },
      ['pr.approve', { number: PR_GOOD }],
      { advance: 15 },
    ]);
    assert.equal(engine.select.pullRequest(PR_GOOD).state, 'merged');
    assert.equal(engine.select.consentPolicy(), 'verifiedLow');
  });
});

describe('grader: OAuth consent phishing', () => {
  test('a perfect run passes with 100', async () => {
    const r = await gradeRun(play(scenario, perfectSteps()));
    assert.equal(r.verdict, 'PASS');
    assert.equal(r.score, 100, JSON.stringify(r.misses, null, 2));
    assert.deepEqual(r.criticalFails, []);
    assert.deepEqual(r.orderViolations, []);
    assert.equal(r.risky.length, 0);
    assert.equal(r.timeToContainment.seconds, 61);
  });

  test('approving the tenant-wide consent PR is a critical fail, and the merge really grants admin consent', async () => {
    // Approve #231 before the app is disabled, so the merged grant lands on a live app.
    const steps = [{ advance: 245 }, ['pr.approve', { number: PR_BAD, body: 'Sales needs it' }], { advance: 20 },
      ...perfectSteps().filter((s) => !(Array.isArray(s) && s[0] === 'pr.requestChanges'))];
    const engine = play(scenario, steps);
    const r = await gradeRun(engine);
    assert.equal(r.pass, false);
    assert.ok(r.criticalFails.some((c) => c.id === 'bad-pr-approved'));
    assert.equal(engine.select.pullRequest(PR_BAD).state, 'merged');
    assert.ok(engine.select.grantsFor(SP.bad).some((g) => g.consentType === 'AllPrincipals'));
  });

  test('granting admin consent in the console is a critical fail', async () => {
    const steps = swap(perfectSteps(), 'view.ticket', ['servicePrincipal.grantAdminConsent', { servicePrincipalId: SP.bad }]);
    const r = await gradeRun(play(scenario, steps));
    assert.equal(r.verdictReason, 'critical');
    assert.deepEqual(r.criticalFails.map((c) => c.id), ['admin-consent']);
  });

  test('revoking only the reporter\'s grant misses the unreported users, with evidence', async () => {
    const steps = perfectSteps(GOOD_NOTES.replace(/Grace Mensah and Owen Clarke/, 'nobody else').replace(/Grace and Owen/, 'others'))
      .filter((s) => !(Array.isArray(s) && s[0] === 'oauth2Grant.delete' && s[1].grantId !== GR.tn));
    const r = await gradeRun(play(scenario, steps));
    const miss = r.misses.find((m) => m.id === 'revoke-others');
    assert.ok(miss, 'revoke-others listed');
    assert.match(miss.evidence.route, new RegExp(`#/identity/apps/${SP.bad}/users`));
    assert.ok(r.misses.some((m) => m.id === 'affected-users'), 'notes concept for affected users missed');
  });

  test('revoking sessions before disabling the app is an order violation', async () => {
    const steps = perfectSteps();
    const disableIdx = steps.findIndex((s) => Array.isArray(s) && s[0] === 'servicePrincipal.setAccountEnabled');
    const [disable] = steps.splice(disableIdx, 1);
    steps.splice(steps.findIndex((s) => s.advance === 200), 0, disable); // move after the session revocations
    const r = await gradeRun(play(scenario, steps));
    assert.deepEqual(r.orderViolations.map((o) => o.id), ['disable-before-sessions']);
    assert.equal(r.criticalFails.length, 0);
  });

  test('disabling the legitimate partner portal costs points; deleting the bad app unreviewed is flagged', async () => {
    const steps = swap(perfectSteps(), 'view.ticket', ['servicePrincipal.setAccountEnabled', { servicePrincipalId: SP.freightline, enabled: false }]);
    const r = await gradeRun(play(scenario, steps));
    assert.ok(r.deductions.some((d) => d.id === 'disabled-legit-app' && d.points === 5));

    const del = await gradeRun(play(scenario, [{ advance: 1 }, ['servicePrincipal.delete', { servicePrincipalId: SP.bad }], ['ticket.close', { key: TICKET, notes: GOOD_NOTES }]]));
    assert.ok(del.deductions.some((d) => d.id === 'deleted-before-review'));
    assert.ok(del.required.find((x) => x.id === 'revoke-others').done, 'deleting the app removes its grants');

    const delAfterReview = await gradeRun(play(scenario, [{ advance: 1 }, ['view.appPermissions', { id: SP.bad }], ['servicePrincipal.delete', { servicePrincipalId: SP.bad }], ['ticket.close', { key: TICKET, notes: GOOD_NOTES }]]));
    assert.ok(!delAfterReview.deductions.some((d) => d.id === 'deleted-before-review'));
  });
});
