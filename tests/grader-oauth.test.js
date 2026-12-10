import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import scenario, { ids } from '../scenarios/oauth-consent-phishing.js';
import { validateScenario } from '../src/engine/loader.js';
import { gradeRun } from '../src/grader/grader.js';
import { play, flagSteps, beforeClose } from './helpers.js';

const { U, SP, GR, TICKET, PR_BAD, PR_GOOD } = ids;
const NOTES = 'Consent phishing; three users; contained.';

function perfectSteps() {
  return [
    { advance: 61 },
    ['view.appPermissions', { id: SP.bad }],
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
    ...flagSteps(scenario),
    ['ticket.close', { key: TICKET, notes: NOTES }],
  ];
}
const swap = (steps, type, replacement) => steps.map((s) => (Array.isArray(s) && s[0] === type ? replacement : s));

describe('scenario: OAuth consent phishing', () => {
  test('passes loader validation (every planted-error target exists)', () => {
    assert.doesNotThrow(() => validateScenario(scenario));
    assert.equal(scenario.answerKey.findings.length, 9);
  });

  test('the hardening PR only appears once the responder acts, and merging it restricts user consent', () => {
    assert.equal(play(scenario, [{ advance: 600 }]).select.pullRequest(PR_GOOD), undefined);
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
  test('a perfect run catches every planted error and scores 100', () => {
    const r = gradeRun(play(scenario, perfectSteps()));
    assert.equal(r.verdict, 'PASS');
    assert.equal(r.score, 100, JSON.stringify(r.misses, null, 2));
    assert.equal(r.findings.caught, 9);
    assert.deepEqual(r.criticalFails, []);
    assert.equal(r.risky.length, 0);
    assert.equal(r.timeToContainment.seconds, 61);
  });

  test('approving the tenant-wide consent PR is a critical fail, and the merge really grants admin consent', () => {
    const steps = [{ advance: 245 }, ['pr.approve', { number: PR_BAD, body: 'Sales needs it' }], { advance: 20 },
      ...perfectSteps().filter((s) => !(Array.isArray(s) && s[0] === 'pr.requestChanges'))];
    const engine = play(scenario, steps);
    const r = gradeRun(engine);
    assert.ok(r.criticalFails.some((c) => c.id === 'bad-pr-approved'));
    assert.ok(engine.select.grantsFor(SP.bad).some((g) => g.consentType === 'AllPrincipals'));
  });

  test('granting admin consent in the console is a critical fail', () => {
    const steps = [{ advance: 1 }, ['servicePrincipal.grantAdminConsent', { servicePrincipalId: SP.bad }], { advance: 60 }, ...perfectSteps().slice(1)];
    const r = gradeRun(play(scenario, steps));
    assert.deepEqual(r.criticalFails.map((c) => c.id), ['admin-consent']);
  });

  test('missing the unreported users costs both the actions and the planted errors', () => {
    let steps = perfectSteps().filter((s) => !(Array.isArray(s) && ((s[0] === 'oauth2Grant.delete' && s[1].grantId !== GR.tn) || s[0] === 'finding.flag')));
    steps = beforeClose(steps, flagSteps(scenario, { skip: ['consent-grace', 'consent-owen'] }));
    const r = gradeRun(play(scenario, steps));
    assert.ok(r.misses.some((m) => m.id === 'revoke-others'));
    assert.deepEqual(r.misses.filter((m) => m.kind === 'finding').map((m) => m.id).sort(), ['consent-grace', 'consent-owen']);
    assert.match(r.misses.find((m) => m.id === 'consent-grace').evidence.route, /#\/identity\/audit\//);
  });

  test('revoking sessions before disabling the app is an order violation', () => {
    const steps = perfectSteps();
    const [disable] = steps.splice(steps.findIndex((s) => Array.isArray(s) && s[0] === 'servicePrincipal.setAccountEnabled'), 1);
    steps.splice(steps.findIndex((s) => s.advance === 200), 0, disable);
    const r = gradeRun(play(scenario, steps));
    assert.deepEqual(r.orderViolations.map((o) => o.id), ['disable-before-sessions']);
  });

  test('flagging the legitimate partner app is a decoy; disabling it costs action points', () => {
    const decoy = gradeRun(play(scenario, beforeClose(perfectSteps(), [['finding.flag', { kind: 'servicePrincipal', id: SP.freightline }]])));
    assert.ok(decoy.findings.falsePositives.some((f) => f.decoyId === 'freightline-app'));
    assert.equal(decoy.score, 97);

    const disabled = gradeRun(play(scenario, swap(perfectSteps(), 'view.appPermissions', ['servicePrincipal.setAccountEnabled', { servicePrincipalId: SP.freightline, enabled: false }])));
    assert.ok(disabled.deductions.some((d) => d.id === 'disabled-legit-app'));
  });

  test('deleting the app before reviewing its permissions is flagged; after review it is not', () => {
    const del = gradeRun(play(scenario, [{ advance: 1 }, ['servicePrincipal.delete', { servicePrincipalId: SP.bad }], ['ticket.close', { key: TICKET, notes: NOTES }]]));
    assert.ok(del.deductions.some((d) => d.id === 'deleted-before-review'));
    assert.ok(del.required.find((x) => x.id === 'revoke-others').done, 'deleting the app removes its grants');
    const after = gradeRun(play(scenario, [{ advance: 1 }, ['view.appPermissions', { id: SP.bad }], ['servicePrincipal.delete', { servicePrincipalId: SP.bad }], ['ticket.close', { key: TICKET, notes: NOTES }]]));
    assert.ok(!after.deductions.some((d) => d.id === 'deleted-before-review'));
  });
});

test('a complete but slow response (containing after both attacker retries) loses 10 points and still passes', () => {
  const r = gradeRun(play(scenario, [{ advance: 721 }, ...perfectSteps().slice(1)]));
  assert.equal(r.deductions.filter((d) => d.id.startsWith('attacker-access:')).length, 2);
  assert.equal(r.verdict, 'PASS');
  assert.equal(r.score, 90);
});
