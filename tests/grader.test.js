import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import scenario, { ids } from '../scenarios/mfa-fatigue.js';
import { validateScenario } from '../src/engine/loader.js';
import { gradeRun } from '../src/grader/grader.js';
import { keywordNotesGrader, termRegex, normalize } from '../src/grader/notesGrader.js';
import { play } from './helpers.js';

const { U, G, CA, M, AUD, TICKET, PR_NUMBER } = ids;
const MO = U.mo;

const GOOD_NOTES = `Root cause: MFA fatigue (push bombing). The attacker already had the password and sent 15 push prompts
from 203.0.113.47 (Bucharest, Romania) starting 01:58; one was approved at 03:09. At 03:14 the attacker registered a
new authenticator (Pixel 7) for persistence, then signed in from 198.51.100.23 in Singapore at 03:31: impossible travel.
Scope: mailbox (Exchange Online) and the Finance SharePoint site were accessed.
Containment: revoked all sessions, reset the password with forced change, removed the attacker's authenticator
(rogue method), rejected PR #214 which would have added her to the MFA exclusion group. Re-enabled afterwards.
Recommendations: enforce number matching, move the sign-in risk policy CA004 out of report-only (risk-based CA),
and user awareness training on reporting unexpected MFA prompts.`;

// Investigation, containment in the right order, PR rejected with an explanation, status update, notes.
function perfectSteps(notes = GOOD_NOTES) {
  return [
    { advance: 1 },
    ['view.ticket', { id: TICKET }],
    ['view.signIn', { id: ids.approvedSignIn }],
    ['view.signIn', { id: ids.singaporeSignIn }],
    ['view.audit', { id: AUD.registered }],
    { advance: 60 },
    ['user.revokeSessions', { userId: MO }],
    ['user.resetPassword', { userId: MO, forceChangePasswordNextSignIn: true }],
    ['authMethod.delete', { userId: MO, methodId: M.rogue }],
    { advance: 200 }, // PR #214 arrives at t=250
    ['pr.requestChanges', { number: PR_NUMBER, body: 'Rejecting: confirmed compromise. Excluding her from MFA would give the attacker password-only access, and there is no CAB reference.' }],
    ['chat.post', { channelId: 'sec-incidents', text: 'HD-4127 confirmed account compromise (MFA fatigue). Sessions revoked, password reset, rogue authenticator removed.' }],
    ['user.setAccountEnabled', { userId: MO, enabled: true }],
    ['ticket.close', { key: TICKET, notes }],
  ];
}

describe('scenario: MFA fatigue', () => {
  test('passes loader validation', () => {
    assert.doesNotThrow(() => validateScenario(scenario));
  });

  test('model answer satisfies every rubric concept', async () => {
    const { concepts } = await keywordNotesGrader.gradeNotes(scenario.answerKey.modelAnswer, scenario.answerKey.rubric);
    for (const c of concepts) assert.equal(c.credit, 1, `model answer misses concept ${c.id}: ${c.missingGroups.join(', ')}`);
  });
});

describe('grader', () => {
  test('a perfect run passes with a high score and no risky actions', async () => {
    const engine = play(scenario, perfectSteps());
    const r = await gradeRun(engine);
    assert.equal(r.pass, true);
    assert.equal(r.verdict, 'PASS');
    assert.equal(r.score, 100, JSON.stringify(r.misses, null, 2));
    assert.deepEqual(r.criticalFails, []);
    assert.deepEqual(r.orderViolations, []);
    assert.ok(r.required.every((x) => x.done));
    assert.equal(r.risky.length, 0);
    assert.ok(r.strengths.some((s) => s.startsWith('Correct order of operations')));
    assert.ok(r.modelAnswer.length > 200);
  });

  test('approving the bad PR is a critical fail, even with otherwise perfect work', async () => {
    const steps = perfectSteps().map((s) =>
      Array.isArray(s) && s[0] === 'pr.requestChanges' ? ['pr.approve', { number: PR_NUMBER, body: 'LGTM, temporary' }] : s);
    const engine = play(scenario, steps);
    const r = await gradeRun(engine);
    assert.equal(r.pass, false);
    assert.equal(r.verdictReason, 'critical');
    assert.ok(r.criticalFails.some((c) => c.id === 'pr-approved'));
    assert.ok(r.risky.some((x) => x.critical && x.label.includes(`#${PR_NUMBER}`)));
    assert.ok(r.misses.some((m) => m.id === 'reject-pr'));
  });

  test('the teammate merges an approved PR, which really adds the victim to the exclusion group', () => {
    const engine = play(scenario, [{ advance: 260 }, ['pr.approve', { number: PR_NUMBER }], { advance: 30 }]);
    assert.equal(engine.select.pullRequest(PR_NUMBER).state, 'merged');
    assert.ok(engine.select.group(G.excl).members.includes(MO));
  });

  test('wrong order is flagged: re-enabling before revoking sessions', async () => {
    const engine = play(scenario, [
      { advance: 1 },
      ['view.signIn', { id: ids.approvedSignIn }],
      ['view.audit', { id: AUD.registered }],
      ['authMethod.delete', { userId: MO, methodId: M.rogue }],
      ['user.resetPassword', { userId: MO, forceChangePasswordNextSignIn: true }],
      ['user.setAccountEnabled', { userId: MO, enabled: true }], // too early
      ['user.revokeSessions', { userId: MO }],
      ['ticket.close', { key: TICKET, notes: GOOD_NOTES }],
    ]);
    const r = await gradeRun(engine);
    assert.deepEqual(r.orderViolations.map((o) => o.id), ['revoke-before-enable']);
    assert.ok(r.misses.some((m) => m.kind === 'order' && m.id === 'revoke-before-enable'));
    assert.equal(r.criticalFails.length, 0, 'rogue method was removed first, so no critical');
    assert.ok(r.breakdown.actions.penalties >= 10);
  });

  test('restoring access while the rogue method is still registered is a critical fail', async () => {
    const engine = play(scenario, [
      { advance: 1 },
      ['user.revokeSessions', { userId: MO }],
      ['user.resetPassword', { userId: MO, forceChangePasswordNextSignIn: true }],
      ['user.setAccountEnabled', { userId: MO, enabled: true }],
      ['authMethod.delete', { userId: MO, methodId: M.rogue }],
      ['ticket.close', { key: TICKET, notes: GOOD_NOTES }],
    ]);
    const r = await gradeRun(engine);
    assert.equal(r.pass, false);
    assert.deepEqual(r.criticalFails.map((c) => c.id), ['enable-with-rogue']);
  });

  test('adding the victim to the MFA exclusion (group or policy) is a critical fail', async () => {
    for (const step of [
      ['group.addMember', { groupId: G.excl, userId: MO }],
      ['ca.addExclusion', { policyId: CA.mfaAll, userId: MO }],
    ]) {
      const r = await gradeRun(play(scenario, [{ advance: 1 }, step, ['ticket.close', { key: TICKET, notes: GOOD_NOTES }]]));
      assert.ok(r.criticalFails.some((c) => c.id === 'exclusion-group'), step[0]);
      assert.equal(r.pass, false);
    }
  });

  test('missing notes concepts are listed with hints and evidence links', async () => {
    const thin = 'MFA fatigue attack from 203.0.113.47 in Bucharest. Revoked sessions, reset password, removed the rogue method.';
    const engine = play(scenario, perfectSteps(thin));
    const r = await gradeRun(engine);
    const missed = r.notes.concepts.filter((c) => !c.matched).map((c) => c.id);
    assert.deepEqual(missed.sort(), ['prevention', 'scope', 'timeline']);
    const notesMisses = r.misses.filter((m) => m.kind === 'notes');
    assert.equal(notesMisses.length, 3);
    for (const m of notesMisses) {
      assert.ok(m.detail.length > 10);
      assert.match(m.evidence.route, /^#\//);
    }
    assert.ok(r.notes.concepts.find((c) => c.id === 'root-cause').matched);
    assert.ok(r.notes.concepts.find((c) => c.id === 'containment').matched, 'three containment steps named');
    assert.ok(r.score < 100);
  });

  test('time to containment runs from ticket open to sessions revoked', async () => {
    const r = await gradeRun(play(scenario, perfectSteps()));
    assert.equal(r.timeToContainment.seconds, 61);
    assert.ok(r.timeToContainment.dwellSeconds > 4 * 3600, 'dwell is measured from the 03:09 approval');
    const none = await gradeRun(play(scenario, [{ advance: 1 }, ['ticket.close', { key: TICKET, notes: 'x' }]]));
    assert.equal(none.timeToContainment, null);
    assert.equal(none.pass, false);
    assert.equal(none.verdictReason, 'below-threshold');
  });

  test('doing nothing but writing perfect notes still fails on actions', async () => {
    const r = await gradeRun(play(scenario, [{ advance: 1 }, ['ticket.close', { key: TICKET, notes: GOOD_NOTES }]]));
    assert.equal(r.breakdown.actions.score, 0);
    assert.equal(r.breakdown.notes.score, 40);
    assert.equal(r.pass, false);
  });
});

describe('keyword notes grader', () => {
  test('normalizes hyphens and quotes; wildcards and word boundaries work', () => {
    assert.equal(normalize('Push-bombing — “MFA”'), 'push bombing "mfa"');
    assert.ok(termRegex('push bomb*').test(normalize('Classic push-bombing attack')));
    assert.ok(termRegex('revok*').test('we revoked all sessions'));
    assert.ok(!termRegex('mail').test('the mailbox'));
    assert.ok(termRegex('203.0.113.47').test('from 203.0.113.47, then'));
    assert.ok(!termRegex('203.0.113.47').test('203.0.113.470'));
  });

  test('implements the swappable async interface', async () => {
    const fake = { id: 'fake-ai', gradeNotes: async (_n, rubric) => ({ concepts: rubric.map((c) => ({ id: c.id, credit: 1, matchedGroups: [], missingGroups: [] })) }) };
    const engine = play(scenario, [{ advance: 1 }, ['ticket.close', { key: TICKET, notes: '' }]]);
    const r = await gradeRun(engine, { notesGrader: fake });
    assert.equal(r.grader.notes, 'fake-ai');
    assert.equal(r.breakdown.notes.score, 40);
  });
});
