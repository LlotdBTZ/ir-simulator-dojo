import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import scenario, { ids } from '../scenarios/mfa-fatigue.js';
import { validateScenario } from '../src/engine/loader.js';
import { gradeRun } from '../src/grader/grader.js';
import { flagsAtClose } from '../src/grader/findings.js';
import { play, flagSteps, beforeClose } from './helpers.js';

const { U, G, CA, M, AUD, TICKET, PR_NUMBER } = ids;
const MO = U.mo;
const NOTES = 'MFA fatigue from 203.0.113.47; contained.';

// Containment in the right order, PR rejected with an explanation, status update, every planted error flagged.
function perfectSteps() {
  return [
    { advance: 61 },
    ['user.revokeSessions', { userId: MO }],
    ['user.resetPassword', { userId: MO, forceChangePasswordNextSignIn: true }],
    ['authMethod.delete', { userId: MO, methodId: M.rogue }],
    { advance: 200 }, // PR #214 arrives at t=250
    ['pr.requestChanges', { number: PR_NUMBER, body: 'Rejecting: confirmed compromise. Excluding her from MFA would give the attacker password-only access, and there is no CAB reference.' }],
    ['chat.post', { channelId: 'sec-incidents', text: 'HD-4127 confirmed account compromise (MFA fatigue). Sessions revoked, password reset, rogue authenticator removed.' }],
    ['user.setAccountEnabled', { userId: MO, enabled: true }],
    ...flagSteps(scenario),
    ['ticket.close', { key: TICKET, notes: NOTES }],
  ];
}

describe('scenario: MFA fatigue', () => {
  test('passes loader validation (every planted-error target exists)', () => {
    assert.doesNotThrow(() => validateScenario(scenario));
    assert.equal(scenario.answerKey.findings.length, 8);
  });
});

describe('grader', () => {
  test('a perfect run catches every planted error and scores 100', () => {
    const r = gradeRun(play(scenario, perfectSteps()));
    assert.equal(r.verdict, 'PASS');
    assert.equal(r.score, 100, JSON.stringify(r.misses, null, 2));
    assert.equal(r.findings.caught, 8);
    assert.deepEqual(r.findings.falsePositives, []);
    assert.deepEqual(r.criticalFails, []);
    assert.ok(r.required.every((x) => x.done));
    assert.ok(r.strengths.some((s) => s.startsWith('Caught:')));
    assert.ok(r.strengths.some((s) => s.startsWith('Correct order of operations')));
    assert.equal(r.notes.text, NOTES);
  });

  test('approving the bad PR is a critical fail, even with otherwise perfect work', () => {
    const steps = perfectSteps().map((s) => (Array.isArray(s) && s[0] === 'pr.requestChanges' ? ['pr.approve', { number: PR_NUMBER, body: 'LGTM' }] : s));
    const r = gradeRun(play(scenario, steps));
    assert.equal(r.pass, false);
    assert.equal(r.verdictReason, 'critical');
    assert.ok(r.criticalFails.some((c) => c.id === 'pr-approved'));
    assert.ok(r.misses.some((m) => m.id === 'reject-pr'));
  });

  test('the teammate merges an approved PR, which really adds the victim to the exclusion group', () => {
    const engine = play(scenario, [{ advance: 260 }, ['pr.approve', { number: PR_NUMBER }], { advance: 30 }]);
    assert.equal(engine.select.pullRequest(PR_NUMBER).state, 'merged');
    assert.ok(engine.select.group(G.excl).members.includes(MO));
  });

  test('wrong order is flagged: re-enabling before revoking sessions', () => {
    const r = gradeRun(play(scenario, [
      { advance: 1 },
      ['authMethod.delete', { userId: MO, methodId: M.rogue }],
      ['user.resetPassword', { userId: MO, forceChangePasswordNextSignIn: true }],
      ['user.setAccountEnabled', { userId: MO, enabled: true }], // too early
      ['user.revokeSessions', { userId: MO }],
      ['ticket.close', { key: TICKET, notes: NOTES }],
    ]));
    assert.deepEqual(r.orderViolations.map((o) => o.id), ['revoke-before-enable']);
    assert.ok(r.misses.some((m) => m.kind === 'order' && m.id === 'revoke-before-enable'));
    assert.equal(r.criticalFails.length, 0, 'rogue method was removed first, so no critical');
  });

  test('restoring access while the rogue method is still registered is a critical fail', () => {
    const r = gradeRun(play(scenario, [
      { advance: 1 },
      ['user.revokeSessions', { userId: MO }],
      ['user.resetPassword', { userId: MO, forceChangePasswordNextSignIn: true }],
      ['user.setAccountEnabled', { userId: MO, enabled: true }],
      ['authMethod.delete', { userId: MO, methodId: M.rogue }],
      ['ticket.close', { key: TICKET, notes: NOTES }],
    ]));
    assert.deepEqual(r.criticalFails.map((c) => c.id), ['enable-with-rogue']);
  });

  test('adding the victim to the MFA exclusion (group or policy) is a critical fail', () => {
    for (const step of [['group.addMember', { groupId: G.excl, userId: MO }], ['ca.addExclusion', { policyId: CA.mfaAll, userId: MO }]]) {
      const r = gradeRun(play(scenario, [{ advance: 1 }, step, ['ticket.close', { key: TICKET, notes: NOTES }]]));
      assert.ok(r.criticalFails.some((c) => c.id === 'exclusion-group'), step[0]);
    }
  });

  test('missed planted errors are listed with evidence links and cost their points', () => {
    const steps = perfectSteps().filter((s) => !(Array.isArray(s) && s[0] === 'finding.flag'));
    const r = gradeRun(play(scenario, beforeClose(steps, flagSteps(scenario, { skip: ['risk-policy-report-only', 'bad-suggestion'] }))));
    assert.equal(r.findings.caught, 6);
    const missed = r.misses.filter((m) => m.kind === 'finding').map((m) => m.id).sort();
    assert.deepEqual(missed, ['bad-suggestion', 'risk-policy-report-only']);
    for (const m of r.misses.filter((x) => x.kind === 'finding')) assert.match(m.evidence.route, /^#\//);
    assert.equal(r.score, 90);
  });

  test('any target of a planted error catches it (e.g. any one of the 15 denied pushes)', () => {
    const lastPush = scenario.answerKey.findings.find((f) => f.id === 'push-bombing').targets.at(-1).split(':')[1];
    const r = gradeRun(play(scenario, [{ advance: 1 }, ['finding.flag', { kind: 'signIn', id: lastPush }], ['ticket.close', { key: TICKET, notes: NOTES }]]));
    assert.ok(r.findings.findings.find((f) => f.id === 'push-bombing').caught);
  });

  test('false positives cost 1 point; flagging a decoy costs more', () => {
    const someUser = `${U.dk}`;
    const fp = gradeRun(play(scenario, beforeClose(perfectSteps(), [['finding.flag', { kind: 'user', id: someUser, label: 'Dev' }]])));
    assert.equal(fp.findings.falsePositives.length, 1);
    assert.equal(fp.score, 99);
    assert.ok(fp.misses.some((m) => m.kind === 'false-positive'));

    const decoy = gradeRun(play(scenario, beforeClose(perfectSteps(), [['finding.flag', { kind: 'audit', id: scenario.answerKey.decoys[0].targets[0].split(':')[1] }]])));
    assert.ok(decoy.findings.falsePositives[0].decoy);
    assert.equal(decoy.score, 97);
  });

  test('unflagging before closing removes the flag', () => {
    const r = gradeRun(play(scenario, [
      { advance: 1 },
      ['finding.flag', { kind: 'caPolicy', id: CA.risk }],
      ['finding.unflag', { kind: 'caPolicy', id: CA.risk }],
      ['ticket.close', { key: TICKET, notes: NOTES }],
    ]));
    assert.equal(r.findings.caught, 0);
    assert.equal(flagsAtClose(play(scenario, [['finding.flag', { kind: 'audit', id: AUD.registered }]]).log).length, 1);
  });

  test('time to containment runs from ticket open to sessions revoked', () => {
    const r = gradeRun(play(scenario, perfectSteps()));
    assert.equal(r.timeToContainment.seconds, 61);
    assert.ok(r.timeToContainment.dwellSeconds > 4 * 3600, 'dwell is measured from the 03:09 approval');
    const none = gradeRun(play(scenario, [{ advance: 1 }, ['ticket.close', { key: TICKET, notes: 'x' }]]));
    assert.equal(none.timeToContainment, null);
    assert.equal(none.verdictReason, 'below-threshold');
  });

  test('catching every error without responding still fails on actions', () => {
    const r = gradeRun(play(scenario, [{ advance: 1 }, ...flagSteps(scenario), ['ticket.close', { key: TICKET, notes: NOTES }]]));
    assert.equal(r.breakdown.actions.score, 0);
    assert.equal(r.breakdown.findings.score, 40);
    assert.equal(r.pass, false);
  });
});

describe('flag reasons', () => {
  test('reasons reach the result for caught errors and false positives, and never change the score', () => {
    const firstPush = scenario.answerKey.findings[0].targets[0].split(':')[1];
    const decoyAudit = scenario.answerKey.decoys[0].targets[0].split(':')[1];
    const withReasons = beforeClose(perfectSteps(), [
      ['finding.note', { kind: 'signIn', id: firstPush, reason: '15 denied pushes from 203.0.113.47 = push bombing' }],
      ['finding.flag', { kind: 'audit', id: decoyAudit }],
      ['finding.note', { kind: 'audit', id: decoyAudit, reason: 'New authenticator registered' }],
    ]);
    const r = gradeRun(play(scenario, withReasons));
    assert.equal(r.findings.findings.find((f) => f.id === 'push-bombing').reason, '15 denied pushes from 203.0.113.47 = push bombing');
    assert.equal(r.findings.falsePositives[0].reason, 'New authenticator registered');
    assert.equal(r.findings.findings.find((f) => f.id === 'bad-pr').reason, null);
    const without = gradeRun(play(scenario, beforeClose(perfectSteps(), [['finding.flag', { kind: 'audit', id: decoyAudit }]])));
    assert.equal(r.score, without.score);
  });
});

test('a complete but slow response costs nothing extra: the account starts disabled, so the attacker never gets back in', () => {
  const r = gradeRun(play(scenario, [{ advance: 721 }, ...perfectSteps().slice(1)]));
  assert.equal(r.deductions.filter((d) => d.id.startsWith('attacker-access:')).length, 0);
  assert.equal(r.score, 100);
});
