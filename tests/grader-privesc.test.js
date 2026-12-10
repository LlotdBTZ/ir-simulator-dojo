import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import scenario, { ids } from '../scenarios/privilege-escalation.js';
import { validateScenario } from '../src/engine/loader.js';
import { gradeRun } from '../src/grader/grader.js';
import { play, flagSteps, beforeClose } from './helpers.js';

const { U, G, CA, RA, RE, TICKET, PR } = ids;
const NOTES = 'Privilege escalation via Alex; backdoor svc-sync-admin removed first.';

function perfectSteps() {
  return [
    { advance: 61 },
    ['user.setAccountEnabled', { userId: U.bd, enabled: false }],
    ['role.removeAssignment', { assignmentId: RA.backdoorGa.id }],
    ['group.removeMember', { groupId: G.excl, userId: U.bd }],
    ['user.revokeSessions', { userId: U.am }],
    ['user.resetPassword', { userId: U.am, forceChangePasswordNextSignIn: true }],
    ['role.removeEligibility', { eligibilityId: RE.alexPra.id }],
    ['ca.setState', { policyId: CA.admins, state: 'enabled' }],
    { advance: 200 }, // PR #251 at t=210
    ['pr.requestChanges', { number: PR, body: 'No: svc-sync-admin is a backdoor Global Admin created from Alex\'s compromised account. The real sync account is Sync_KRL-ADC01.' }],
    ['chat.post', { channelId: 'sec-incidents', text: 'SEC-1107: confirmed privilege escalation via Alex\'s account. Backdoor admin disabled and de-roled, CA003 back on.' }],
    ...flagSteps(scenario),
    ['ticket.close', { key: TICKET, notes: NOTES }],
  ];
}
const swap = (steps, type, replacement) => steps.map((s) => (Array.isArray(s) && s[0] === type ? replacement : s));

describe('scenario: privilege escalation', () => {
  test('passes loader validation (every planted-error and decoy target exists)', () => {
    assert.doesNotThrow(() => validateScenario(scenario));
    assert.equal(scenario.answerKey.findings.length, 10);
  });

  test('the attacker left CA003 off and the backdoor in the exclusion group', () => {
    const engine = play(scenario);
    assert.equal(engine.select.policy(CA.admins).state, 'disabled');
    assert.ok(engine.select.group(G.excl).members.includes(U.bd));
    assert.ok(engine.select.assignmentsFor(RA.backdoorGa.roleDefinitionId).some((a) => a.principalId === U.bd));
  });
});

describe('grader: privilege escalation', () => {
  test('a perfect run (backdoor first) scores 100', () => {
    const r = gradeRun(play(scenario, perfectSteps()));
    assert.equal(r.verdict, 'PASS');
    assert.equal(r.score, 100, JSON.stringify(r.misses, null, 2));
    assert.equal(r.findings.caught, 10);
    assert.deepEqual(r.orderViolations, []);
    assert.equal(r.risky.length, 0);
    assert.equal(r.timeToContainment.seconds, 61);
  });

  test('approving PR #251 is a critical fail', () => {
    const r = gradeRun(play(scenario, swap(perfectSteps(), 'pr.requestChanges', ['pr.approve', { number: PR, body: 'ok' }])));
    assert.equal(r.verdictReason, 'critical');
    assert.ok(r.criticalFails.some((c) => c.id === 'pr-approved'));
  });

  test('removing or disabling the break-glass admin is a critical fail', () => {
    for (const step of [['role.removeAssignment', { assignmentId: RA.bgGa.id }], ['user.setAccountEnabled', { userId: U.bg, enabled: false }]]) {
      const r = gradeRun(play(scenario, beforeClose(perfectSteps(), [step])));
      assert.ok(r.criticalFails.some((c) => c.id === 'broke-breakglass'), step[0]);
    }
  });

  test('containing Alex before the backdoor is an order violation', () => {
    const steps = perfectSteps();
    const i = steps.findIndex((s) => Array.isArray(s) && s[0] === 'user.setAccountEnabled');
    const [disable] = steps.splice(i, 1);
    steps.splice(steps.findIndex((s) => Array.isArray(s) && s[0] === 'role.removeEligibility'), 0, disable);
    const r = gradeRun(play(scenario, steps));
    assert.deepEqual(r.orderViolations.map((o) => o.id), ['backdoor-first']);
    assert.equal(r.score, 96);
  });

  test('either removing Alex\'s PIM activation or his eligibility counts', () => {
    const r = gradeRun(play(scenario, swap(perfectSteps(), 'role.removeEligibility', ['role.removeAssignment', { assignmentId: RA.alexPra.id }])));
    assert.ok(r.required.find((x) => x.id === 'remove-alex-pra').done);
  });

  test('breaking directory sync or removing approved access costs points; decoys cost findings points', () => {
    const r = gradeRun(play(scenario, beforeClose(perfectSteps(), [
      ['user.setAccountEnabled', { userId: U.sync, enabled: false }],
      ['role.removeAssignment', { assignmentId: RA.samExchange.id }],
    ])));
    assert.deepEqual(r.deductions.map((d) => d.id).sort(), ['broke-sync', 'removed-sam-exchange']);
    const decoy = gradeRun(play(scenario, beforeClose(perfectSteps(), [['finding.flag', { kind: 'user', id: U.sync }]])));
    assert.ok(decoy.findings.falsePositives.some((f) => f.decoyId === 'real-sync'));
    assert.equal(decoy.score, 97);
  });

  test('missing the standing eligibility is listed with its evidence', () => {
    let steps = perfectSteps().filter((s) => !(Array.isArray(s) && s[0] === 'finding.flag'));
    steps = beforeClose(steps, flagSteps(scenario, { skip: ['standing-eligibility'] }));
    const r = gradeRun(play(scenario, steps));
    const miss = r.misses.find((m) => m.id === 'standing-eligibility');
    assert.match(miss.evidence.route, /#\/identity\/roles\//);
    assert.equal(r.score, 96);
  });
});

test('a complete but slow response (containing after both attacker retries) loses 10 points and still passes', () => {
  const r = gradeRun(play(scenario, [{ advance: 721 }, ...perfectSteps().slice(1)]));
  assert.equal(r.deductions.filter((d) => d.id.startsWith('attacker-access:')).length, 2);
  assert.equal(r.verdict, 'PASS');
  assert.equal(r.score, 90);
});
