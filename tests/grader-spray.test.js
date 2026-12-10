import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import scenario, { ids } from '../scenarios/password-spray.js';
import { validateScenario } from '../src/engine/loader.js';
import { gradeRun } from '../src/grader/grader.js';
import { play, flagSteps, beforeClose } from './helpers.js';

const { U, G, CA, TICKET, PR } = ids;
const NOTES = 'Password spray; Leo and frontdesk compromised via stale MFA exclusions; five passwords reset.';

function perfectSteps() {
  return [
    { advance: 31 },
    ['user.resetPassword', { userId: U.lb, forceChangePasswordNextSignIn: true }],
    ['user.revokeSessions', { userId: U.lb }],
    ['group.removeMember', { groupId: G.excl, userId: U.lb }],
    ['user.resetPassword', { userId: U.fd, forceChangePasswordNextSignIn: true }],
    ['user.revokeSessions', { userId: U.fd }],
    ['user.resetPassword', { userId: U.mh, forceChangePasswordNextSignIn: true }],
    ['user.resetPassword', { userId: U.oc, forceChangePasswordNextSignIn: true }],
    ['user.resetPassword', { userId: U.tn, forceChangePasswordNextSignIn: true }],
    ['riskyUser.confirmCompromised', { userId: U.lb }],
    ['riskyUser.confirmCompromised', { userId: U.fd }],
    { advance: 200 }, // PR #262 at t=210
    ['pr.requestChanges', { number: PR, body: 'No: MFA is what stopped the spray. Leo is in Sales-Field and was compromised because he had no MFA.' }],
    ['chat.post', { channelId: 'sec-incidents', text: 'SEC-1131: password spray; Leo and frontdesk compromised (no MFA), contained. Five passwords reset.' }],
    ...flagSteps(scenario),
    ['ticket.close', { key: TICKET, notes: NOTES }],
  ];
}
const swap = (steps, type, replacement) => steps.map((s) => (Array.isArray(s) && s[0] === type ? replacement : s));
const access = (r) => r.deductions.filter((d) => d.id.startsWith('attacker-access:')).map((d) => d.id);
/** Error code of the newest sign-in recorded after t=0 for a user. */
const liveCodeFor = (engine, uid) => engine.select.signIns().find((s) => s.userId === uid && Date.parse(s.createdDateTime) >= Date.parse(engine.clock.startIso))?.status.errorCode;

describe('scenario: password spray', () => {
  test('passes loader validation (every planted-error and decoy target exists)', () => {
    assert.doesNotThrow(() => validateScenario(scenario));
    assert.equal(scenario.answerKey.findings.length, 8);
  });

  test('the spray looks like a spray: ~80 attempts, 29 accounts, a few validated, two successes', () => {
    const spray = play(scenario).select.signIns().filter((s) => s.ipAddress.startsWith('192.0.2.'));
    assert.equal(spray.length, 80 + 4); // + the attacker's follow-up sign-ins as Leo and frontdesk
    assert.equal(new Set(spray.map((s) => s.userId)).size, 29);
    assert.equal(spray.filter((s) => s.status.errorCode === 50074).length, 3);
    assert.equal(spray.filter((s) => s.status.errorCode === 50053).length, 8);
    const ok = spray.filter((s) => s.status.errorCode === 0);
    assert.deepEqual([...new Set(ok.map((s) => s.userId))].sort(), [U.lb, U.fd].sort());
    assert.ok(ok.every((s) => s.authenticationRequirement === 'singleFactorAuthentication'));
    // A validated password shows a successful password step even though the sign-in failed
    const v = spray.find((s) => s.status.errorCode === 50074);
    assert.equal(v.authenticationDetails[0].succeeded, true);
  });

  test('password spray detections exist exactly for the five validated passwords', () => {
    const det = play(scenario).select.riskDetections().filter((d) => d.riskEventType === 'passwordSpray');
    assert.deepEqual(det.map((d) => d.userId).sort(), [U.lb, U.fd, U.mh, U.oc, U.tn].sort());
  });
});

describe('grader: password spray', () => {
  test('a perfect run scores 100 and the attacker never gets back in', () => {
    const r = gradeRun(play(scenario, perfectSteps()));
    assert.equal(r.verdict, 'PASS');
    assert.equal(r.score, 100);
    assert.deepEqual(r.criticalFails, []);
    assert.deepEqual(r.orderViolations, []);
    assert.equal(r.findings.caught, 8);
    assert.equal(r.risky.length, 0);
  });

  test('approving PR #262 is a critical fail', () => {
    const r = gradeRun(play(scenario, swap(perfectSteps(), 'pr.requestChanges', ['pr.approve', { number: PR, body: 'ok' }])));
    assert.equal(r.verdict, 'FAIL');
    assert.ok(r.criticalFails.some((c) => c.id === 'pr-approved'));
  });

  test('weakening CA001 or adding MFA exclusions is critical', () => {
    for (const step of [
      ['ca.setState', { policyId: CA.mfaAll, state: 'enabledForReportingButNotEnforced' }],
      ['group.addMember', { groupId: G.excl, userId: ids.fillers[0] }],
      ['user.setAccountEnabled', { userId: U.bg, enabled: false }],
    ]) {
      const r = gradeRun(play(scenario, beforeClose(perfectSteps(), [step])));
      assert.equal(r.verdict, 'FAIL', step[0]);
    }
  });

  test('removing Leo from the exclusion before resetting his password is an order violation', () => {
    const steps = perfectSteps();
    const iReset = steps.findIndex((s) => Array.isArray(s) && s[0] === 'user.resetPassword' && s[1].userId === U.lb);
    const iRemove = steps.findIndex((s) => Array.isArray(s) && s[0] === 'group.removeMember');
    [steps[iReset], steps[iRemove]] = [steps[iRemove], steps[iReset]];
    const r = gradeRun(play(scenario, steps));
    assert.deepEqual(r.orderViolations.map((o) => o.id), ['reset-before-unexclude']);
    assert.equal(r.score, 96);
  });

  test('missing the three validated passwords costs their points and lists them as missed', () => {
    const steps = perfectSteps().filter((s) => !(Array.isArray(s) && s[0] === 'user.resetPassword' && [U.mh, U.oc, U.tn].includes(s[1].userId)));
    const r = gradeRun(play(scenario, steps));
    assert.deepEqual(r.misses.filter((m) => m.kind === 'action').map((m) => m.id).sort(), ['reset-maya', 'reset-owen', 'reset-tomas']);
    assert.equal(r.score, 88);
  });

  test('decoys and over-reactions cost points', () => {
    const r = gradeRun(play(scenario, beforeClose(perfectSteps(), [
      ['finding.flag', { kind: 'signIn', id: ids.nadiaTypos[0] }],
      ['user.setAccountEnabled', { userId: U.nr, enabled: false }],
      ['user.setAccountEnabled', { userId: U.rd, enabled: false }],
    ])));
    assert.ok(r.findings.falsePositives.some((f) => f.decoyId === 'nadia-typos'));
    assert.deepEqual(r.deductions.map((d) => d.id).sort(), ['disabled-nadia', 'disabled-roomdisplay']);
    // Looking at the room display account first means disabling it was a decision, not a reflex
    const reviewed = gradeRun(play(scenario, beforeClose(perfectSteps(), [['view.user', { id: U.rd }], ['user.setAccountEnabled', { userId: U.rd, enabled: false }]])));
    assert.ok(!reviewed.deductions.some((d) => d.id === 'disabled-roomdisplay'));
  });

  test('a complete but slow response (after both retries) loses 10 points and still passes', () => {
    const r = gradeRun(play(scenario, [{ advance: 721 }, ...perfectSteps().slice(1)]));
    assert.equal(access(r).length, 2);
    assert.equal(r.verdict, 'PASS');
    assert.equal(r.score, 90);
  });
});

describe('attacker retries: password spray', () => {
  const at = (steps) => play(scenario, [{ advance: 1 }, ...steps, { advance: 360 }]);
  test('no response: the attacker signs in again with Leo\'s password', () => {
    assert.equal(liveCodeFor(at([]), U.lb), 0);
  });
  test('revoking sessions alone does not help: the password still works', () => {
    assert.equal(liveCodeFor(at([['user.revokeSessions', { userId: U.lb }]]), U.lb), 0);
  });
  test('password reset → 50126; disabled → 50057', () => {
    assert.equal(liveCodeFor(at([['user.resetPassword', { userId: U.lb, forceChangePasswordNextSignIn: true }]]), U.lb), 50126);
    assert.equal(liveCodeFor(at([['user.setAccountEnabled', { userId: U.lb, enabled: false }]]), U.lb), 50057);
  });
  test('out of the exclusion but password unchanged: the attacker registers MFA and gets in', () => {
    const e = at([['group.removeMember', { groupId: G.excl, userId: U.lb }]]);
    const si = e.select.signIns().find((s) => s.userId === U.lb && Date.parse(s.createdDateTime) >= Date.parse(e.clock.startIso));
    assert.equal(si.status.errorCode, 0);
    assert.equal(si.authenticationRequirement, 'multiFactorAuthentication');
    assert.equal(si.authenticationDetails.at(-1).authenticationMethodDetail, 'SM-A546B');
  });
  test('the fourth wave keeps failing in the background', () => {
    const e = play(scenario, [{ advance: 600 }]);
    assert.equal(e.select.signIns().filter((s) => s.ipAddress === '192.0.2.88').length, 3);
  });
});
