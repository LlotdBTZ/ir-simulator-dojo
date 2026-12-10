// The attacker keeps trying after t=0 (signIn.add events). These tests check that each scenario's
// attempts succeed or fail according to what the responder has done by the time they fire.
import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { play } from './helpers.js';
import { gradeRun } from '../src/grader/grader.js';
import { validateScenario, ScenarioError } from '../src/engine/loader.js';
import s1, { ids as i1 } from '../scenarios/mfa-fatigue.js';
import s2, { ids as i2 } from '../scenarios/oauth-consent-phishing.js';
import s3, { ids as i3 } from '../scenarios/token-theft.js';
import s4, { ids as i4 } from '../scenarios/privilege-escalation.js';

/** Error code of the n-th sign-in recorded after t=0 (newest first). */
const liveCode = (engine, n) => engine.select.signIns().filter((s) => Date.parse(s.createdDateTime) >= Date.parse(engine.clock.startIso))[n]?.status.errorCode;

describe('scenario 1: the attacker retries from Singapore', () => {
  const MO = i1.U.mo;
  const enable = ['user.setAccountEnabled', { userId: MO, enabled: true }];
  test('while the account stays disabled, attempts fail as disabled (50057)', () => {
    const e = play(s1, [{ advance: 361 }]);
    assert.equal(liveCode(e, 0), 50057);
  });
  test('re-enabled before revoking sessions: the stolen token still works', () => {
    const e = play(s1, [{ advance: 1 }, enable, { advance: 360 }]);
    assert.equal(liveCode(e, 0), 0);
  });
  test('sessions revoked but password not reset and Pixel 7 still registered: interactive success', () => {
    const e = play(s1, [{ advance: 1 }, ['user.revokeSessions', { userId: MO }], enable, { advance: 360 }]);
    assert.equal(liveCode(e, 0), 0);
    assert.equal(e.select.signIns()[0].authenticationDetails.at(-1).authenticationMethodDetail, 'Pixel 7');
  });
  test('Pixel 7 removed but password not reset: MFA challenge not passed (50074)', () => {
    const e = play(s1, [{ advance: 1 }, ['user.revokeSessions', { userId: MO }], ['authMethod.delete', { userId: MO, methodId: i1.M.rogue }], enable, { advance: 360 }]);
    assert.equal(liveCode(e, 0), 50074);
  });
  test('full containment then re-enable: the old password fails (50126)', () => {
    const e = play(s1, [{ advance: 1 }, ['user.revokeSessions', { userId: MO }], ['user.resetPassword', { userId: MO, forceChangePasswordNextSignIn: true }], ['authMethod.delete', { userId: MO, methodId: i1.M.rogue }], enable, { advance: 720 }]);
    assert.deepEqual([liveCode(e, 0), liveCode(e, 1)], [50126, 50126]);
  });
});

describe('scenario 2: the malicious app keeps using its tokens', () => {
  test('no response: the app keeps succeeding', () => {
    assert.equal(liveCode(play(s2, [{ advance: 361 }]), 0), 0);
  });
  test('app disabled: 7000112; grant revoked: 65001; sessions revoked: 50173', () => {
    assert.equal(liveCode(play(s2, [{ advance: 1 }, ['servicePrincipal.setAccountEnabled', { servicePrincipalId: i2.SP.bad, enabled: false }], { advance: 360 }]), 0), 7000112);
    assert.equal(liveCode(play(s2, [{ advance: 1 }, ['oauth2Grant.delete', { grantId: i2.GR.gm }], { advance: 360 }]), 0), 65001);
    assert.equal(liveCode(play(s2, [{ advance: 1 }, ['user.revokeSessions', { userId: i2.U.gm }], { advance: 360 }]), 0), 50173);
  });
});

describe('scenario 3: token replay and the rogue device', () => {
  const U = i3.U;
  test('no response: both attempts succeed', () => {
    const e = play(s3, [{ advance: 721 }]);
    assert.deepEqual([liveCode(e, 0), liveCode(e, 1)], [0, 0]);
  });
  test('sessions revoked and device disabled: 50173 then 135011', () => {
    const e = play(s3, [{ advance: 1 }, ['user.revokeSessions', { userId: U.rt }], ['device.setAccountEnabled', { deviceObjectId: i3.rogueDevice, enabled: false }], { advance: 720 }]);
    assert.deepEqual([liveCode(e, 1), liveCode(e, 0)], [50173, 135011]);
    // A rejected token shows no authentication steps, not "satisfied by claim in the token"
    assert.deepEqual(e.select.signIns()[0].authenticationDetails, []);
    assert.deepEqual(e.select.signIns()[1].authenticationDetails, []);
  });
  test('device deleted: the device attempt never happens', () => {
    const e = play(s3, [{ advance: 1 }, ['device.delete', { deviceObjectId: i3.rogueDevice }], { advance: 720 }]);
    assert.equal(e.select.signIns().filter((s) => Date.parse(s.createdDateTime) >= Date.parse(e.clock.startIso)).length, 1);
  });
});

describe('scenario 4: the backdoor admin keeps signing in', () => {
  const U = i4.U;
  test('no response: single-factor success', () => {
    assert.equal(liveCode(play(s4, [{ advance: 361 }]), 0), 0);
  });
  test('removed from the MFA exclusion only: 50074; disabled: 50057', () => {
    assert.equal(liveCode(play(s4, [{ advance: 1 }, ['group.removeMember', { groupId: i4.G.excl, userId: U.bd }], { advance: 360 }]), 0), 50074);
    assert.equal(liveCode(play(s4, [{ advance: 1 }, ['user.setAccountEnabled', { userId: U.bd, enabled: false }], { advance: 360 }]), 0), 50057);
  });
});

describe('grading: each successful attacker sign-in costs points', () => {
  const access = (r) => r.deductions.filter((d) => d.id.startsWith('attacker-access:'));

  test('scenario 2: no containment for 12 minutes, both app retries succeed: −5 each, linked to the sign-in', () => {
    const e = play(s2, [{ advance: 721 }]);
    const r = gradeRun(e);
    assert.deepEqual(access(r).map((d) => [d.id, d.points]), [['attacker-access:app-retry-grace', 5], ['attacker-access:app-retry-owen', 5]]);
    assert.equal(r.breakdown.actions.penalties, 10);
    const risky = r.risky.find((x) => x.label === '−5 pts');
    assert.match(risky.evidence.route, /^#\/identity\/signins\//);
    assert.ok(e.select.signIns().some((s) => risky.evidence.route.endsWith(s.id)));
  });

  test('scenario 2: app disabled before the first retry: no attacker-access deduction', () => {
    const r = gradeRun(play(s2, [{ advance: 1 }, ['servicePrincipal.setAccountEnabled', { servicePrincipalId: i2.SP.bad, enabled: false }], { advance: 720 }]));
    assert.equal(access(r).length, 0);
  });

  test('scenario 1: re-enabling before revoking lets the attacker back in and costs points', () => {
    const r = gradeRun(play(s1, [{ advance: 1 }, ['user.setAccountEnabled', { userId: i1.U.mo, enabled: true }], { advance: 360 }]));
    assert.deepEqual(access(r).map((d) => d.id), ['attacker-access:attacker-retry-1']);
  });

  test('scenario 1: before the first retry fires there is nothing to deduct', () => {
    assert.equal(access(gradeRun(play(s1, [{ advance: 1 }]))).length, 0);
  });

  test('scenario 3 and 4: an uncontained attacker costs up to 10 points', () => {
    assert.equal(access(gradeRun(play(s3, [{ advance: 721 }]))).length, 2);
    assert.equal(access(gradeRun(play(s4, [{ advance: 721 }]))).length, 2);
  });

  test('the loader rejects attackerAccess events that are not signIn.add events', () => {
    const bad = { ...s4, answerKey: { ...s4.answerKey, attackerAccess: { ...s4.answerKey.attackerAccess, events: ['backdoor-retry-1', 'no-such-event'] } } };
    assert.throws(() => validateScenario(bad), (e) => e instanceof ScenarioError && e.problems.some((p) => p.includes('no-such-event')));
  });
});

describe('retries react to the current state, not to anything that ever happened', () => {
  test('scenario 1: enabling then disabling the account again keeps the attacker out (50057, no deduction)', () => {
    const MO = i1.U.mo;
    const e = play(s1, [{ advance: 1 }, ['user.setAccountEnabled', { userId: MO, enabled: true }], ['user.setAccountEnabled', { userId: MO, enabled: false }], { advance: 360 }]);
    assert.equal(liveCode(e, 0), 50057);
    assert.equal(gradeRun(e).deductions.filter((d) => d.id.startsWith('attacker-access:')).length, 0);
  });
  test('scenario 2: disabling the app and then enabling it again lets it back in', () => {
    const sp = i2.SP.bad;
    const e = play(s2, [{ advance: 1 }, ['servicePrincipal.setAccountEnabled', { servicePrincipalId: sp, enabled: false }], ['servicePrincipal.setAccountEnabled', { servicePrincipalId: sp, enabled: true }], { advance: 360 }]);
    assert.equal(liveCode(e, 0), 0);
  });
  test('scenario 2: disabling the user, or resetting their password, also stops the app acting as them', () => {
    assert.equal(liveCode(play(s2, [{ advance: 1 }, ['user.setAccountEnabled', { userId: i2.U.gm, enabled: false }], { advance: 360 }]), 0), 50057);
    assert.equal(liveCode(play(s2, [{ advance: 1 }, ['user.resetPassword', { userId: i2.U.gm, forceChangePasswordNextSignIn: true }], { advance: 360 }]), 0), 50173);
  });
  test('scenario 3: disabling Rina or resetting her password stops the token replay', () => {
    assert.equal(liveCode(play(s3, [{ advance: 1 }, ['user.setAccountEnabled', { userId: i3.U.rt, enabled: false }], { advance: 360 }]), 0), 50057);
    assert.equal(liveCode(play(s3, [{ advance: 1 }, ['user.resetPassword', { userId: i3.U.rt, forceChangePasswordNextSignIn: true }], { advance: 360 }]), 0), 50173);
  });
  test('scenario 4: disabling and re-enabling the backdoor lets it back in', () => {
    const e = play(s4, [{ advance: 1 }, ['user.setAccountEnabled', { userId: i4.U.bd, enabled: false }], ['user.setAccountEnabled', { userId: i4.U.bd, enabled: true }], { advance: 360 }]);
    assert.equal(liveCode(e, 0), 0);
  });
});
