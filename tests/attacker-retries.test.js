// The attacker keeps trying after t=0 (signIn.add events). These tests check that each scenario's
// attempts succeed or fail according to what the responder has done by the time they fire.
import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { play } from './helpers.js';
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
