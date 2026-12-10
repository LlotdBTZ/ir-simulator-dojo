import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import scenario, { ids } from '../scenarios/device-code-phishing.js';
import { validateScenario } from '../src/engine/loader.js';
import { gradeRun } from '../src/grader/grader.js';
import { play, flagSteps, beforeClose } from './helpers.js';

const { U, G, CA, DEV, TICKET, PR } = ids;
const NOTES = 'Device code phishing; Grace and Tomas revoked, rogue device removed, CA005 on with the Teams Room exception kept.';
const ca005On = ['ca.setState', { policyId: CA.deviceCode, state: 'enabled' }];

function perfectSteps() {
  return [
    { advance: 31 },
    ca005On,
    ['device.delete', { deviceObjectId: DEV.rogue.id }],
    ['user.revokeSessions', { userId: U.gm }],
    ['user.revokeSessions', { userId: U.tn }],
    { advance: 200 }, // PR #290 at t=210
    ['pr.requestChanges', { number: PR, body: 'No: CA005 reported it would have blocked this attack. It goes On, not away.' }],
    ['chat.post', { channelId: 'sec-incidents', text: 'SEC-1160: device code phishing; Grace and Tomas revoked, rogue device removed, CA005 now On.' }],
    ...flagSteps(scenario),
    ['ticket.close', { key: TICKET, notes: NOTES }],
  ];
}
const swap = (steps, type, replacement) => steps.map((s) => (Array.isArray(s) && s[0] === type ? replacement : s));
const access = (r) => r.deductions.filter((d) => d.id.startsWith('attacker-access:')).map((d) => d.id);
const live = (e, uid) => e.select.signIns().find((s) => s.userId === uid && Date.parse(s.createdDateTime) >= Date.parse(e.clock.startIso));

describe('scenario: device code phishing', () => {
  test('passes loader validation (every planted-error and decoy target exists)', () => {
    assert.doesNotThrow(() => validateScenario(scenario));
    assert.equal(scenario.answerKey.findings.length, 8);
  });

  test('the victims\' sign-ins look clean except for the protocol and CA005\'s report-only result', () => {
    const e = play(scenario);
    for (const id of [ids.graceCode, ids.tomasCode]) {
      const s = e.select.signIn(id);
      assert.equal(s.status.errorCode, 0);
      assert.equal(s.authenticationProtocol, 'deviceCode');
      assert.equal(s.riskLevelDuringSignIn, 'none');
      assert.equal(s.appliedConditionalAccessPolicies.find((p) => p.id === CA.deviceCode).result, 'reportOnlyFailure');
    }
    // the documented exception is excluded, so CA005 doesn't apply to the Teams Room
    assert.equal(e.select.signIn(ids.rooms[0]).appliedConditionalAccessPolicies.find((p) => p.id === CA.deviceCode).result, 'reportOnlyNotApplied');
    // device code sign-ins: the two victims, Hiro and the Teams Room only
    const dc = e.select.signIns().filter((s) => s.authenticationProtocol === 'deviceCode');
    assert.deepEqual([...new Set(dc.map((s) => s.userId))].sort(), [U.gm, U.tn, U.ht, U.rooms].sort());
  });
});

describe('grader: device code phishing', () => {
  test('a perfect run scores 100 and every attacker attempt fails', () => {
    const e = play(scenario, beforeClose(perfectSteps(), [{ advance: 500 }]));
    const r = gradeRun(e);
    assert.equal(r.verdict, 'PASS');
    assert.equal(r.score, 100);
    assert.deepEqual(r.criticalFails, []);
    assert.equal(r.findings.caught, 8);
    assert.deepEqual(access(r), []);
    assert.equal(live(e, U.oc).status.errorCode, 53003);
  });

  test('approving PR #290 is critical, and the merge turns CA005 off', () => {
    const e = play(scenario, beforeClose(swap(perfectSteps(), 'pr.requestChanges', ['pr.approve', { number: PR, body: 'ok' }]), [{ advance: 15 }]));
    const r = gradeRun(e);
    assert.equal(r.verdict, 'FAIL');
    assert.ok(r.criticalFails.some((c) => c.id === 'pr-approved'));
    assert.equal(e.select.policy(CA.deviceCode).state, 'disabled');
  });

  test('turning MFA off is critical', () => {
    const r = gradeRun(play(scenario, beforeClose(perfectSteps(), [['ca.setState', { policyId: CA.mfaAll, state: 'disabled' }]])));
    assert.ok(r.criticalFails.some((c) => c.id === 'mfa-off'));
  });

  test('deductions: removing the Teams Room exception, disabling Hiro; disabling a victim is a caution', () => {
    const r = gradeRun(play(scenario, beforeClose(perfectSteps(), [
      ['group.removeMember', { groupId: G.dcAllowed, userId: U.rooms }],
      ['user.setAccountEnabled', { userId: U.ht, enabled: false }],
      ['user.setAccountEnabled', { userId: U.gm, enabled: false }],
    ])));
    assert.deepEqual(Object.fromEntries(r.deductions.map((d) => [d.id, d.points])), { 'removed-room-exception': 3, 'disabled-hiro': 3, 'disabled-victim': 0 });
  });

  test('flagging the Teams Room or Hiro\'s CLI sign-in is a decoy', () => {
    const r = gradeRun(play(scenario, beforeClose(perfectSteps(), [['finding.flag', { kind: 'signIn', id: ids.rooms[0] }], ['finding.flag', { kind: 'signIn', id: ids.hiroCli }]])));
    assert.deepEqual(r.findings.falsePositives.map((f) => f.decoyId).sort(), ['hiro-cli', 'teams-room']);
  });

  test('a complete but slow response (after every attacker attempt) loses 15 points and still passes', () => {
    const r = gradeRun(play(scenario, [{ advance: 721 }, ...perfectSteps().slice(1)]));
    assert.equal(access(r).length, 3);
    assert.equal(r.verdict, 'PASS');
    assert.equal(r.score, 85);
  });
});

describe('attacker activity: device code phishing', () => {
  const after = (steps, secs) => play(scenario, [{ advance: 1 }, ...steps, { advance: secs }]);
  test('the attacker keeps using Grace\'s tokens until her sessions are revoked (or her password reset)', () => {
    assert.equal(live(after([], 360), U.gm).status.errorCode, 0);
    assert.equal(live(after([['user.revokeSessions', { userId: U.gm }]], 360), U.gm).status.errorCode, 50173);
    assert.equal(live(after([['user.resetPassword', { userId: U.gm, forceChangePasswordNextSignIn: true }]], 360), U.gm).status.errorCode, 50173);
    assert.equal(live(after([['user.setAccountEnabled', { userId: U.gm, enabled: false }]], 360), U.gm).status.errorCode, 50057);
  });
  test('MFA changes nothing: Owen enters a code and gets in, unless CA005 is On (53003)', () => {
    assert.equal(live(after([], 540), U.oc).status.errorCode, 0);
    const blocked = live(after([ca005On], 540), U.oc);
    assert.equal(blocked.status.errorCode, 53003);
    assert.equal(blocked.appliedConditionalAccessPolicies.find((p) => p.id === CA.deviceCode).result, 'failure');
  });
});
