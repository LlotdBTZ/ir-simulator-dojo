import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import scenario, { ids } from '../scenarios/leaver-account-abuse.js';
import { validateScenario } from '../src/engine/loader.js';
import { gradeRun } from '../src/grader/grader.js';
import { play, flagSteps, beforeClose } from './helpers.js';

const { U, G, DEV, TICKET, PR } = ids;
const NOTES = 'Leaver account abuse; Daniel and Ben disabled, Daniel revoked and his phone disabled, groups removed.';
const disableDaniel = ['user.setAccountEnabled', { userId: U.do, enabled: false }];
const revokeDaniel = ['user.revokeSessions', { userId: U.do }];

function perfectSteps() {
  return [
    { advance: 31 },
    disableDaniel,
    revokeDaniel,
    ['device.setAccountEnabled', { deviceObjectId: DEV.doPhone.id, enabled: false }],
    ['group.removeMember', { groupId: G.dispatch, userId: U.do }],
    ['group.removeMember', { groupId: G.contracts, userId: U.do }],
    ['user.setAccountEnabled', { userId: U.bc, enabled: false }],
    { advance: 200 }, // PR #297 at t=210
    ['pr.requestChanges', { number: PR, body: 'No: this job is the control that would have disabled Daniel. Add an exception list instead.' }],
    ['chat.post', { channelId: 'sec-incidents', text: 'SEC-1172: former employee Daniel Ortiz\'s account was still enabled and used after he left. Contained; findings for HR and Legal.' }],
    ...flagSteps(scenario),
    ['ticket.close', { key: TICKET, notes: NOTES }],
  ];
}
const swap = (steps, type, replacement) => steps.map((s) => (Array.isArray(s) && s[0] === type ? replacement : s));
const access = (r) => r.deductions.filter((d) => d.id.startsWith('attacker-access:')).map((d) => d.id);

describe('scenario: leaver account abuse', () => {
  test('passes loader validation (every planted-error and decoy target exists)', () => {
    assert.doesNotThrow(() => validateScenario(scenario));
    assert.equal(scenario.answerKey.findings.length, 8);
  });

  test('lifecycle data tells the story: two leavers still enabled, a future leaver, a long-inactive employee', () => {
    const e = play(scenario);
    const now = e.clock.iso();
    const leftEnabled = e.select.users().filter((u) => u.accountEnabled && u.employeeLeaveDateTime && Date.parse(u.employeeLeaveDateTime) <= Date.parse(now)).map((u) => u.id);
    assert.deepEqual(leftEnabled.sort(), [U.do, U.bc].sort());
    // Daniel's last successful sign-in is 47 days after his leave date
    const last = e.select.signInActivity(U.do).lastSuccessfulSignInDateTime;
    assert.equal(Math.floor((Date.parse(last) - Date.parse(e.select.user(U.do).employeeLeaveDateTime)) / 86400e3), 47);
    // inactive 90+ days: Isla (parental leave) and the break-glass account, not the leavers
    const inactive = e.select.users().filter((u) => {
      const l = e.select.signInActivity(u.id).lastSuccessfulSignInDateTime;
      return u.accountEnabled && (!l || (Date.parse(now) - Date.parse(l)) / 86400e3 >= 90);
    }).map((u) => u.id);
    assert.deepEqual(inactive.sort(), [U.im, U.bg].sort());
  });
});

describe('grader: leaver account abuse', () => {
  test('a perfect run (disable, then revoke) scores 100', () => {
    const r = gradeRun(play(scenario, perfectSteps()));
    assert.equal(r.verdict, 'PASS');
    assert.equal(r.score, 100);
    assert.deepEqual(r.criticalFails, []);
    assert.deepEqual(r.orderViolations, []);
    assert.equal(r.findings.caught, 8);
    assert.equal(r.risky.length, 0);
  });

  test('approving PR #297, re-enabling Daniel or disabling break-glass is critical', () => {
    assert.ok(gradeRun(play(scenario, swap(perfectSteps(), 'pr.requestChanges', ['pr.approve', { number: PR, body: 'ok' }]))).criticalFails.some((c) => c.id === 'pr-approved'));
    assert.ok(gradeRun(play(scenario, beforeClose(perfectSteps(), [['user.setAccountEnabled', { userId: U.do, enabled: true }]]))).criticalFails.some((c) => c.id === 'reenabled-daniel'));
    assert.ok(gradeRun(play(scenario, beforeClose(perfectSteps(), [['user.setAccountEnabled', { userId: U.bg, enabled: false }]]))).criticalFails.some((c) => c.id === 'disabled-breakglass'));
  });

  test('revoking before disabling is an order violation', () => {
    const steps = perfectSteps();
    const i = steps.indexOf(disableDaniel);
    const j = steps.indexOf(revokeDaniel);
    [steps[i], steps[j]] = [steps[j], steps[i]];
    const r = gradeRun(play(scenario, steps));
    assert.deepEqual(r.orderViolations.map((o) => o.id), ['disable-before-revoke']);
    assert.equal(r.score, 96);
  });

  test('missing the second leaver costs its points', () => {
    const r = gradeRun(play(scenario, perfectSteps().filter((s) => !(Array.isArray(s) && s[0] === 'user.setAccountEnabled' && s[1].userId === U.bc))));
    assert.ok(r.misses.some((m) => m.id === 'disable-ben'));
    assert.equal(r.score, 92);
  });

  test('disabling people who still work here costs points; flagging them is a decoy', () => {
    const r = gradeRun(play(scenario, beforeClose(perfectSteps(), [
      ['user.setAccountEnabled', { userId: U.ps, enabled: false }],
      ['user.setAccountEnabled', { userId: U.im, enabled: false }],
      ['finding.flag', { kind: 'user', id: U.ps }],
    ])));
    assert.deepEqual(r.deductions.map((d) => d.id).sort(), ['disabled-isla', 'disabled-priya']);
    assert.ok(r.findings.falsePositives.some((f) => f.decoyId === 'priya-future'));
  });

  test('a complete but slow response (after both retries) loses 10 points and still passes', () => {
    const r = gradeRun(play(scenario, [{ advance: 721 }, ...perfectSteps().slice(1)]));
    assert.equal(access(r).length, 2);
    assert.equal(r.verdict, 'PASS');
    assert.equal(r.score, 90);
  });
});

describe('Daniel comes back', () => {
  const at = (steps) => {
    const e = play(scenario, [{ advance: 1 }, ...steps, { advance: 360 }]);
    return e.select.signIns().find((s) => s.userId === U.do && Date.parse(s.createdDateTime) >= Date.parse(e.clock.startIso)).status.errorCode;
  };
  test('no response: he signs in', () => assert.equal(at([]), 0));
  test('revoking sessions alone doesn\'t stop him (password and his own MFA phone)', () => assert.equal(at([revokeDaniel]), 0));
  test('disabled: 50057; password reset: 50126', () => {
    assert.equal(at([disableDaniel]), 50057);
    assert.equal(at([['user.resetPassword', { userId: U.do, forceChangePasswordNextSignIn: true }]]), 50126);
  });
  test('his live sign-ins update signInActivity', () => {
    const e = play(scenario, [{ advance: 400 }]);
    assert.ok(Date.parse(e.select.signInActivity(U.do).lastSuccessfulSignInDateTime) >= Date.parse(e.clock.startIso));
  });
});
