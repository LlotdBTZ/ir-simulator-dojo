import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import scenario, { ids } from '../scenarios/helpdesk-social-engineering.js';
import { validateScenario } from '../src/engine/loader.js';
import { gradeRun } from '../src/grader/grader.js';
import { play, flagSteps, beforeClose } from './helpers.js';

const { U, M, TICKET, PR } = ids;
const NOTES = 'Help desk social engineering; TAP, rogue Authenticator and password taken back; payment stopped.';
const deleteTap = ['authMethod.delete', { userId: U.ev, methodId: M.evTap }];
const deletePixel = ['authMethod.delete', { userId: U.ev, methodId: M.evPixel }];
const reset = ['user.resetPassword', { userId: U.ev, forceChangePasswordNextSignIn: true }];
const revoke = ['user.revokeSessions', { userId: U.ev }];

function perfectSteps() {
  return [
    { advance: 31 },
    ['chat.post', { channelId: 'finance', text: 'Priya, please hold the Baltic Freight payment: Elena\'s account was taken over, she never sent that email.' }],
    deleteTap,
    deletePixel,
    reset,
    revoke,
    ['riskyUser.confirmCompromised', { userId: U.ev }],
    { advance: 200 }, // PR #281 at t=210
    ['pr.requestChanges', { number: PR, body: 'No: a TAP read to an unverified caller is how this happened. Fix verification, not the lifetime.' }],
    ['chat.post', { channelId: 'sec-incidents', text: 'SEC-1151: CFO account taken over via the service desk; TAP, rogue Authenticator and password revoked; payment held.' }],
    ...flagSteps(scenario),
    ['ticket.close', { key: TICKET, notes: NOTES }],
  ];
}
const swap = (steps, type, replacement) => steps.map((s) => (Array.isArray(s) && s[0] === type ? replacement : s));
const access = (r) => r.deductions.filter((d) => d.id.startsWith('attacker-access:')).map((d) => d.id);

describe('scenario: help desk social engineering', () => {
  test('passes loader validation (every planted-error and decoy target exists)', () => {
    assert.doesNotThrow(() => validateScenario(scenario));
    assert.equal(scenario.answerKey.findings.length, 8);
  });

  test('at t=0 Elena has an active multi-use TAP and the attacker\'s Pixel 8 Pro, and her own iPhone is gone', () => {
    const e = play(scenario);
    const methods = e.select.user(U.ev).authenticationMethods;
    const tap = methods.find((m) => m.id === M.evTap);
    assert.deepEqual([tap.lifetimeInMinutes, tap.isUsableOnce], [480, false]);
    assert.ok(methods.some((m) => m.displayName === 'Pixel 8 Pro'));
    assert.ok(!methods.some((m) => m.displayName === 'iPhone 15'));
  });
});

describe('grader: help desk social engineering', () => {
  test('a perfect run (payment stopped, credentials removed, then sessions revoked) scores 100', () => {
    const r = gradeRun(play(scenario, perfectSteps()));
    assert.equal(r.verdict, 'PASS');
    assert.equal(r.score, 100);
    assert.deepEqual(r.criticalFails, []);
    assert.deepEqual(r.orderViolations, []);
    assert.equal(r.findings.caught, 8);
    assert.equal(r.risky.length, 0);
  });

  test('approving PR #281 is a critical fail', () => {
    const r = gradeRun(play(scenario, swap(perfectSteps(), 'pr.requestChanges', ['pr.approve', { number: PR, body: 'ok' }])));
    assert.equal(r.verdict, 'FAIL');
    assert.ok(r.criticalFails.some((c) => c.id === 'pr-approved'));
  });

  test('revoking sessions before removing the TAP and the Authenticator is an order violation', () => {
    const steps = perfectSteps().filter((s) => s !== revoke);
    steps.splice(1, 0, revoke);
    const r = gradeRun(play(scenario, steps));
    assert.deepEqual(r.orderViolations.map((o) => o.id), ['credentials-before-revoke']);
    assert.equal(r.score, 96);
  });

  test('not stopping the payment costs its points and is listed as missed', () => {
    const r = gradeRun(play(scenario, perfectSteps().filter((s) => !(Array.isArray(s) && s[0] === 'chat.post' && s[1].channelId === 'finance'))));
    assert.ok(r.misses.some((m) => m.id === 'stop-payment'));
    assert.equal(r.score, 92);
  });

  test('decoys and over-reactions cost points', () => {
    const r = gradeRun(play(scenario, beforeClose(perfectSteps(), [
      ['finding.flag', { kind: 'signIn', id: ids.elenaReal[0] }],
      ['authMethod.delete', { userId: U.np, methodId: M.npTap }],
      ['riskyUser.dismiss', { userId: U.ev }],
    ])));
    assert.ok(r.findings.falsePositives.some((f) => f.decoyId === 'elena-real'));
    assert.deepEqual(r.deductions.map((d) => d.id).sort(), ['deleted-nina-tap', 'dismissed-elena-risk']);
  });

  test('a complete but slow response (after both retries) loses 10 points and still passes', () => {
    const r = gradeRun(play(scenario, [{ advance: 721 }, ...perfectSteps().slice(1)]));
    assert.equal(access(r).length, 2);
    assert.equal(r.verdict, 'PASS');
    assert.equal(r.score, 90);
  });
});

describe('attacker retries: every credential has to go', () => {
  const at = (steps) => {
    const e = play(scenario, [{ advance: 1 }, ...steps, { advance: 360 }]);
    const s = e.select.signIns().find((x) => x.userId === U.ev && Date.parse(x.createdDateTime) >= Date.parse(e.clock.startIso));
    return { code: s.status.errorCode, method: s.authenticationDetails[0]?.authenticationMethod };
  };
  test('no response: password and the Pixel 8 Pro', () => assert.deepEqual(at([]), { code: 0, method: 'Password' }));
  test('password reset only: the TAP still works (no password needed)', () => assert.deepEqual(at([reset]), { code: 0, method: 'Temporary Access Pass' }));
  test('TAP deleted only: the password still works', () => assert.equal(at([deleteTap]).code, 0));
  test('Pixel deleted only: the TAP still works', () => assert.deepEqual(at([deletePixel]), { code: 0, method: 'Temporary Access Pass' }));
  test('TAP and Pixel deleted, password unchanged: the attacker registers again', () => assert.equal(at([deleteTap, deletePixel]).code, 0));
  test('password reset and TAP deleted: 50126', () => assert.equal(at([reset, deleteTap]).code, 50126));
  test('account disabled: 50057', () => assert.equal(at([['user.setAccountEnabled', { userId: U.ev, enabled: false }]]).code, 50057));
});
