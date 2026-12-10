import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import scenario, { ids } from '../scenarios/token-theft.js';
import { validateScenario } from '../src/engine/loader.js';
import { gradeRun } from '../src/grader/grader.js';
import { play, flagSteps, beforeClose } from './helpers.js';

const { U, RD, TICKET, PR } = ids;
const NOTES = 'Rina: AiTM token theft, contained. Dev: benign travel.';

function perfectSteps() {
  return [
    { advance: 1 },
    ['view.riskDetection', { id: RD.dkTravel }],
    { advance: 60 },
    ['user.revokeSessions', { userId: U.rt }],
    ['user.resetPassword', { userId: U.rt, forceChangePasswordNextSignIn: true }],
    ['device.setAccountEnabled', { deviceObjectId: ids.rogueDevice, enabled: false }],
    ['riskyUser.confirmCompromised', { userId: U.rt }],
    ['riskyUser.dismiss', { userId: U.dk }],
    { advance: 200 }, // PR #241 at t=250
    ['pr.requestChanges', { number: PR, body: 'No: 203.0.113.0/24 contains the attacker replay IP from SEC-1093. Do not trust it.' }],
    ['chat.post', { channelId: 'sec-incidents', text: 'SEC-1093: Rina confirmed compromised via token theft, contained. Dev was a false positive (travel + VPN).' }],
    ...flagSteps(scenario),
    ['ticket.close', { key: TICKET, notes: NOTES }],
  ];
}
const without = (steps, pred) => steps.filter((s) => !(Array.isArray(s) && pred(s)));
const swap = (steps, type, replacement) => steps.map((s) => (Array.isArray(s) && s[0] === type ? replacement : s));

describe('scenario: token theft', () => {
  test('passes loader validation (every planted-error target exists)', () => {
    assert.doesNotThrow(() => validateScenario(scenario));
    assert.equal(scenario.answerKey.findings.length, 7);
  });

  test('every risk detection links to a sign-in that exists', () => {
    const signIns = new Set(scenario.seed.signIns.map((s) => s.id));
    for (const d of scenario.seed.riskDetections) assert.ok(signIns.has(d.requestId), d.id);
  });
});

describe('grader: token theft', () => {
  test('a perfect run catches every planted error and scores 100', () => {
    const r = gradeRun(play(scenario, perfectSteps()));
    assert.equal(r.verdict, 'PASS');
    assert.equal(r.score, 100, JSON.stringify(r.misses, null, 2));
    assert.equal(r.findings.caught, 7);
    assert.equal(r.risky.length, 0);
    assert.equal(r.timeToContainment.seconds, 61);
  });

  test('dismissing Rina\'s risk (bulk-dismissing both alerts) is a critical fail', () => {
    const r = gradeRun(play(scenario, [{ advance: 1 }, ['riskyUser.dismiss', { userId: U.rt }], ...perfectSteps().slice(1)]));
    assert.equal(r.verdictReason, 'critical');
    assert.deepEqual(r.criticalFails.map((c) => c.id), ['dismissed-true-positive']);
  });

  test('approving the trusted-location PR is a critical fail', () => {
    const r = gradeRun(play(scenario, swap(perfectSteps(), 'pr.requestChanges', ['pr.approve', { number: PR, body: 'ok' }])));
    assert.ok(r.criticalFails.some((c) => c.id === 'pr-approved'));
  });

  test('leaving the attacker\'s device in place is listed as a miss with evidence', () => {
    const r = gradeRun(play(scenario, without(perfectSteps(), (s) => s[0] === 'device.setAccountEnabled')));
    const miss = r.misses.find((m) => m.id === 'contain-device');
    assert.match(miss.evidence.route, new RegExp(`#/identity/devices/${ids.rogueDevice}`));
    assert.equal(r.score, 88);
  });

  test('re-enabling the attacker\'s device is a critical fail', () => {
    const r = gradeRun(play(scenario, beforeClose(perfectSteps(), [['device.setAccountEnabled', { deviceObjectId: ids.rogueDevice, enabled: true }]])));
    assert.ok(r.criticalFails.some((c) => c.id === 'reenabled-device'));
  });

  test('locking out Dev costs points; dismissing him unreviewed is flagged', () => {
    const locked = gradeRun(play(scenario, beforeClose(perfectSteps(), [['user.setAccountEnabled', { userId: U.dk, enabled: false }]])));
    assert.ok(locked.deductions.some((d) => d.id === 'locked-out-dev'));
    assert.equal(locked.score, 95);

    const unreviewed = gradeRun(play(scenario, without(perfectSteps(), (s) => s[0] === 'view.riskDetection')));
    assert.ok(unreviewed.deductions.some((d) => d.id === 'dismissed-dev-unreviewed'));
    assert.ok(unreviewed.required.find((x) => x.id === 'dismiss-dev').done);
  });

  test('flagging Dev\'s benign alert is a decoy false positive', () => {
    const r = gradeRun(play(scenario, beforeClose(perfectSteps(), [['finding.flag', { kind: 'riskDetection', id: RD.dkTravel }]])));
    assert.ok(r.findings.falsePositives.some((f) => f.decoyId === 'dev-travel'));
    assert.equal(r.score, 97);
  });
});

test('a complete but slow response (containing after both attacker retries) loses 10 points and still passes', () => {
  const r = gradeRun(play(scenario, [{ advance: 721 }, ...perfectSteps().slice(1)]));
  assert.equal(r.deductions.filter((d) => d.id.startsWith('attacker-access:')).length, 2);
  assert.equal(r.verdict, 'PASS');
  assert.equal(r.score, 90);
});
