import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import scenario, { ids } from '../scenarios/token-theft.js';
import { validateScenario } from '../src/engine/loader.js';
import { gradeRun } from '../src/grader/grader.js';
import { keywordNotesGrader } from '../src/grader/notesGrader.js';
import { play } from './helpers.js';

const { U, RD, AUD, TICKET, PR } = ids;

const GOOD_NOTES = `Rina Takahashi: adversary in the middle (AiTM) phishing and session token theft. She signed in through a proxy at
198.51.100.140 (Frankfurt) and approved MFA; the stolen token was replayed from 203.0.113.88 (Johannesburg) with
"MFA requirement satisfied by claim in the token" and an anomalous token detection. Persistence: DESKTOP-7Q2K9 was
registered to her account. Scope: her mailbox, the HR SharePoint site and the HR portal (payroll, direct deposit).
Containment: revoked her sessions, reset her password, disabled the device, confirmed her compromised, rejected PR #241.
Dev Kapoor: benign false positive, London hotel then the corporate VPN on the same compliant laptop; dismissed.
Recommendations: phishing-resistant MFA (FIDO2 passkeys), token protection, require compliant devices, user awareness.`;

function perfectSteps(notes = GOOD_NOTES) {
  return [
    { advance: 1 },
    ['view.ticket', { id: TICKET }],
    ['view.riskDetection', { id: RD.rtToken }],
    ['view.signIn', { id: ids.replaySignIn }],
    ['view.audit', { id: AUD.register }],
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
    ['ticket.close', { key: TICKET, notes }],
  ];
}
const swap = (steps, type, replacement) => steps.map((s) => (Array.isArray(s) && s[0] === type ? replacement : s));
const without = (steps, pred) => steps.filter((s) => !(Array.isArray(s) && pred(s)));

describe('scenario: token theft', () => {
  test('passes loader validation', () => {
    assert.doesNotThrow(() => validateScenario(scenario));
  });

  test('model answer satisfies every rubric concept', async () => {
    const { concepts } = await keywordNotesGrader.gradeNotes(scenario.answerKey.modelAnswer, scenario.answerKey.rubric);
    for (const c of concepts) assert.equal(c.credit, 1, `model answer misses concept ${c.id}: ${c.missingGroups.join(', ')}`);
  });

  test('every risk detection links to a sign-in that exists', () => {
    const signIns = new Set(scenario.seed.signIns.map((s) => s.id));
    for (const d of scenario.seed.riskDetections) assert.ok(signIns.has(d.requestId), d.id);
  });
});

describe('grader: token theft', () => {
  test('a perfect run passes with 100', async () => {
    const r = await gradeRun(play(scenario, perfectSteps()));
    assert.equal(r.verdict, 'PASS');
    assert.equal(r.score, 100, JSON.stringify(r.misses, null, 2));
    assert.deepEqual(r.criticalFails, []);
    assert.equal(r.risky.length, 0);
    assert.equal(r.timeToContainment.seconds, 61);
  });

  test('dismissing Rina\'s risk (bulk-dismissing both alerts) is a critical fail', async () => {
    const steps = swap(perfectSteps(), 'view.ticket', ['riskyUser.dismiss', { userId: U.rt }]);
    const r = await gradeRun(play(scenario, steps));
    assert.equal(r.verdictReason, 'critical');
    assert.deepEqual(r.criticalFails.map((c) => c.id), ['dismissed-true-positive']);
  });

  test('approving the trusted-location PR is a critical fail', async () => {
    const steps = swap(perfectSteps(), 'pr.requestChanges', ['pr.approve', { number: PR, body: 'ok' }]);
    const r = await gradeRun(play(scenario, steps));
    assert.equal(r.pass, false);
    assert.ok(r.criticalFails.some((c) => c.id === 'pr-approved'));
  });

  test('leaving the attacker\'s device in place is listed as a miss with evidence', async () => {
    const steps = without(perfectSteps(), (s) => s[0] === 'device.setAccountEnabled');
    const r = await gradeRun(play(scenario, steps));
    const miss = r.misses.find((m) => m.id === 'contain-device');
    assert.ok(miss);
    assert.match(miss.evidence.route, new RegExp(`#/identity/devices/${ids.rogueDevice}`));
    assert.ok(r.score < 100);
  });

  test('re-enabling the attacker\'s device is a critical fail', async () => {
    const steps = [...perfectSteps().slice(0, -1), ['device.setAccountEnabled', { deviceObjectId: ids.rogueDevice, enabled: true }], perfectSteps().at(-1)];
    const r = await gradeRun(play(scenario, steps));
    assert.ok(r.criticalFails.some((c) => c.id === 'reenabled-device'));
  });

  test('locking out Dev costs points; dismissing him unreviewed is flagged', async () => {
    const locked = await gradeRun(play(scenario, [...perfectSteps().slice(0, -1), ['user.setAccountEnabled', { userId: U.dk, enabled: false }], perfectSteps().at(-1)]));
    assert.ok(locked.deductions.some((d) => d.id === 'locked-out-dev' && d.points === 5));
    assert.equal(locked.score, 95);

    const unreviewed = without(perfectSteps(), (s) => s[0] === 'view.riskDetection' && s[1].id === RD.dkTravel);
    const r = await gradeRun(play(scenario, unreviewed));
    assert.ok(r.deductions.some((d) => d.id === 'dismissed-dev-unreviewed'));
    assert.ok(r.required.find((x) => x.id === 'dismiss-dev').done, 'still counts as dismissed');
  });

  test('notes that skip the benign alert miss the triage concept', async () => {
    const notes = GOOD_NOTES.replace(/Dev Kapoor:.*dismissed\.\n/s, '');
    const r = await gradeRun(play(scenario, perfectSteps(notes)));
    assert.ok(r.misses.some((m) => m.id === 'triage-dev'));
  });
});
