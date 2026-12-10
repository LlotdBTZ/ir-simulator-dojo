import { test } from 'node:test';
import assert from 'node:assert/strict';
import { play } from './helpers.js';
import { snapshot, restore, checkSnapshot, SAVE_VERSION } from '../src/engine/persist.js';
import { gradeRun } from '../src/grader/grader.js';
import s1, { ids as i1 } from '../scenarios/mfa-fatigue.js';
import s2, { ids as i2 } from '../scenarios/oauth-consent-phishing.js';

const opts = { wallClock: () => 0 };
const stripWall = (log) => log.map(({ wall, ...rest }) => rest);

/** Everything a player can see: every zero-argument selector, plus the log and background sign-ins. */
function visibleState(engine) {
  const out = {};
  for (const [name, fn] of Object.entries(engine.select)) if (typeof fn === 'function' && fn.length === 0) out[name] = fn();
  return { select: out, log: stripWall(engine.log), background: engine.background, t: engine.clock.t, finished: engine.finished };
}

function roundTrip(scenario, steps) {
  const original = play(scenario, steps);
  const snap = JSON.parse(JSON.stringify(snapshot(original, { drafts: { x: 'draft' } })));
  return { original, snap, restored: restore(scenario, snap, opts) };
}

const MO = i1.U.mo;
const s1Steps = [
  { advance: 45 },
  ['view.user', { id: MO }],
  ['user.revokeSessions', { userId: MO }],
  { advance: 75 },
  ['finding.flag', { kind: 'user', id: MO, label: 'Marisol' }],
  ['finding.note', { kind: 'user', id: MO, reason: 'Approved a push she did not start' }],
  ['chat.post', { channelId: 'it-ops', text: 'Investigating HD-4127, please hold any changes to her account.' }],
  { advance: 300 }, // past the first attacker retry (t=360) and the chat reactions
  ['user.setAccountEnabled', { userId: MO, enabled: true }], // too early: the next retry succeeds
  { advance: 330.4 },
];

test('a restored session matches the original: world, chat, log, attacker retries and clock', () => {
  const { original, snap, restored } = roundTrip(s1, s1Steps);
  assert.equal(snap.v, SAVE_VERSION);
  assert.equal(snap.drafts.x, 'draft');
  assert.ok(original.background.length === 2 && original.background[1].success, 'the scenario actually reacted (retry 2 succeeded)');
  assert.deepEqual(visibleState(restored), visibleState(original));
});

test('a restored session grades exactly like the original once both are closed', () => {
  const { original, restored } = roundTrip(s1, s1Steps);
  const close = ['ticket.close', { key: i1.TICKET, notes: 'Contained.' }];
  original.dispatch(...close);
  restored.dispatch(...close);
  const strip = (r) => JSON.parse(JSON.stringify(r));
  assert.deepEqual(strip(gradeRun(restored)), strip(gradeRun(original)));
});

test('triggered timeline events (with delays after an action) replay too', () => {
  // Rejecting the PR makes the teammate reply and close it after a delay
  const { original, restored } = roundTrip(s2, [
    { advance: 400 },
    ['servicePrincipal.setAccountEnabled', { servicePrincipalId: i2.SP.bad, enabled: false }],
    { advance: 10 },
  ]);
  assert.deepEqual(visibleState(restored), visibleState(original));
});

test('snapshots for another scenario, another version, or damaged data are rejected', () => {
  const snap = snapshot(play(s1, [{ advance: 5 }]));
  assert.throws(() => checkSnapshot(snap, s2), /not "oauth-consent-phishing"/);
  assert.throws(() => checkSnapshot({ ...snap, v: 0 }, s1), /older version/);
  assert.throws(() => checkSnapshot({ ...snap, actions: null }, s1), /damaged/);
  assert.throws(() => checkSnapshot(null, s1), /No saved progress/);
});

test('an action that no longer applies makes restore throw instead of silently diverging', () => {
  const snap = JSON.parse(JSON.stringify(snapshot(play(s1, [{ advance: 5 }, ['user.revokeSessions', { userId: MO }]]))));
  snap.actions[0].payload.userId = 'no-such-user';
  assert.throws(() => restore(s1, snap, opts));
});

test('a long clock jump fires each event at its own due time, not at the end of the jump', () => {
  const e = play(s1, [{ advance: 1000 }]);
  assert.deepEqual(e.background.map((b) => b.t), [360, 720]);
  const start = Date.parse(e.clock.startIso);
  assert.deepEqual(e.background.map((b) => (Date.parse(b.at) - start) / 1000), [360, 720]);
  assert.equal(e.clock.t, 1000);
});

test('a finished run restores as finished and grades the same, so results survive a reload', () => {
  const original = play(s1, [...s1Steps, ['ticket.close', { key: i1.TICKET, notes: 'Contained.' }]]);
  const restored = restore(s1, JSON.parse(JSON.stringify(snapshot(original, { finished: true }))), opts);
  assert.equal(restored.finished, true);
  const strip = (r) => JSON.parse(JSON.stringify(r));
  assert.deepEqual(strip(gradeRun(restored)), strip(gradeRun(original)));
});

test('saves are validated entry by entry, and a save from a changed scenario is refused', async () => {
  const { scenarioFingerprint } = await import('../src/engine/persist.js');
  const snap = JSON.parse(JSON.stringify(snapshot(play(s1, [{ advance: 5 }, ['user.revokeSessions', { userId: MO }]]))));
  for (const bad of [[null], [{}], [{ type: 'x', t: -1 }], [{ type: 'x', t: 1, payload: [] }], [{ type: 7, t: 1 }]]) {
    assert.throws(() => checkSnapshot({ ...snap, actions: bad }, s1), /damaged/);
  }
  assert.equal(scenarioFingerprint(s1), snap.fingerprint);
  const changed = structuredClone(s1);
  changed.timeline[0] = { ...changed.timeline[0], at: (changed.timeline[0].at ?? 0) + 1 };
  assert.notEqual(scenarioFingerprint(changed), snap.fingerprint);
  assert.throws(() => restore(changed, snap, opts), /changed since/);
});
