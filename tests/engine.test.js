import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createEngine } from '../src/engine/engine.js';
import { validateScenario, ScenarioError } from '../src/engine/loader.js';
import { firstMatch } from '../src/engine/match.js';
import { play, miniScenario } from './helpers.js';

test('events at t=0 fire on first advance; later events wait for their offset', () => {
  const engine = play(miniScenario(), [{ advance: 1 }]);
  assert.equal(engine.select.tickets().length, 1);
  assert.equal(engine.select.messages('ops').length, 0);
  engine.clock.advance(60);
  assert.equal(engine.select.messages('ops').length, 1);
});

test('skipToNext jumps the clock to the next pending event', () => {
  const engine = play(miniScenario(), [{ skip: true }]);
  assert.equal(engine.clock.t, 0);
  engine.clock.skipToNext();
  assert.equal(engine.clock.t, 60);
  assert.equal(engine.select.messages('ops')[0].text, 'Status?');
  assert.equal(engine.clock.nextIn(), 60);
});

test('dispatch mutates state through handlers and logs the action with target and sim time', () => {
  const engine = play(miniScenario(), [{ advance: 30 }, ['user.revokeSessions', { userId: 'u1' }]]);
  const [entry] = engine.log;
  assert.equal(entry.type, 'user.revokeSessions');
  assert.equal(entry.target, 'u1');
  assert.equal(entry.t, 30);
  assert.equal(entry.at, '2026-01-01T09:00:30.000Z');
  assert.equal(engine.select.user('u1').signInSessionsValidFromDateTime, '2026-01-01T09:00:30.000Z');
  assert.equal(engine.select.audits()[0].activityDisplayName, 'Invalidate all refresh tokens for user');
});

test('view actions are logged but do not change state', () => {
  const engine = play(miniScenario(), [['view.signIn', { id: 'si-1' }]]);
  assert.equal(engine.log[0].target, 'si-1');
  assert.equal(engine.select.audits().length, 0);
});

test('invalid actions throw and are not logged', () => {
  const engine = play(miniScenario());
  assert.throws(() => engine.dispatch('authMethod.delete', { userId: 'u1', methodId: 'pw' }), /password method cannot be deleted/);
  assert.throws(() => engine.dispatch('nope.nope', {}), /Unknown action/);
  assert.equal(engine.log.length, 0);
});

test('selectors return copies, so apps cannot mutate state directly', () => {
  const engine = play(miniScenario());
  const u = engine.select.user('u1');
  u.accountEnabled = true;
  assert.equal(engine.select.user('u1').accountEnabled, false);
});

test('triggered events fire after a matching action; unless-guarded events are dropped', () => {
  const engine = play(miniScenario(), [{ advance: 1 }, ['chat.post', { channelId: 'ops', text: 'On it' }], { advance: 10 }]);
  const texts = engine.select.messages('ops').map((m) => m.text);
  assert.deepEqual(texts, ['On it', 'Thanks']);
  engine.clock.advance(200);
  const after = engine.select.messages('ops').map((m) => m.text);
  assert.ok(!after.includes('Still waiting'), 'nag suppressed because responder already posted');
});

test('closing the ticket finishes the scenario and freezes the world', () => {
  const engine = play(miniScenario(), [{ advance: 1 }, ['ticket.close', { key: 'T-1', notes: 'done' }]]);
  assert.equal(engine.finished, true);
  assert.equal(engine.closure.notes, 'done');
  assert.throws(() => engine.dispatch('user.revokeSessions', { userId: 'u1' }), /read-only/);
  assert.equal(engine.dispatch('view.user', { id: 'u1' }), null);
});

test('PR merge applies the PR effects through the same handlers', () => {
  const scn = miniScenario();
  scn.timeline.push({
    at: 5, type: 'pr.open',
    pr: { number: 7, title: 'x', author: 'p-boss', effects: [{ type: 'group.addMember', groupId: 'g1', userId: 'u1' }] },
  });
  const engine = play(scn, [{ advance: 5 }, ['pr.merge', { number: 7 }]]);
  assert.deepEqual(engine.select.group('g1').members, ['u1']);
  assert.equal(engine.log.at(-1).target, '7');
});

test('loader reports every problem in an invalid scenario', () => {
  const bad = miniScenario();
  bad.timeline.push({ at: 1, type: 'explode' });
  bad.answerKey.required.push({ id: 'x', label: 'x', points: 1, match: { type: 'user.teleport' } });
  bad.answerKey.weights.notes = 10;
  try {
    validateScenario(bad);
    assert.fail('expected ScenarioError');
  } catch (e) {
    assert.ok(e instanceof ScenarioError);
    assert.equal(e.problems.length, 3);
  }
});

test('matchers: payload subset, minLength, anyOf and allOf completion time', () => {
  const log = [
    { seq: 1, type: 'pr.comment', target: '7', payload: { body: 'ok' } },
    { seq: 2, type: 'pr.close', target: '7', payload: {} },
    { seq: 3, type: 'pr.comment', target: '7', payload: { body: 'This is a compromise, closing.' } },
  ];
  assert.equal(firstMatch(log, { type: 'pr.comment', minLength: { body: 10 } }).seq, 3);
  assert.equal(firstMatch(log, { allOf: [{ type: 'pr.close' }, { type: 'pr.comment', minLength: { body: 10 } }] }).seq, 3);
  assert.equal(firstMatch(log, { anyOf: [{ type: 'pr.requestChanges' }, { type: 'pr.close' }] }).seq, 2);
  assert.equal(firstMatch(log, { type: 'pr.*' }).seq, 1);
  assert.equal(firstMatch(log, { type: 'pr.approve' }), null);
});

test('createEngine rejects modules that fail validation', () => {
  assert.throws(() => createEngine({ id: 'x' }), ScenarioError);
});
