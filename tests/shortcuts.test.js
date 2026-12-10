import { test } from 'node:test';
import assert from 'node:assert/strict';
import { commandFor, stepSpeed, SHORTCUTS } from '../src/ui/shortcuts.js';

const apps = ['identity', 'tickets', 'chat', 'codereview', 'findings'];
const key = (k, extra = {}) => ({ key: k, target: { tagName: 'BODY' }, ...extra });

test('number keys switch tools in rail order; unknown numbers do nothing', () => {
  assert.deepEqual(commandFor(key('1'), { appIds: apps }), { cmd: 'app', id: 'identity' });
  assert.deepEqual(commandFor(key('5'), { appIds: apps }), { cmd: 'app', id: 'findings' });
  assert.equal(commandFor(key('6'), { appIds: apps }), null);
});

test('clock, briefing and help keys (case-insensitive letters, shifted symbols)', () => {
  assert.deepEqual(commandFor(key('p')), { cmd: 'pause' });
  assert.deepEqual(commandFor(key('P')), { cmd: 'pause' });
  assert.deepEqual(commandFor(key('n')), { cmd: 'skip' });
  assert.deepEqual(commandFor(key('+')), { cmd: 'faster' });
  assert.deepEqual(commandFor(key('=')), { cmd: 'faster' });
  assert.deepEqual(commandFor(key('-')), { cmd: 'slower' });
  assert.deepEqual(commandFor(key('b')), { cmd: 'briefing' });
  assert.deepEqual(commandFor(key('?')), { cmd: 'help' });
  assert.equal(commandFor(key('x')), null);
  assert.equal(commandFor(key('Enter')), null);
});

test('ignored while typing, while a dialog is open, and with modifier keys', () => {
  for (const tagName of ['INPUT', 'TEXTAREA', 'SELECT']) assert.equal(commandFor(key('p', { target: { tagName } })), null);
  assert.equal(commandFor(key('p', { target: { tagName: 'DIV', isContentEditable: true } })), null);
  assert.equal(commandFor(key('n'), { dialogOpen: true }), null);
  assert.equal(commandFor(key('1', { ctrlKey: true }), { appIds: apps }), null);
  assert.equal(commandFor(key('p', { metaKey: true })), null);
  assert.equal(commandFor(key('n', { altKey: true })), null);
});

test('speed steps stay within the available speeds', () => {
  const S = [0, 1, 2, 5, 10];
  assert.equal(stepSpeed(S, 1, 1), 2);
  assert.equal(stepSpeed(S, 10, 1), 10);
  assert.equal(stepSpeed(S, 1, -1), 0);
  assert.equal(stepSpeed(S, 0, -1), 0);
  assert.equal(stepSpeed(S, 3, 1), 2); // unknown current speed: treat as 1×
});

test('every documented shortcut has a label', () => {
  for (const s of SHORTCUTS) assert.ok(s.keys.length && s.label);
});

test('shortcuts still work after clicking a checkbox or button, but not in text inputs; held keys and IME composition are ignored', () => {
  assert.deepEqual(commandFor(key('p', { target: { tagName: 'INPUT', type: 'checkbox' } })), { cmd: 'pause' });
  assert.deepEqual(commandFor(key('p', { target: { tagName: 'INPUT', type: 'radio' } })), { cmd: 'pause' });
  assert.equal(commandFor(key('p', { target: { tagName: 'INPUT', type: 'search' } })), null);
  assert.equal(commandFor(key('p', { target: { tagName: 'INPUT' } })), null);
  assert.equal(commandFor(key('n', { repeat: true })), null);
  assert.equal(commandFor(key('n', { isComposing: true })), null);
});
