// Headless helpers: drive the real engine with the same dispatch calls the UI makes.
import { createEngine } from '../src/engine/engine.js';

/**
 * Play a list of steps against a fresh engine.
 * A step is [type, payload] to dispatch, { advance: seconds } to move the clock, or { skip: true }.
 */
export function play(scenario, steps = []) {
  const engine = createEngine(scenario, { wallClock: () => 0 });
  for (const step of steps) {
    if (Array.isArray(step)) engine.dispatch(step[0], step[1]);
    else if (step.advance) engine.clock.advance(step.advance);
    else if (step.skip) engine.clock.skipToNext();
  }
  return engine;
}

/** Steps that flag one target of each planted error in a scenario (optionally skipping some ids). */
export function flagSteps(scenario, { skip = [] } = {}) {
  return scenario.answerKey.findings
    .filter((f) => !skip.includes(f.id))
    .map((f) => {
      const [kind, ...rest] = f.targets[0].split(':');
      return ['finding.flag', { kind, id: rest.join(':'), label: f.label }];
    });
}

/** Insert steps just before the final ticket.close step. */
export function beforeClose(steps, extra) {
  const i = steps.findIndex((s) => Array.isArray(s) && s[0] === 'ticket.close');
  return [...steps.slice(0, i), ...extra, ...steps.slice(i)];
}

/** A tiny self-contained scenario for engine tests (independent of real scenario content). */
export function miniScenario() {
  return {
    id: 'mini',
    title: 'Mini',
    briefing: 'Test scenario',
    clock: { start: '2026-01-01T09:00:00Z', tz: 'UTC' },
    seed: {
      org: { displayName: 'Test Org', domain: 'test.example' },
      responder: { id: 'responder', displayName: 'You', userPrincipalName: 'you@test.example' },
      people: [{ id: 'p-boss', displayName: 'Boss' }],
      users: [
        {
          id: 'u1', displayName: 'User One', userPrincipalName: 'one@test.example', accountEnabled: false,
          authenticationMethods: [
            { id: 'pw', '@odata.type': '#microsoft.graph.passwordAuthenticationMethod' },
            { id: 'm1', '@odata.type': '#microsoft.graph.microsoftAuthenticatorAuthenticationMethod', displayName: 'Phone' },
          ],
        },
      ],
      groups: [{ id: 'g1', displayName: 'Group One', members: [] }],
      conditionalAccessPolicies: [],
      signIns: [{ id: 'si-1', createdDateTime: '2026-01-01T08:00:00Z', userId: 'u1' }],
      directoryAudits: [],
      chat: { channels: [{ id: 'ops', name: '#ops' }], messages: [] },
    },
    timeline: [
      { id: 'open', at: 0, type: 'ticket.create', ticket: { key: 'T-1', summary: 'Help' } },
      { id: 'ping', at: 60, type: 'chat.message', channel: 'ops', from: 'p-boss', text: 'Status?' },
      { id: 'nag', at: 120, type: 'chat.message', channel: 'ops', from: 'p-boss', text: 'Still waiting', unless: { type: 'chat.post' } },
      { id: 'reply', on: { type: 'chat.post', target: 'ops' }, delay: 10, type: 'chat.message', channel: 'ops', from: 'p-boss', text: 'Thanks' },
    ],
    answerKey: {
      passThreshold: 70,
      weights: { actions: 60, findings: 40 },
      required: [{ id: 'r1', label: 'Revoke', points: 10, match: { type: 'user.revokeSessions', target: 'u1' } }],
      findings: [{ id: 'f1', label: 'Odd sign-in', points: 40, targets: ['signIn:si-1'] }],
      modelAnswer: 'Model',
    },
  };
}
