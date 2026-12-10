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
  assert.equal(engine.select.audits()[0].activityDisplayName, 'Update StsRefreshTokenValidFrom Timestamp');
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
  bad.answerKey.weights.findings = 10;
  bad.answerKey.findings.push({ id: 'f2', label: 'Ghost', points: 0, targets: ['signIn:does-not-exist'] });
  try {
    validateScenario(bad);
    assert.fail('expected ScenarioError');
  } catch (e) {
    assert.ok(e instanceof ScenarioError);
    assert.equal(e.problems.length, 5); // event type, action type, weights sum, missing target, findings points sum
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

// ---------------- Enterprise applications and consent ----------------
function appScenario() {
  const scn = miniScenario();
  scn.seed.servicePrincipals = [
    { id: 'sp-bad', appId: 'app-bad', displayName: 'Bad App', verifiedPublisher: null, requestedScopes: ['Mail.Read', 'Mail.Send'] },
    { id: 'sp-graph', appId: 'graph', displayName: 'Graph API' },
  ];
  scn.seed.oauth2PermissionGrants = [
    { id: 'grant-1', clientId: 'sp-bad', consentType: 'Principal', principalId: 'u1', resourceId: 'sp-graph', scope: 'Mail.Read offline_access' },
  ];
  return scn;
}

test('disabling an enterprise app is logged and audited', () => {
  const engine = play(appScenario(), [['servicePrincipal.setAccountEnabled', { servicePrincipalId: 'sp-bad', enabled: false }]]);
  assert.equal(engine.select.servicePrincipal('sp-bad').accountEnabled, false);
  assert.equal(engine.log[0].target, 'sp-bad');
  assert.equal(engine.select.audits()[0].activityDisplayName, 'Update service principal');
});

test('revoking a delegated permission grant removes it', () => {
  const engine = play(appScenario(), [['oauth2Grant.delete', { grantId: 'grant-1' }]]);
  assert.deepEqual(engine.select.grantsFor('sp-bad'), []);
  assert.equal(engine.log[0].target, 'grant-1');
  assert.equal(engine.select.audits()[0].activityDisplayName, 'Remove delegated permission grant');
  assert.throws(() => engine.dispatch('oauth2Grant.delete', { grantId: 'grant-1' }), /Unknown permission grant/);
});

test('admin consent creates one tenant-wide (AllPrincipals) grant', () => {
  const engine = play(appScenario(), [['servicePrincipal.grantAdminConsent', { servicePrincipalId: 'sp-bad' }]]);
  const all = engine.select.grantsFor('sp-bad').filter((g) => g.consentType === 'AllPrincipals');
  assert.equal(all.length, 1);
  assert.equal(all[0].resourceId, 'sp-graph');
  assert.match(all[0].scope, /Mail\.Send/);
  assert.throws(() => engine.dispatch('servicePrincipal.grantAdminConsent', { servicePrincipalId: 'sp-bad' }), /already been granted/);
});

test('deleting an enterprise app also removes its grants', () => {
  const engine = play(appScenario(), [['servicePrincipal.delete', { servicePrincipalId: 'sp-bad' }]]);
  assert.equal(engine.select.servicePrincipal('sp-bad'), undefined);
  assert.deepEqual(engine.select.grants(), []);
});

test('user consent policy changes, directly or through a merged PR effect', () => {
  const scn = appScenario();
  assert.equal(play(scn).select.consentPolicy(), 'all');
  assert.equal(play(scn, [['tenant.setUserConsent', { policy: 'none' }]]).select.consentPolicy(), 'none');
  scn.timeline.push({ at: 5, type: 'pr.open', pr: { number: 9, title: 'harden', author: 'p-boss', effects: [{ type: 'tenant.setUserConsent', policy: 'verifiedLow' }] } });
  const engine = play(scn, [{ advance: 5 }, ['pr.merge', { number: 9 }]]);
  assert.equal(engine.select.consentPolicy(), 'verifiedLow');
  assert.throws(() => engine.dispatch('tenant.setUserConsent', { policy: 'whatever' }), /Unknown consent policy/);
});

// ---------------- Identity Protection and devices ----------------
function riskScenario() {
  const scn = miniScenario();
  scn.seed.riskyUsers = [{ id: 'u1', userPrincipalName: 'one@test.example', userDisplayName: 'User One', riskLevel: 'medium', riskState: 'atRisk', riskDetail: 'none' }];
  scn.seed.riskDetections = [
    { id: 'rd-1', userId: 'u1', riskEventType: 'unlikelyTravel', riskLevel: 'medium', riskState: 'atRisk', detectedDateTime: '2026-01-01T08:00:00Z' },
    { id: 'rd-2', userId: 'u1', riskEventType: 'anomalousToken', riskLevel: 'high', riskState: 'remediated', detectedDateTime: '2026-01-01T08:05:00Z' },
  ];
  scn.seed.devices = [{ id: 'dev-1', deviceId: 'd-1', displayName: 'DESKTOP-TEST', trustType: 'Workplace', registeredOwners: ['u1'] }];
  return scn;
}

test('confirming a user compromised raises their risk and is audited', () => {
  const engine = play(riskScenario(), [['riskyUser.confirmCompromised', { userId: 'u1' }]]);
  const ru = engine.select.riskyUser('u1');
  assert.equal(ru.riskState, 'confirmedCompromised');
  assert.equal(ru.riskLevel, 'high');
  assert.equal(engine.log[0].target, 'u1');
  assert.equal(engine.select.audits()[0].activityDisplayName, 'ConfirmAccountCompromised');
});

test('dismissing user risk closes only that user\'s open detections', () => {
  const engine = play(riskScenario(), [['riskyUser.dismiss', { userId: 'u1' }]]);
  assert.equal(engine.select.riskyUser('u1').riskState, 'dismissed');
  assert.equal(engine.select.riskDetection('rd-1').riskState, 'dismissed');
  assert.equal(engine.select.riskDetection('rd-2').riskState, 'remediated');
  assert.throws(() => engine.dispatch('riskyUser.dismiss', { userId: 'nobody' }), /no Identity Protection risk record/);
});

test('devices can be disabled and deleted, each audited', () => {
  const engine = play(riskScenario(), [['device.setAccountEnabled', { deviceObjectId: 'dev-1', enabled: false }]]);
  assert.equal(engine.select.device('dev-1').accountEnabled, false);
  assert.equal(engine.select.devicesForUser('u1').length, 1);
  engine.dispatch('device.delete', { deviceObjectId: 'dev-1' });
  assert.equal(engine.select.device('dev-1'), undefined);
  assert.deepEqual(engine.select.audits().map((a) => a.activityDisplayName).slice(0, 2), ['Delete device', 'Update device']);
  assert.equal(engine.log.at(-1).target, 'dev-1');
});

// ---------------- Finding flags ----------------
test('flagging and unflagging evidence is logged with a kind:id target', () => {
  const engine = play(miniScenario(), [['finding.flag', { kind: 'signIn', id: 'si-1', label: 'Odd sign-in' }]]);
  assert.equal(engine.log[0].target, 'signIn:si-1');
  assert.ok(engine.select.isFlagged('signIn', 'si-1'));
  assert.throws(() => engine.dispatch('finding.flag', { kind: 'signIn', id: 'si-1' }), /Already flagged/);
  assert.throws(() => engine.dispatch('finding.flag', { kind: 'spaceship', id: 'x' }), /Unknown finding kind/);
  engine.dispatch('finding.unflag', { kind: 'signIn', id: 'si-1' });
  assert.equal(engine.select.flags().length, 0);
  assert.equal(engine.log.at(-1).target, 'signIn:si-1');
});

test('timeline chat messages and comments use their event id, so they can be flagged', () => {
  const engine = play(miniScenario(), [{ advance: 60 }]);
  assert.equal(engine.select.messages('ops')[0].id, 'ping');
});

test('a flag can carry a one-line reason, which is logged and capped at 160 characters', () => {
  const engine = play(miniScenario(), [
    ['finding.flag', { kind: 'signIn', id: 'si-1' }],
    ['finding.note', { kind: 'signIn', id: 'si-1', reason: `  Odd IP ${'x'.repeat(300)}` }],
  ]);
  const [flag] = engine.select.flags();
  assert.equal(flag.reason.length, 160);
  assert.ok(flag.reason.startsWith('Odd IP'));
  assert.equal(engine.log.at(-1).target, 'signIn:si-1');
  assert.throws(() => engine.dispatch('finding.note', { kind: 'audit', id: 'nope', reason: 'x' }), /Flag the evidence before/);
});

// ---------------- Directory roles and CA state ----------------
function roleScenario() {
  const scn = miniScenario();
  scn.seed.roleDefinitions = [{ id: 'role-ga', displayName: 'Global Administrator', isBuiltIn: true, isPrivileged: true }];
  scn.seed.roleAssignments = [{ id: 'ra-1', principalId: 'u1', roleDefinitionId: 'role-ga', directoryScopeId: '/', assignmentType: 'Assigned', startDateTime: '2026-01-01T00:00:00Z', endDateTime: null }];
  scn.seed.roleEligibilities = [{ id: 're-1', principalId: 'u1', roleDefinitionId: 'role-ga', directoryScopeId: '/', startDateTime: '2026-01-01T00:00:00Z', endDateTime: null }];
  scn.seed.conditionalAccessPolicies = [{ id: 'ca-1', displayName: 'CA1', state: 'disabled', conditions: { users: {} }, grantControls: { builtInControls: ['mfa'] } }];
  return scn;
}

test('removing a role assignment or eligibility is logged and audited', () => {
  const engine = play(roleScenario(), [['role.removeAssignment', { assignmentId: 'ra-1' }], ['role.removeEligibility', { eligibilityId: 're-1' }]]);
  assert.deepEqual(engine.select.assignmentsFor('role-ga'), []);
  assert.deepEqual(engine.select.eligibilitiesForPrincipal('u1'), []);
  assert.deepEqual(engine.log.map((e) => e.target), ['ra-1', 're-1']);
  assert.deepEqual(engine.select.audits().map((a) => a.activityDisplayName), ['Remove eligible member from role in PIM completed (permanent)', 'Remove member from role']);
  assert.throws(() => engine.dispatch('role.removeAssignment', { assignmentId: 'ra-1' }), /Unknown role assignment/);
});

test('a CA policy state can be changed (and is audited with old and new values)', () => {
  const engine = play(roleScenario(), [['ca.setState', { policyId: 'ca-1', state: 'enabled' }]]);
  assert.equal(engine.select.policy('ca-1').state, 'enabled');
  assert.equal(engine.select.audits()[0].targetResources[0].modifiedProperties[0].newValue, '"enabled"');
  assert.throws(() => engine.dispatch('ca.setState', { policyId: 'ca-1', state: 'enabled' }), /already enabled/);
  assert.throws(() => engine.dispatch('ca.setState', { policyId: 'ca-1', state: 'sideways' }), /Unknown policy state/);
});

// ---------------- Background sign-in attempts (signIn.add) ----------------
function retryScenario() {
  const scn = miniScenario();
  scn.timeline.push({
    id: 'attacker-retry', at: 100, type: 'signIn.add',
    signIn: { userId: 'u1', userDisplayName: 'User One', ipAddress: '203.0.113.9', status: { errorCode: 0, failureReason: null }, authenticationDetails: [{ authenticationMethod: 'Previously satisfied', succeeded: true }] },
    variants: [
      { if: { type: 'user.revokeSessions', target: 'u1' }, signIn: { status: { errorCode: 50173, failureReason: 'The provided grant has expired due to it being revoked.' } } },
      { if: { type: 'user.setAccountEnabled', target: 'u1' }, skip: true },
    ],
  });
  return scn;
}

test('a background sign-in succeeds when the responder has not acted, at the sim time it fires', () => {
  const engine = play(retryScenario(), [{ advance: 100 }]);
  const s = engine.select.signIn('si-live-attacker-retry');
  assert.equal(s.status.errorCode, 0);
  assert.equal(s.createdDateTime, '2026-01-01T09:01:40.000Z');
  assert.equal(s.authenticationDetails[0].authenticationStepDateTime, '2026-01-01T09:01:40.000Z');
  assert.equal(engine.select.signIns()[0].id, 'si-live-attacker-retry', 'newest first');
});

test('the first matching variant decides the outcome; skip means the attempt never happens', () => {
  const revoked = play(retryScenario(), [['user.revokeSessions', { userId: 'u1' }], { advance: 100 }]);
  assert.equal(revoked.select.signIn('si-live-attacker-retry').status.errorCode, 50173);
  assert.equal(revoked.select.signIn('si-live-attacker-retry').ipAddress, '203.0.113.9', 'unpatched fields kept');
  const skipped = play(retryScenario(), [['user.setAccountEnabled', { userId: 'u1', enabled: true }], { advance: 100 }]);
  assert.equal(skipped.select.signIn('si-live-attacker-retry'), undefined);
});

test('flags on evidence that only appeared during play are listed but not scored', async () => {
  const { gradeRun } = await import('../src/grader/grader.js');
  const engine = play(retryScenario(), [{ advance: 100 }, ['finding.flag', { kind: 'signIn', id: 'si-live-attacker-retry' }], ['ticket.close', { key: 'T-1', notes: 'x' }]]);
  const r = gradeRun(engine);
  assert.equal(r.findings.falsePositives.length, 1);
  assert.ok(r.findings.falsePositives[0].neutral);
  assert.equal(r.findings.penalty, 0);
  assert.ok(!r.misses.some((m) => m.kind === 'false-positive'));
});

test('matchers: `latest` judges only the most recent entry with the same type and target', async () => {
  const { firstMatch } = await import('../src/engine/match.js');
  const log = [
    { seq: 1, type: 'user.setAccountEnabled', target: 'u1', payload: { enabled: true } },
    { seq: 2, type: 'user.setAccountEnabled', target: 'u2', payload: { enabled: true } },
    { seq: 3, type: 'user.setAccountEnabled', target: 'u1', payload: { enabled: false } },
  ];
  const enabledNow = (id) => ({ type: 'user.setAccountEnabled', target: id, payload: { enabled: true }, latest: true });
  assert.equal(firstMatch(log, enabledNow('u1')), null);
  assert.equal(firstMatch(log, enabledNow('u2'))?.seq, 2);
  assert.equal(firstMatch(log, { ...enabledNow('u1'), latest: undefined })?.seq, 1, 'without latest, history counts');
  assert.equal(firstMatch(log, enabledNow('u3')), null);
});

test('matchers: `latest` with `among` and `by` judges a setting changed by a pair of actions', async () => {
  const { firstMatch } = await import('../src/engine/match.js');
  const removedNow = (userId) => ({ type: 'group.removeMember', target: 'g1', payload: { userId }, latest: { among: ['group.addMember', 'group.removeMember'], by: ['userId'] } });
  const log = [
    { seq: 1, type: 'group.removeMember', target: 'g1', payload: { userId: 'a' } },
    { seq: 2, type: 'group.removeMember', target: 'g1', payload: { userId: 'b' } },
    { seq: 3, type: 'group.addMember', target: 'g1', payload: { userId: 'a' } }, // a is back in
    { seq: 4, type: 'group.addMember', target: 'g2', payload: { userId: 'b' } }, // another group
  ];
  assert.equal(firstMatch(log, removedNow('a')), null);
  assert.equal(firstMatch(log, removedNow('b'))?.seq, 2);
  assert.equal(firstMatch(log, removedNow('c')), null);
});

// ---------------- App registrations, credentials, application permissions, effect events ----------------
function regScenario() {
  const scn = miniScenario();
  scn.seed.users.push({ id: 'dev', displayName: 'Dev One', userPrincipalName: 'dev@test.example' });
  scn.seed.servicePrincipals = [
    { id: 'sp-app', appId: 'app-1', displayName: 'Sync App' },
    { id: 'sp-graph', appId: 'graph', displayName: 'Microsoft Graph', appRoles: [{ id: 'role-mail', value: 'Mail.Read', displayName: 'Read mail in all mailboxes' }, { id: 'role-mailrw', value: 'Mail.ReadWrite', displayName: 'Read and write mail in all mailboxes' }] },
  ];
  scn.seed.applications = [{
    id: 'app-obj', appId: 'app-1', displayName: 'Sync App', owners: ['dev'],
    passwordCredentials: [{ keyId: 'k-secret', displayName: 'rogue', hint: 'Xy~', startDateTime: '2026-01-01T03:00:00Z', endDateTime: '2028-01-01T03:00:00Z' }],
    keyCredentials: [{ keyId: 'k-cert', displayName: 'erp', type: 'AsymmetricX509Cert', usage: 'Verify', customKeyIdentifier: 'ABCD', startDateTime: '2026-01-01T00:00:00Z', endDateTime: '2027-01-01T00:00:00Z' }],
  }];
  scn.seed.appRoleAssignments = [{ id: 'ara-1', principalId: 'sp-app', resourceId: 'sp-graph', appRoleId: 'role-mail', createdDateTime: '2025-01-01T00:00:00Z' }];
  return scn;
}

test('app registrations: remove a secret, a certificate and an owner, with Microsoft Learn audit activity names', () => {
  const engine = play(regScenario(), [
    ['application.removePassword', { applicationId: 'app-obj', keyId: 'k-secret' }],
    ['application.removeKey', { applicationId: 'app-1', keyId: 'k-cert' }], // by appId works too
    ['application.removeOwner', { applicationId: 'app-obj', userId: 'dev' }],
  ]);
  const app = engine.select.application('app-obj');
  assert.deepEqual([app.passwordCredentials.length, app.keyCredentials.length, app.owners.length], [0, 0, 0]);
  const audits = engine.select.audits().filter((a) => a.live).map((a) => a.activityDisplayName);
  assert.deepEqual(audits, ['Remove owner from application', 'Update application - Certificates and secrets management', 'Update application - Certificates and secrets management']);
  assert.deepEqual(engine.log.map((e) => e.target), ['app-obj:k-secret', 'app-obj:k-cert', 'app-obj']);
  assert.throws(() => engine.dispatch('application.removePassword', { applicationId: 'app-obj', keyId: 'k-secret' }), /No client secret/);
  assert.throws(() => engine.dispatch('application.removeOwner', { applicationId: 'nope', userId: 'dev' }), /Unknown app registration/);
});

test('application permissions: resolve, remove and add app role assignments', () => {
  const engine = play(regScenario(), [['servicePrincipal.removeAppRoleAssignment', { assignmentId: 'ara-1' }]]);
  assert.equal(engine.select.appRoleAssignmentsFor('sp-app').length, 0);
  assert.equal(engine.select.audits()[0].activityDisplayName, 'Remove app role assignment from service principal');
  const e2 = play(regScenario());
  assert.equal(e2.select.appRole('sp-graph', 'role-mail').value, 'Mail.Read');
  assert.throws(() => e2.dispatch('servicePrincipal.addAppRoleAssignment', { servicePrincipalId: 'sp-app', resourceId: 'sp-graph', appRoleId: 'role-mail' }), /already has Mail.Read/);
});

test('effect events apply actions as someone else, write audits, and can be guarded with unless', () => {
  const scn = regScenario();
  scn.seed.people.push({ id: 'attacker', displayName: 'Dev One', userPrincipalName: 'dev@test.example', ipAddress: '203.0.113.9' });
  scn.timeline.push({
    id: 'readd', on: { type: 'application.removePassword' }, delay: 30, type: 'effect', from: 'attacker',
    effects: [{ type: 'application.addPassword', applicationId: 'app-obj', keyId: 'k-new', displayName: 'rogue-2', endDateTime: '2028-06-01T00:00:00Z' }],
    unless: { type: 'user.revokeSessions', target: 'dev' },
  });
  const e = play(scn, [['application.removePassword', { applicationId: 'app-obj', keyId: 'k-secret' }], { advance: 40 }]);
  assert.deepEqual(e.select.application('app-obj').passwordCredentials.map((c) => c.keyId), ['k-new']);
  const audit = e.select.audits()[0];
  assert.equal(audit.initiatedBy.user.ipAddress, '203.0.113.9');
  assert.ok(e.log.every((x) => x.type !== 'application.addPassword'), 'effects are not responder actions');
  const guarded = play(scn, [['user.revokeSessions', { userId: 'dev' }], ['application.removePassword', { applicationId: 'app-obj', keyId: 'k-secret' }], { advance: 40 }]);
  assert.deepEqual(guarded.select.application('app-obj').passwordCredentials, []);
});

test('loader: effect events need known action types; new evidence kinds are flaggable', () => {
  const bad = regScenario();
  bad.timeline.push({ id: 'x', at: 5, type: 'effect', effects: [{ type: 'application.teleport' }] });
  assert.throws(() => validateScenario(bad), (e) => e.problems.some((p) => p.includes('unknown action type "application.teleport"')));
  const engine = play(regScenario(), [
    ['finding.flag', { kind: 'credential', id: 'app-obj:k-secret' }],
    ['finding.flag', { kind: 'application', id: 'app-obj' }],
    ['finding.flag', { kind: 'appRoleAssignment', id: 'ara-1' }],
  ]);
  assert.equal(engine.select.flags().length, 3);
});

test('Temporary Access Pass: detail shows lifetime and use; validity follows startDateTime and lifetimeInMinutes', async () => {
  const { methodDetail, tapValidity } = await import('../src/ui/format.js');
  const tap = { '@odata.type': '#microsoft.graph.temporaryAccessPassAuthenticationMethod', startDateTime: '2026-11-09T13:12:30Z', lifetimeInMinutes: 480, isUsableOnce: false };
  assert.equal(methodDetail(tap), '8 h, multi-use');
  assert.equal(methodDetail({ ...tap, lifetimeInMinutes: 45, isUsableOnce: true }), '45 min, one-time');
  assert.deepEqual(tapValidity(tap, '2026-11-09T14:30:00Z'), { state: 'active', until: '2026-11-09T21:12:30.000Z' });
  assert.equal(tapValidity(tap, '2026-11-09T21:12:30Z').state, 'expired');
  assert.equal(tapValidity(tap, '2026-11-09T13:00:00Z').state, 'notYetValid');
});

test('signInActivity: last interactive, non-interactive and successful sign-ins follow the log and seeded history', () => {
  const scn = miniScenario();
  scn.seed.users[0].signInActivity = { lastSuccessfulSignInDateTime: '2025-12-01T10:00:00Z' };
  scn.seed.signIns.push(
    { id: 'a', createdDateTime: '2025-11-20T09:00:00Z', userId: 'u1', isInteractive: true, status: { errorCode: 0 } },
    { id: 'b', createdDateTime: '2026-01-02T07:00:00Z', userId: 'u1', isInteractive: true, status: { errorCode: 50126 } },
    { id: 'c', createdDateTime: '2025-12-15T07:00:00Z', userId: 'u1', isInteractive: false, status: { errorCode: 0 } },
  );
  const a = play(scn).select.signInActivity('u1');
  assert.equal(a.lastSignInDateTime, '2026-01-02T07:00:00Z', 'failures count as interactive sign-ins');
  assert.equal(a.lastNonInteractiveSignInDateTime, '2025-12-15T07:00:00Z');
  assert.equal(a.lastSuccessfulSignInDateTime, '2025-12-15T07:00:00Z', 'newer than the seeded value, and failures don\'t count');
  assert.deepEqual(play(scn).select.signInActivity('nobody'), { lastSignInDateTime: null, lastNonInteractiveSignInDateTime: null, lastSuccessfulSignInDateTime: null });
});
