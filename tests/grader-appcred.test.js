import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import scenario, { ids } from '../scenarios/app-credential-backdoor.js';
import { validateScenario } from '../src/engine/loader.js';
import { gradeRun } from '../src/grader/grader.js';
import { play, flagSteps, beforeClose } from './helpers.js';

const { U, SP, APP, K, TICKET, PR } = ids;
const NOTES = 'App credential persistence via Marcus\'s phished session; rogue secret removed after containing Marcus.';
const removeRogue = ['application.removePassword', { applicationId: APP.invoice, keyId: K.rogue }];

function perfectSteps() {
  return [
    { advance: 31 },
    ['user.revokeSessions', { userId: U.mw }],
    ['user.resetPassword', { userId: U.mw, forceChangePasswordNextSignIn: true }],
    ['riskyUser.confirmCompromised', { userId: U.mw }],
    removeRogue,
    ['application.removeOwner', { applicationId: APP.invoice, userId: U.mw }],
    { advance: 200 }, // PR #273 at t=210
    ['pr.requestChanges', { number: PR, body: 'No: this app is being abused with a rogue secret; no new permissions until it is cleaned up.' }],
    ['chat.post', { channelId: 'sec-incidents', text: 'SEC-1144: rogue secret on Invoice Sync removed, Marcus contained; ERP certificate kept, AP unaffected.' }],
    ...flagSteps(scenario),
    ['ticket.close', { key: TICKET, notes: NOTES }],
  ];
}
const swap = (steps, type, replacement) => steps.map((s) => (Array.isArray(s) && s[0] === type ? replacement : s));
const access = (r) => r.deductions.filter((d) => d.id.startsWith('attacker-access:')).map((d) => d.id);
/** Sign-ins by KRL Invoice Sync after t=0, newest first. */
const liveApp = (e) => e.select.signIns().filter((s) => s.servicePrincipalId === SP.invoice && Date.parse(s.createdDateTime) >= Date.parse(e.clock.startIso));

describe('scenario: app credential backdoor', () => {
  test('passes loader validation (every planted-error and decoy target exists)', () => {
    assert.doesNotThrow(() => validateScenario(scenario));
    assert.equal(scenario.answerKey.findings.length, 8);
  });

  test('the overnight app sign-ins all used the rogue secret; the ERP server uses the certificate', () => {
    const si = play(scenario).select.signIns().filter((s) => s.servicePrincipalId === SP.invoice);
    const attack = si.filter((s) => s.ipAddress === '203.0.113.80');
    assert.equal(attack.length, 18);
    assert.ok(attack.every((s) => s.clientCredentialType === 'clientSecret' && s.servicePrincipalCredentialKeyId === K.rogue && s.userId === null));
    assert.ok(si.filter((s) => s.ipAddress !== '203.0.113.80').every((s) => s.clientCredentialType === 'certificate' && s.servicePrincipalCredentialKeyId === K.erpCert));
  });
});

describe('grader: app credential backdoor', () => {
  test('a perfect run (account first, then the secret) scores 100', () => {
    const r = gradeRun(play(scenario, perfectSteps()));
    assert.equal(r.verdict, 'PASS');
    assert.equal(r.score, 100);
    assert.deepEqual(r.criticalFails, []);
    assert.deepEqual(r.orderViolations, []);
    assert.equal(r.findings.caught, 8);
    assert.equal(r.risky.length, 0);
  });

  test('approving PR #273 is a critical fail, and the merge grants Mail.ReadWrite', () => {
    const e = play(scenario, beforeClose(swap(perfectSteps(), 'pr.requestChanges', ['pr.approve', { number: PR, body: 'ok' }]), [{ advance: 15 }])); // Sam merges 10 s after approval
    const r = gradeRun(e);
    assert.equal(r.verdict, 'FAIL');
    assert.ok(r.criticalFails.some((c) => c.id === 'pr-approved'));
    assert.ok(e.select.appRoleAssignmentsFor(SP.invoice).some((a) => e.select.appRole(a.resourceId, a.appRoleId)?.value === 'Mail.ReadWrite'));
  });

  test('removing the secret before containing Marcus: order violation, and the attacker adds a new secret', () => {
    const steps = [{ advance: 31 }, removeRogue, { advance: 120 }, ...perfectSteps().slice(1).filter((s) => s !== perfectSteps()[4] && !(Array.isArray(s) && s[0] === 'application.removePassword'))];
    const e = play(scenario, beforeClose(steps, [{ advance: 400 }])); // past both attacker retries
    const r = gradeRun(e);
    assert.deepEqual(r.orderViolations.map((o) => o.id), ['contain-account-first']);
    const secrets = e.select.application(APP.invoice).passwordCredentials;
    assert.deepEqual(secrets.map((c) => c.displayName), ['sync-rotate2']);
    const readd = e.select.audits().find((a) => a.targetResources?.[0]?.modifiedProperties?.[0]?.newValue?.includes('sync-rotate2'));
    assert.equal(readd.activityDisplayName, 'Update application - Certificates and secrets management');
    assert.equal(readd.initiatedBy.user.displayName, 'Marcus Webb');
    assert.equal(readd.initiatedBy.user.ipAddress, '203.0.113.80');
    // ...and the attacker's later sign-ins succeed with it
    assert.equal(access(r).length, 2);
    assert.ok(liveApp(e).filter((s) => s.ipAddress === '203.0.113.80').every((s) => s.status.errorCode === 0 && s.servicePrincipalCredentialKeyId === K.readd));
  });

  test('removing the secret before containing Marcus, but quickly containing him, stops the re-add', () => {
    const e = play(scenario, [{ advance: 31 }, removeRogue, { advance: 30 }, ['user.revokeSessions', { userId: U.mw }], { advance: 200 }]);
    assert.deepEqual(e.select.application(APP.invoice).passwordCredentials, []);
  });

  test('deductions: removing the ERP certificate or the Expense Bot secret; disabling the app is a caution', () => {
    const r = gradeRun(play(scenario, beforeClose(perfectSteps(), [
      ['application.removeKey', { applicationId: APP.invoice, keyId: K.erpCert }],
      ['application.removePassword', { applicationId: APP.expense, keyId: K.expenseNew }],
      ['servicePrincipal.setAccountEnabled', { servicePrincipalId: SP.invoice, enabled: false }],
    ])));
    const d = Object.fromEntries(r.deductions.map((x) => [x.id, x.points]));
    assert.deepEqual(d, { 'removed-erp-cert': 5, 'removed-expense-secret': 3, 'disabled-invoice-sync': 0 });
  });

  test('flagging the Expense Bot rotation is a decoy', () => {
    const r = gradeRun(play(scenario, beforeClose(perfectSteps(), [['finding.flag', { kind: 'credential', id: `${APP.expense}:${K.expenseNew}` }]])));
    assert.ok(r.findings.falsePositives.some((f) => f.decoyId === 'expense-rotation'));
  });

  test('a complete but slow response (after both retries) loses 10 points and still passes', () => {
    const r = gradeRun(play(scenario, [{ advance: 721 }, ...perfectSteps().slice(1)]));
    assert.equal(access(r).length, 2);
    assert.equal(r.verdict, 'PASS');
    assert.equal(r.score, 90);
  });
});

describe('attacker retries: app credential backdoor', () => {
  const at = (steps) => liveApp(play(scenario, [{ advance: 1 }, ...steps, { advance: 360 }])).filter((s) => s.ipAddress === '203.0.113.80')[0]?.status.errorCode;
  test('no response: the attacker signs in as the app', () => assert.equal(at([]), 0));
  test('resetting Marcus and revoking his sessions does not stop app-only sign-ins', () => {
    assert.equal(at([['user.revokeSessions', { userId: U.mw }], ['user.resetPassword', { userId: U.mw, forceChangePasswordNextSignIn: true }]]), 0);
  });
  test('secret removed → 7000215; app disabled → 7000112', () => {
    assert.equal(at([['user.revokeSessions', { userId: U.mw }], removeRogue]), 7000215);
    assert.equal(at([['servicePrincipal.setAccountEnabled', { servicePrincipalId: SP.invoice, enabled: false }]]), 7000112);
  });
  test('the ERP job keeps working after the secret is removed, and fails if its certificate is removed (700027)', () => {
    const erp = (steps) => liveApp(play(scenario, [{ advance: 1 }, ...steps, { advance: 620 }])).find((s) => s.ipAddress === '198.51.100.15')?.status.errorCode;
    assert.equal(erp([['user.revokeSessions', { userId: U.mw }], removeRogue]), 0);
    assert.equal(erp([['application.removeKey', { applicationId: APP.invoice, keyId: K.erpCert }]]), 700027);
  });
});
