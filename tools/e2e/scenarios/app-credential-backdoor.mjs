// Scenario 6 playtests: a perfect run (contain Marcus, then remove the rogue secret), and a run that approves PR #273 and flags a decoy.
import { flagAllPlanted, flagDecoy } from '../flags.mjs';

const NOTES = `Summary: app credential persistence. Marcus Webb's session was captured by a phishing proxy (203.0.113.80, Lisbon) and replayed at 23:38; at 23:47 his account added a client secret "sync-rotate" to KRL Invoice Sync, which he owns. From 23:55 the attacker signed in as the app with that secret (credential key ID matches) and used Mail.Read (Application) to read 41 mailboxes.

Containment: revoked Marcus's sessions, reset his password and confirmed him compromised first, then removed the rogue secret and removed Marcus as an owner. Kept the ERP certificate so invoice processing continues. Rejected PR #273.

Recommendations: scope Mail.Read to the AP mailbox, certificates or managed identities instead of secrets, restrict app ownership, alert on credential changes and new service principal sign-in IPs, phishing-resistant MFA for developers.`;

async function start(b) {
  await b.run(`await click('start-app-credential-backdoor'); await click('start-scenario'); await wait(200);`);
  await b.run(`await click('ticket-row-SEC-1144');`);
  return b.run(`
    const s = window.__dojo.engine.select;
    const app = s.applications().find((a) => a.displayName === 'KRL Invoice Sync');
    return {
      mw: s.users().find((u) => u.userPrincipalName.startsWith('marcus.webb@')).id,
      invoice: app.id,
      erpKey: app.keyCredentials[0].keyId,
      rogueAudit: s.audits().find((a) => a.activityDisplayName.startsWith('Update application') && a.initiatedBy.user?.ipAddress === '203.0.113.80').id,
    };`);
}

async function playPerfect(b, shot) {
  const ids = await start(b);

  // Investigate: service principal sign-ins from the unfamiliar IP, then the credential they used
  await b.run(`await click('nav-identity'); await click('idc-signins');
    const kind = $('[data-key="si-f-kind"]'); kind.value = 'serviceprincipal'; kind.dispatchEvent(new Event('change', { bubbles: true })); await wait(80);
    type($('[data-key="si-f-ip"]'), '203.0.113.80'); await wait(80);
    const row = await until(() => $$('tbody tr').find((r) => r.textContent.includes('KRL Invoice Sync')));
    row.click(); await wait(100);`);
  await shot('app-signin');
  await b.run(`await go('#/identity/appreg/${ids.invoice}/credentials');`);
  await shot('app-credentials');
  await b.run(`await go('#/identity/audit/${ids.rogueAudit}');`);
  await shot('audit-secret');

  // Let the scripted events arrive (Sam's assumption, the PR), then flag every planted error
  await b.run(`let n = 0; while (!window.__dojo.engine.select.pullRequest(273) && n++ < 20) await click('skip');`);
  await flagAllPlanted(b, { inlineReasons: true });
  await b.run(`await click('nav-findings');`);
  await shot('findings');

  // Contain Marcus first: sessions, password, risk
  await b.run(`await go('#/identity/users/${ids.mw}/overview'); await click('revoke-sessions'); await click('confirm');`);
  await b.run(`await click('reset-password'); const f = await until(() => T('force-change')); if (!f.checked) f.click(); await click('confirm');`);
  await b.run(`await go('#/identity/risky/${ids.mw}'); await click('confirm-user-compromised'); await click('confirm');`);
  // Then the app: remove the rogue secret (keep the certificate) and Marcus's ownership
  await b.run(`await go('#/identity/appreg/${ids.invoice}/credentials'); await click('remove-secret-sync-rotate'); await click('confirm');`);
  await b.run(`await go('#/identity/appreg/${ids.invoice}/overview'); await click('remove-owner-marcus.webb'); await click('confirm');`);

  // Reject the PR and communicate
  await b.run(`await go('#/review/273'); type(T('pr-comment'), 'Requesting changes: Invoice Sync is being abused with a rogue client secret right now. No new permissions until it is cleaned up and Mail.Read is scoped to the AP mailbox.');
    await click('decision-changes'); await click('pr-submit');`);
  await b.run(`await click('nav-chat'); await click('channel-sec-incidents');
    type(T('chat-input'), 'SEC-1144: a rogue client secret on KRL Invoice Sync was used overnight to read mail. Marcus contained, secret removed, ERP certificate kept so AP keeps running.'); await click('chat-send');`);

  // Skip past the attacker's retries and the ERP job's next run
  await b.run(`let n = 0; while (window.__dojo.engine.background.length < 3 && n++ < 30) await click('skip'); await wait(100);`);
  await shot('attacker-retry');

  await b.run(`await click('nav-tickets'); await click('ticket-row-SEC-1144'); await click('close-ticket');
    type(await until(() => T('closure-notes')), ${JSON.stringify(NOTES)});`);
  await b.run(`await click('confirm-close'); await until(() => T('verdict'), 8000); await wait(200);`);
  return b.run(`
    const e = window.__dojo.engine, s = e.select;
    const live = s.signIns().filter((x) => x.servicePrincipalName === 'KRL Invoice Sync' && Date.parse(x.createdDateTime) >= Date.parse(e.clock.startIso));
    const app = s.application('${ids.invoice}');
    return {
      attackerCodes: live.filter((x) => x.ipAddress === '203.0.113.80').map((x) => x.status.errorCode),
      erpCodes: live.filter((x) => x.ipAddress === '198.51.100.15').map((x) => x.status.errorCode),
      secrets: app.passwordCredentials.length,
      certKept: app.keyCredentials.some((c) => c.keyId === '${ids.erpKey}'),
      owners: app.owners.length,
    };`);
}

async function playApprovePr(b) {
  await start(b);
  await b.run(`let n = 0; while (!window.__dojo.engine.select.pullRequest(273) && n++ < 20) await click('skip');`);
  await b.run(`await go('#/review/273'); type(T('pr-comment'), 'LGTM, AP needs this for month-end.'); await click('decision-approve'); await click('pr-submit');`);
  await flagDecoy(b, 'expense-rotation');
  await b.run(`await click('nav-tickets'); await click('ticket-row-SEC-1144'); await click('close-ticket');
    type(await until(() => T('closure-notes')), 'Invoice Sync is our app; the volume is the month-end backlog. Approved the AP folder change.');`);
  await b.run(`await click('confirm-close'); await until(() => T('verdict'), 8000); await wait(200);`);
  return {};
}

export default {
  id: 'app-credential-backdoor',
  runs: [
    {
      name: 'perfect',
      play: playPerfect,
      check(r, expect) {
        const { attackerCodes, erpCodes, secrets, certKept, owners } = r.extra;
        expect(JSON.stringify(attackerCodes) === '[7000215,7000215]', `the attacker's later app sign-ins fail: invalid client secret (7000215) (got ${JSON.stringify(attackerCodes)})`);
        expect(JSON.stringify(erpCodes) === '[0]' && certKept, `the ERP job keeps signing in with its certificate (got ${JSON.stringify(erpCodes)})`);
        expect(secrets === 0 && owners === 1, `no client secrets left (the attacker never re-added one) and Marcus no longer an owner (secrets ${secrets}, owners ${owners})`);
        expect(r.verdict === 'PASS', `verdict PASS (got ${r.verdict})`);
        expect(r.findingsCaught === r.findingsTotal && r.falsePositives.length === 0, `caught every planted error with no false positives (${r.findingsCaught}/${r.findingsTotal}, ${r.falsePositives.length} false positives)`);
        expect(r.reasonsGiven === r.findingsTotal, `a reason was saved for every caught error (${r.reasonsGiven}/${r.findingsTotal})`);
        expect(r.score === 100, `score 100 (got ${r.score})`);
        expect(r.critical.length === 0 && r.orderViolations.length === 0, 'no critical fails or order violations');
        expect(r.missed.length === 0, `nothing missed (${r.missed.join(', ') || 'none'})`);
      },
    },
    {
      name: 'approve-pr',
      play: (b) => playApprovePr(b),
      check(r, expect) {
        expect(r.verdict === 'FAIL' && r.reason === 'critical', `FAIL on a critical (got ${r.verdict}/${r.reason})`);
        expect(r.critical.includes('pr-approved'), '"pr-approved" critical listed');
        expect(r.falsePositives.includes('expense-rotation'), 'flagging the planned Expense Bot rotation counted as a decoy');
        expect(r.missed.includes('remove-rogue'), '"remove the rogue secret" listed as missed');
        expect(r.reviewMode?.banner, 'evidence link opens read-only review mode');
      },
    },
  ],
};
