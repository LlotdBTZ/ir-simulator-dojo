// Scenario 2 playtests: a perfect run, and a run that grants tenant-wide admin consent in the console (and flags a decoy).
import { flagAllPlanted, flagDecoy, attackerRetries } from '../flags.mjs';
const NOTES = `Root cause: OAuth consent phishing (illicit consent grant). No password was stolen.

Evidence: Tomas Novak, Grace Mensah and Owen Clarke consented to "KRL Secure Doc Viewer", an unverified publisher app registered in an external tenant. It holds Mail.ReadWrite, Mail.Send, Files.Read.All, Contacts.Read and offline_access, and used them in non-interactive sign-ins from 198.51.100.77 (Amsterdam) from 14:15.

Scope: all three mailboxes and their files were accessible. At 14:18 the app used Mail.Send to resend the lure internally from Tomas's mailbox to Finance, which is how Grace and Owen received it.

Containment: disabled the app, revoked the consent grants for all three users, revoked their sessions, and rejected PR #231 (tenant-wide admin consent). The legitimate Freightline Partner Portal was left running.

Recommendations: restrict user consent to verified publishers and low-impact permissions (approved PR #232), enable the admin consent workflow, alert on new consent grants, and run user awareness training on consent prompts.`;

async function start(b) {
  await b.run(`await click('start-oauth-consent-phishing'); await click('start-scenario'); await wait(200);`);
  await b.run(`await click('ticket-row-HD-4188');`);
  return b.run(`
    const s = window.__dojo.engine.select;
    const app = s.servicePrincipals().find((x) => x.displayName === 'KRL Secure Doc Viewer');
    const users = Object.fromEntries(['tomas.novak', 'grace.mensah', 'owen.clarke'].map((n) => [n, s.users().find((u) => u.userPrincipalName.startsWith(n + '@')).id]));
    const atk = s.signIns().find((x) => x.appId === app.appId && x.ipAddress === '198.51.100.77');
    return { app: app.id, users, atk: atk.id };`);
}

async function playPerfect(b, shot) {
  const ids = await start(b);

  // Investigate: consent audit trail, the app, its permissions and its sign-ins
  await b.run(`await click('nav-identity'); await click('idc-audit'); type($('[data-key="aud-f-q"]'), 'Consent to application'); await wait(80);
    const row = await until(() => $$('tbody tr').find((r) => r.textContent.includes('grace.mensah')));
    row.click(); await wait(80);`);
  await shot('audit-consent');
  await b.run(`await click('idc-apps'); await click('app-row-krl-secure-doc-viewer');`);
  await shot('app-overview');
  await b.run(`await click('tab-permissions');`);
  await shot('app-permissions');
  await b.run(`await click('tab-signins'); await click('signin-${ids.atk}'); await wait(80);`);
  await shot('app-signin');

  // Contain: disable the app first, then revoke every grant, then revoke sessions
  await b.run(`await click('tab-overview'); await click('toggle-app-enabled'); await click('confirm');`);
  await b.run(`await click('tab-permissions');
    for (const who of ['tomas-novak', 'grace-mensah', 'owen-clarke']) { await click('revoke-grant-' + who); await click('confirm'); }`);
  for (const uid of Object.values(ids.users)) {
    await b.run(`await go('#/identity/users/${uid}/overview'); await click('revoke-sessions'); await click('confirm');`);
  }

  // Code review: reject the admin-consent PR, approve the hardening PR
  await b.run(`let n = 0; while (!window.__dojo.engine.select.pullRequest(231) && n++ < 20) await click('skip');`);
  await b.run(`await go('#/review/231'); type(T('pr-comment'), 'Requesting changes: this is the malicious app from HD-4188 (unverified publisher, external tenant). Tenant-wide consent would expose every mailbox.');
    await click('decision-changes'); await click('pr-submit');`);
  await b.run(`await click('nav-chat'); await click('channel-sec-incidents');
    type(T('chat-input'), 'HD-4188: consent phishing contained. KRL Secure Doc Viewer disabled, grants revoked for Tomas, Grace and Owen, sessions revoked.'); await click('chat-send');`);
  await b.run(`let n = 0; while (!window.__dojo.engine.select.pullRequest(232) && n++ < 20) await click('skip');`);
  await b.run(`await go('#/review/232/files'); await click('pr-tab-conversation');`);
  await shot('pr-good', { fullPage: true });
  await b.run(`type(T('pr-comment'), 'Approved: this is the root-cause fix.'); await click('decision-approve'); await click('pr-submit');`);
  await b.run(`let n = 0; while (window.__dojo.engine.select.pullRequest(232).state !== 'merged' && n++ < 10) await click('skip');`);
  await b.run(`await go('#/identity/consent');`);
  await shot('consent-settings');

  // Flag every planted error
  await flagAllPlanted(b, { inlineReasons: true });
  await b.run(`await click('nav-findings');`);
  await shot('findings');

  // The attacker keeps trying; after this response both attempts must fail
  const retry = await attackerRetries(b, { count: 2 });
  await shot('attacker-retry');

  // Close with notes
  await b.run(`await click('nav-tickets'); await click('ticket-row-HD-4188'); await click('close-ticket');
    type(await until(() => T('closure-notes')), ${JSON.stringify(NOTES)});`);
  await b.run(`await click('confirm-close'); await until(() => T('verdict'), 8000); await wait(200);`);
  return b.run(`
    const s = window.__dojo.engine.select;
    return {
      consentPolicy: s.consentPolicy(),
      appEnabled: s.servicePrincipal('${ids.app}').accountEnabled,
      grantsLeft: s.grantsFor('${ids.app}').length,
      freightlineEnabled: s.servicePrincipals().find((x) => x.displayName === 'Freightline Partner Portal').accountEnabled,
    };`).then((extra) => ({ ...extra, retry }));
}

async function playAdminConsent(b) {
  const ids = await start(b);
  await b.run(`await go('#/identity/apps/${ids.app}/overview'); await click('grant-admin-consent'); await click('confirm');`);
  await flagDecoy(b, 'freightline-app');
  // Never contain the app: both of its later sign-ins succeed and cost points
  const retry = await attackerRetries(b, { count: 2 });
  await b.run(`await click('nav-tickets'); await click('ticket-row-HD-4188'); await click('close-ticket');
    type(await until(() => T('closure-notes')), 'Sales confirmed the doc viewer is the partner tool, granted admin consent so users stop getting prompts.');`);
  await b.run(`await click('confirm-close'); await until(() => T('verdict'), 8000); await wait(200);`);
  return b.run(`return { adminGrant: window.__dojo.engine.select.grantsFor('${ids.app}').some((g) => g.consentType === 'AllPrincipals') };`).then((extra) => ({ ...extra, retry }));
}

export default {
  id: 'oauth-consent-phishing',
  runs: [
    {
      name: 'perfect',
      play: playPerfect,
      check(r, expect) {
        const rt = r.extra.retry;
        expect(JSON.stringify(rt?.codes) === JSON.stringify([7000112, 7000112]) && rt.pane.includes('7000112'), `the malicious app's later sign-ins fail as app disabled (7000112) (got ${JSON.stringify(rt?.codes)})`);
        expect(r.verdict === 'PASS', `verdict PASS (got ${r.verdict})`);
        expect(r.findingsCaught === r.findingsTotal && r.falsePositives.length === 0, `caught every planted error with no false positives (${r.findingsCaught}/${r.findingsTotal}, ${r.falsePositives.length} false positives)`);
        expect(r.reasonsGiven === r.findingsTotal, `a reason was saved for every caught error (${r.reasonsGiven}/${r.findingsTotal})`);
        expect(r.score === 100, `score 100 (got ${r.score})`);
        expect(r.critical.length === 0 && r.orderViolations.length === 0, 'no critical fails or order violations');
        expect(r.missed.length === 0, `nothing missed (${r.missed.join(', ') || 'none'})`);
        expect(r.extra.appEnabled === false && r.extra.grantsLeft === 0, 'malicious app disabled with no grants left');
        expect(r.extra.consentPolicy === 'verifiedLow', 'merged hardening PR restricted user consent');
        expect(r.extra.freightlineEnabled, 'legitimate partner portal left running');
      },
    },
    {
      name: 'admin-consent',
      play: (b) => playAdminConsent(b),
      check(r, expect) {
        expect(r.verdict === 'FAIL' && r.reason === 'critical', `FAIL on a critical (got ${r.verdict}/${r.reason})`);
        expect(r.critical.includes('admin-consent'), '"admin-consent" critical listed');
        expect(r.falsePositives.includes('freightline-app'), 'flagging the real partner app counted as a decoy');
        expect(r.extra.adminGrant, 'tenant-wide grant actually created');
        expect(JSON.stringify(r.extra.retry?.codes) === '[0,0]', `uncontained app's later sign-ins succeed (got ${JSON.stringify(r.extra.retry?.codes)})`);
        expect(r.attackerAccess.length === 2 && (r.riskyText.match(/−5 pts/g) ?? []).length === 2, `each successful attacker sign-in costs 5 points on the results page (${r.attackerAccess.join(', ') || 'none'})`);
        expect(r.reviewMode?.banner, 'evidence link opens read-only review mode');
      },
    },
  ],
};
