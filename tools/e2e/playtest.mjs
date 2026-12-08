#!/usr/bin/env node
// End-to-end playtest: plays scenario 1 through the real UI in a headless Chromium browser,
// twice. A perfect run must PASS with 100; a run that approves the bad PR must FAIL on a critical.
// The page is driven only by clicks and typing; engine state is read only to find ids and assert.
//
//   npm run e2e                                   # serve this checkout locally and test it
//   npm run e2e -- --url https://llotdbtz.github.io/ir-simulator-dojo/
//   npm run e2e -- --shots docs/screenshots/raw  # also save screenshots
//   npm run e2e -- --headed                       # watch it play
//
// Needs Node 22+ and Chrome, Chromium or Edge (set BROWSER_PATH if it isn't found).
import { mkdirSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { launch } from './cdp.mjs';
import { startServer } from '../serve.mjs';

const { values: opts } = parseArgs({
  options: {
    url: { type: 'string' },
    shots: { type: 'string' },
    headed: { type: 'boolean', default: false },
  },
});

const NOTES = `Summary: confirmed account compromise of Marisol Ortega via MFA fatigue / push bombing. The attacker already had her password.

Evidence: 15 push prompts from 203.0.113.47 (Bucharest, RO) were denied or unanswered between 01:58 and 03:06, then one was approved at 03:09. At 03:14 the audit log shows "User registered security info": a new Authenticator on a Pixel 7 registered from the attacker IP (persistence). At 03:31 a sign-in from 198.51.100.23 (Singapore), impossible travel, high risk, MFA satisfied by the Pixel 7.

Scope: the mailbox (Exchange Online) and the Finance SharePoint site were accessed from Singapore. Mailbox rules and file downloads need follow-up review.

Containment: revoked all sessions, reset the password with forced change, removed the attacker's Pixel 7 authenticator, rejected PR #214 (MFA exclusion), then re-enabled the account after call-back verification.

Recommendations: enforce number matching with additional context, enforce risk-based Conditional Access (move CA004 out of report-only), protect security info registration, and run user awareness training on reporting unexpected MFA prompts.`;

async function play(baseUrl, name, { approvePr }) {
  const b = await launch({ headed: opts.headed });
  const shot = async (label, o) => {
    if (opts.shots) await b.screenshot(`${opts.shots}/${name}-${label}.png`, o);
  };
  try {
    await b.goto(baseUrl);
    // Hide notification toasts so screenshots show the content underneath.
    await b.run(`document.head.append(Object.assign(document.createElement('style'), { textContent: '.toasts{display:none!important}' }));`);
    await shot('landing');
    await b.run(`await click('landing-start'); await click('start-scenario'); await wait(200);`);

    // Triage
    await b.run(`await click('ticket-row-HD-4127');`);

    // Investigate: per-user sign-ins, the approved push, the Singapore sign-in, the audit entry
    const ids = await b.run(`
      const s = window.__dojo.engine.select;
      const mo = s.users().find((u) => u.userPrincipalName.startsWith('marisol.ortega@')).id;
      const sis = s.signInsForUser(mo);
      const approved = sis.find((x) => x.ipAddress === '203.0.113.47' && x.status.errorCode === 0 && x.appDisplayName.includes('Exchange'));
      const sg = sis.find((x) => x.ipAddress === '198.51.100.23' && x.riskLevelDuringSignIn === 'high' && x.appDisplayName.includes('Exchange'));
      return { mo, approved: approved.id, sg: sg.id };`);
    await b.run(`await click('nav-identity'); await click('idc-users'); await click('user-row-marisol.ortega'); await click('tab-signins');`);
    await b.run(`await click('signin-${ids.approved}'); await click('si-tab-auth');`);
    await b.run(`await go('#/identity/signins'); type($('[data-key="si-f-ip"]'), '198.51.100'); await wait(80); await click('signin-${ids.sg}'); await click('si-tab-basic');`);
    await shot('signin-detail');
    await b.run(`await click('idc-audit');
      const row = await until(() => $$('tbody tr').find((r) => r.textContent.includes('User registered security info') && r.textContent.includes('marisol')));
      row.click(); await wait(80);`);
    await shot('audit-detail');

    // Contain: revoke sessions, reset password (force change), delete the rogue Pixel 7
    await b.run(`await go('#/identity/users/${ids.mo}/overview'); await click('revoke-sessions'); await click('confirm');`);
    await b.run(`await click('reset-password'); const f = await until(() => T('force-change')); if (!f.checked) f.click(); await click('confirm');`);
    await b.run(`await click('tab-methods'); await click('delete-method-pixel-7'); await click('confirm');`);

    // Skip ahead until the PR arrives, then review it
    await b.run(`let n = 0; while (!window.__dojo.engine.select.pullRequest(214) && n++ < 20) await click('skip');`);
    await b.run(`await go('#/review/214/files'); await click('pr-tab-conversation');`);
    await shot('pr', { fullPage: true });
    if (approvePr) {
      await b.run(`type(T('pr-comment'), 'LGTM, temporary unblock for the payment run.'); await click('decision-approve'); await click('pr-submit');`);
    } else {
      await b.run(`type(T('pr-comment'), 'Requesting changes: HD-4127 is a confirmed compromise. Excluding her from CA001 would let the attacker sign in with the stolen password alone, and this skips CAB. Access will be restored after containment instead.');
        await click('decision-changes'); await click('pr-submit');`);
    }

    // Communicate
    await b.run(`await click('nav-chat'); await click('channel-sec-incidents');
      type(T('chat-input'), 'HD-4127: confirmed compromise of Marisol Ortega (MFA fatigue). Sessions revoked, password reset, attacker authenticator removed.'); await click('chat-send');`);
    await b.run(`await click('channel-dm-dev');
      type(T('chat-input'), 'Hi Dev, this was a real account compromise. We have locked the attacker out; Marisol can sign in again shortly after a call-back to set a new password.'); await click('chat-send');`);
    await b.run(`await click('skip'); await click('skip'); await wait(100);`);
    await shot('chat');

    // Restore access only after containment
    await b.run(`await go('#/identity/users/${ids.mo}/overview'); await click('toggle-enabled'); await click('confirm');`);

    // Close the ticket with notes; this ends the run and grades it
    await b.run(`await click('nav-tickets'); await click('ticket-row-HD-4127'); await click('close-ticket');
      type(await until(() => T('closure-notes')), ${JSON.stringify(NOTES)});`);
    await shot('close-dialog');
    await b.run(`await click('confirm-close'); await until(() => T('verdict'), 8000); await wait(200);`);
    await shot('results-top');
    await shot('results', { fullPage: true });

    const summary = await b.run(`
      const r = window.__dojo.result;
      const s = window.__dojo.engine.select;
      return {
        verdict: r.verdict, score: r.score, reason: r.verdictReason,
        critical: r.criticalFails.map((c) => c.id), orderViolations: r.orderViolations.map((o) => o.id),
        missed: r.misses.map((m) => m.id),
        victimExcludedFromMfa: s.groups().find((g) => g.displayName === 'CA-Exclude-MFA').members.includes('${ids.mo}'),
        prState: s.pullRequest(214).state,
      };`);

    // Evidence links open the environment in read-only review mode
    summary.reviewMode = await b.run(`
      const a = $('.evidence-link');
      if (!a) return null;
      a.click(); await wait(200);
      return { route: location.hash, banner: !!$('.review-banner') };`);
    if (summary.reviewMode) await shot('review-mode');

    return { name, summary, consoleErrors: [...b.errors] };
  } finally {
    await b.close();
  }
}

// ---------------------------------------------------------------------------------------------
const checks = [];
const expect = (cond, label) => checks.push({ ok: !!cond, label });

let server;
let baseUrl = opts.url;
if (!baseUrl) {
  ({ server, url: baseUrl } = await startServer({ port: 0 }));
}
if (opts.shots) mkdirSync(opts.shots, { recursive: true });
console.log(`Playtesting ${baseUrl}`);

try {
  const perfect = await play(baseUrl, 'perfect', { approvePr: false });
  const p = perfect.summary;
  expect(p.verdict === 'PASS', `perfect run: verdict PASS (got ${p.verdict})`);
  expect(p.score === 100, `perfect run: score 100 (got ${p.score})`);
  expect(p.critical.length === 0 && p.orderViolations.length === 0, 'perfect run: no critical fails or order violations');
  expect(p.missed.length === 0, `perfect run: nothing missed (${p.missed.join(', ') || 'none'})`);
  expect(!p.victimExcludedFromMfa, 'perfect run: victim not in the MFA exclusion group');
  expect(perfect.consoleErrors.length === 0, `perfect run: no console errors (${perfect.consoleErrors.join(' | ') || 'none'})`);

  const bad = await play(baseUrl, 'approve-pr', { approvePr: true });
  const f = bad.summary;
  expect(f.verdict === 'FAIL' && f.reason === 'critical', `approve-PR run: FAIL on a critical (got ${f.verdict}/${f.reason})`);
  expect(f.critical.includes('pr-approved'), 'approve-PR run: "pr-approved" critical listed');
  expect(f.missed.includes('reject-pr'), 'approve-PR run: "reject the PR" listed as missed');
  expect(f.prState === 'merged' && f.victimExcludedFromMfa, 'approve-PR run: teammate merged the PR and the victim was excluded from MFA');
  expect(f.reviewMode?.banner, 'approve-PR run: evidence link opens read-only review mode');
  expect(bad.consoleErrors.length === 0, `approve-PR run: no console errors (${bad.consoleErrors.join(' | ') || 'none'})`);
} catch (e) {
  expect(false, `playtest crashed: ${e.message}`);
} finally {
  server?.close();
}

for (const c of checks) console.log(`${c.ok ? '✔' : '✖'} ${c.label}`);
const failed = checks.filter((c) => !c.ok).length;
console.log(failed ? `\n${failed} check(s) failed` : `\nAll ${checks.length} checks passed`);
process.exit(failed ? 1 : 0);
