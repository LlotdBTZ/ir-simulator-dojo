#!/usr/bin/env node
// End-to-end playtest: plays each scenario through the real UI in a headless Chromium browser.
// Each scenario module in ./scenarios defines its runs (for example a perfect run that must PASS
// and a run that must FAIL on a critical). The page is driven only by clicks and typing; engine
// state is read only to look up ids and to assert outcomes.
//
//   npm run e2e                                   # serve this checkout locally and test every scenario
//   npm run e2e -- --scenario oauth-consent-phishing
//   npm run e2e -- --url https://llotdbtz.github.io/ir-simulator-dojo/
//   npm run e2e -- --shots e2e-shots              # also save screenshots
//   npm run e2e -- --headed                       # watch it play
//
// Needs Node 22+ and Chrome, Chromium or Edge (set BROWSER_PATH if it isn't found).
import { mkdirSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { launch } from './cdp.mjs';
import { startServer } from '../serve.mjs';
import mfaFatigue from './scenarios/mfa-fatigue.mjs';
import oauthConsentPhishing from './scenarios/oauth-consent-phishing.mjs';
import tokenTheft from './scenarios/token-theft.mjs';
import privilegeEscalation from './scenarios/privilege-escalation.mjs';
import passwordSpray from './scenarios/password-spray.mjs';
import appCredentialBackdoor from './scenarios/app-credential-backdoor.mjs';
import helpdeskSocialEngineering from './scenarios/helpdesk-social-engineering.mjs';
import deviceCodePhishing from './scenarios/device-code-phishing.mjs';
import leaverAccountAbuse from './scenarios/leaver-account-abuse.mjs';

const SCENARIOS = [mfaFatigue, oauthConsentPhishing, tokenTheft, privilegeEscalation, passwordSpray, appCredentialBackdoor, helpdeskSocialEngineering, deviceCodePhishing, leaverAccountAbuse];

const { values: opts } = parseArgs({
  options: {
    url: { type: 'string' },
    shots: { type: 'string' },
    scenario: { type: 'string' },
    headed: { type: 'boolean', default: false },
  },
});

async function execute(baseUrl, scenario, run) {
  const b = await launch({ headed: opts.headed });
  const prefix = `${scenario.id}-${run.name}`;
  const shot = async (label, o) => {
    if (opts.shots) await b.screenshot(`${opts.shots}/${prefix}-${label}.png`, o);
  };
  try {
    await b.goto(baseUrl);
    // Hide notification toasts so screenshots show the content underneath.
    await b.run(`document.getElementById('toasts').style.setProperty('display', 'none', 'important');`);
    await shot('landing');
    const extra = (await run.play(b, shot)) ?? {};
    await shot('results-top');
    await shot('results', { fullPage: true });
    const result = await b.run(`
      const r = window.__dojo.result;
      return {
        verdict: r.verdict, score: r.score, reason: r.verdictReason,
        critical: r.criticalFails.map((c) => c.id), orderViolations: r.orderViolations.map((o) => o.id),
        missed: r.misses.filter((m) => m.kind !== 'false-positive').map((m) => m.id),
        findingsCaught: r.findings.caught, findingsTotal: r.findings.total,
        reasonsGiven: r.findings.findings.filter((f) => f.reason).length,
        falsePositives: r.findings.falsePositives.map((f) => f.decoyId ?? f.key),
        attackerAccess: r.deductions.filter((d) => d.id.startsWith('attacker-access:')).map((d) => d.id),
        riskyText: document.querySelector('.r-risky')?.textContent ?? '',
      };`);
    // Evidence links open the environment in read-only review mode
    result.reviewMode = await b.run(`
      const a = $('.evidence-link');
      if (!a) return null;
      a.click(); await wait(200);
      return { route: location.hash, banner: !!$('.review-banner') };`);
    if (result.reviewMode) await shot('review-mode');
    return { ...result, extra, consoleErrors: [...b.errors] };
  } finally {
    await b.close();
  }
}

// ---------------------------------------------------------------------------------------------
const selected = SCENARIOS.filter((s) => !opts.scenario || s.id === opts.scenario);
if (!selected.length) {
  console.error(`Unknown scenario "${opts.scenario}". Known: ${SCENARIOS.map((s) => s.id).join(', ')}`);
  process.exit(2);
}

const checks = [];
let server;
let baseUrl = opts.url;
if (!baseUrl) ({ server, url: baseUrl } = await startServer({ port: 0 }));
if (opts.shots) mkdirSync(opts.shots, { recursive: true });
console.log(`Playtesting ${baseUrl}`);

try {
  for (const scenario of selected) {
    for (const run of scenario.runs) {
      const label = `${scenario.id} / ${run.name}`;
      const expect = (cond, text) => checks.push({ ok: !!cond, label: `${label}: ${text}` });
      console.log(`▶ ${label}`);
      try {
        const r = await execute(baseUrl, scenario, run);
        run.check(r, expect);
        expect(r.consoleErrors.length === 0, `no console errors (${r.consoleErrors.join(' | ') || 'none'})`);
      } catch (e) {
        expect(false, `run crashed: ${e.message}`);
      }
    }
  }
} finally {
  server?.close();
}

for (const c of checks) console.log(`${c.ok ? '✔' : '✖'} ${c.label}`);
const failed = checks.filter((c) => !c.ok).length;
console.log(failed ? `\n${failed} check(s) failed` : `\nAll ${checks.length} checks passed`);
process.exit(failed ? 1 : 0);
