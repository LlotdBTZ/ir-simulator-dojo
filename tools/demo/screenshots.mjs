#!/usr/bin/env node
// Re-captures the README screenshots (docs/screenshots/*.png) from the current build. Each one is
// taken at a labeled moment of an e2e playtest run, so they always show the real, current UI.
//
//   npm run screenshots                  # serve this checkout and overwrite docs/screenshots/
//   npm run screenshots -- --out shots   # write somewhere else to compare first
//
// Needs Node 22+ and Chrome, Chromium or Edge (set BROWSER_PATH if it isn't found).
import { mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { parseArgs } from 'node:util';
import { launch } from '../e2e/cdp.mjs';
import { startServer } from '../serve.mjs';
import mfaFatigue from '../e2e/scenarios/mfa-fatigue.mjs';
import oauthConsentPhishing from '../e2e/scenarios/oauth-consent-phishing.mjs';
import tokenTheft from '../e2e/scenarios/token-theft.mjs';
import privilegeEscalation from '../e2e/scenarios/privilege-escalation.mjs';
import passwordSpray from '../e2e/scenarios/password-spray.mjs';
import appCredentialBackdoor from '../e2e/scenarios/app-credential-backdoor.mjs';
import helpdeskSocialEngineering from '../e2e/scenarios/helpdesk-social-engineering.mjs';
import deviceCodePhishing from '../e2e/scenarios/device-code-phishing.mjs';
import leaverAccountAbuse from '../e2e/scenarios/leaver-account-abuse.mjs';

const { values: opts } = parseArgs({ options: { url: { type: 'string' }, out: { type: 'string', default: 'docs/screenshots' } } });

/** Opens the flag dialog on the attacker's Pixel 7 with a reason typed in, captures it, then cancels. */
async function flagDialog(b, save) {
  await b.run(`
    const key = window.__dojo.engine.scenario.answerKey.findings.flatMap((f) => f.targets).find((t) => t.startsWith('authMethod:'));
    const [kind, ...rest] = key.split(':');
    const id = rest.join(':');
    const { routeForFlag } = await import(new URL('src/apps/findings.js', location.href).href);
    await go(routeForFlag({ select: window.__dojo.engine.select }, { kind, id }));
    await wait(150);
    await click('flag-' + kind + '-' + id);
    type(await until(() => T('flag-reason')), 'Pixel 7 authenticator registered from the attacker IP at 03:14: persistence');
    await wait(100);`);
  await save('flag-dialog');
  await b.run(`document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true })); await wait(150);`);
}

// Which run produces which screenshot: playtest shot labels, plus extra steps (`hooks`) and
// captures after the results page opens (`after`).
const PLAN = [
  {
    scenario: mfaFatigue, run: 'perfect',
    labels: { findings: 'findings', pr: 'code-review', chat: 'chat', 'close-dialog': 'close-ticket' },
    hooks: { 'audit-detail': flagDialog },
    after: [
      ['results-pass', `window.scrollTo(0, 0);`],
      ['results-breakdown', `document.querySelector('[data-test="findings-breakdown"]').scrollIntoView({ block: 'center' });`],
    ],
  },
  { scenario: mfaFatigue, run: 'approve-pr', after: [['results-fail', `window.scrollTo(0, 0);`]] },
  { scenario: oauthConsentPhishing, run: 'perfect', labels: { 'app-permissions': 'enterprise-app' } },
  { scenario: tokenTheft, run: 'perfect', labels: { 'replayed-signin': 'sign-in-logs', detection: 'risk-detection' } },
  { scenario: privilegeEscalation, run: 'perfect', labels: { 'role-pra': 'roles', 'audit-ga': 'audit-escalation' } },
  { scenario: passwordSpray, run: 'perfect', labels: { 'spray-signins': 'spray-sign-ins', 'spray-detections': 'spray-detections' } },
  { scenario: appCredentialBackdoor, run: 'perfect', labels: { 'app-credentials': 'app-credentials', 'app-signin': 'app-signin' } },
  { scenario: helpdeskSocialEngineering, run: 'perfect', labels: { 'helpdesk-ticket': 'helpdesk-ticket', 'elena-methods': 'tap-methods' } },
  { scenario: deviceCodePhishing, run: 'perfect', labels: { 'devicecode-signins': 'devicecode-signins', ca005: 'ca005' } },
  { scenario: leaverAccountAbuse, run: 'perfect', labels: { 'leavers-view': 'leavers-view', 'daniel-overview': 'leaver-overview' } },
];

mkdirSync(opts.out, { recursive: true });
let server;
let baseUrl = opts.url;
if (!baseUrl) ({ server, url: baseUrl } = await startServer({ port: 0 }));
const written = [];
try {
  for (const step of PLAN) {
    const b = await launch({ width: 1440, height: 900 });
    const save = async (name) => {
      await b.run(`await wait(450);`); // let dialog and page transitions finish
      await b.screenshot(join(opts.out, `${name}.png`));
      written.push(name);
      console.log(`  ${name}.png  (${step.scenario.id} / ${step.run})`);
    };
    try {
      await b.goto(baseUrl);
      await b.run(`document.getElementById('toasts').style.setProperty('display', 'none', 'important');`);
      const run = step.scenario.runs.find((r) => r.name === step.run);
      await run.play(b, async (label) => {
        if (step.labels?.[label]) await save(step.labels[label]);
        if (step.hooks?.[label]) await step.hooks[label](b, save);
      });
      for (const [name, js] of step.after ?? []) {
        await b.run(`${js} await wait(200);`);
        await save(name);
      }
    } finally {
      await b.close();
    }
  }
} finally {
  server?.close();
}
console.log(`Wrote ${written.length} screenshots to ${opts.out}`);
