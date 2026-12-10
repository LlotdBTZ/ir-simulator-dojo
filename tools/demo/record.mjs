#!/usr/bin/env node
// Records the README demo: plays scenario 1 through the real UI (the same perfect run the e2e
// playtest uses), captures captioned frames at its key moments and writes an animated PNG.
//
//   npm run demo                         # serve this checkout and write docs/demo.png
//   npm run demo -- --out demo.png --url https://llotdbtz.github.io/ir-simulator-dojo/
//
// Needs Node 22+ and Chrome, Chromium or Edge (set BROWSER_PATH if it isn't found).
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { parseArgs } from 'node:util';
import { launch } from '../e2e/cdp.mjs';
import { startServer } from '../serve.mjs';
import mfaFatigue from '../e2e/scenarios/mfa-fatigue.mjs';
import { assembleApng } from './apng.mjs';

const { values: opts } = parseArgs({
  options: {
    url: { type: 'string' },
    out: { type: 'string', default: 'docs/demo.png' },
    width: { type: 'string', default: '1280' },
    height: { type: 'string', default: '800' },
    headed: { type: 'boolean', default: false },
  },
});

// Which playtest moments become frames, with the caption shown on each and how long it stays.
const FRAMES = {
  landing: ['Pick a scenario: a fictional company in the middle of a live identity incident', 3200],
  'signin-detail': ['Investigate the sign-in logs: the attacker again, from Singapore, 21 minutes after Bucharest', 3600],
  'audit-detail': ['The audit log shows the attacker registering their own authenticator', 3200],
  pr: ['A teammate\'s "quick fix" would exempt the victim from MFA. Reject it', 3400],
  chat: ['Contain the account, then keep stakeholders updated in chat', 3000],
  findings: ['Flag every planted error where you find it, with a one-line reason', 3400],
  'attacker-retry': ['The attacker keeps trying. After containment, their sign-ins fail', 3200],
  'close-dialog': ['Close the ticket with your write-up', 2600],
};

const width = Number(opts.width);
const height = Number(opts.height);
const tmp = mkdtempSync(join(tmpdir(), 'ir-dojo-demo-'));
const frames = [];
const delays = [];

let server;
let baseUrl = opts.url;
if (!baseUrl) ({ server, url: baseUrl } = await startServer({ port: 0 }));
const b = await launch({ width, height, headed: opts.headed });

async function caption(text) {
  await b.run(`
    let el = document.getElementById('demo-caption');
    if (!el) {
      el = document.createElement('div');
      el.id = 'demo-caption';
      Object.assign(el.style, { position: 'fixed', left: '50%', bottom: '28px', transform: 'translateX(-50%)', zIndex: 99999,
        background: 'rgba(15, 23, 42, .94)', color: '#fff', font: '600 19px/1.35 system-ui, sans-serif', padding: '12px 22px',
        borderRadius: '10px', boxShadow: '0 8px 28px rgba(0, 0, 0, .35)', maxWidth: '82%', textAlign: 'center', pointerEvents: 'none' });
      document.body.append(el);
    }
    el.textContent = ${JSON.stringify(text)};
    el.style.display = ${JSON.stringify(text)} ? '' : 'none';`);
}

async function frame(text, ms) {
  await b.run(`await wait(450);`); // let dialog and page transitions finish
  await caption(text);
  const path = join(tmp, `${String(frames.length).padStart(2, '0')}.png`);
  await b.screenshot(path);
  frames.push(readFileSync(path));
  delays.push(ms);
  await caption('');
  console.log(`  frame ${frames.length}: ${text}`);
}

const shot = async (label) => {
  const f = FRAMES[label];
  if (f) await frame(...f);
  // The scripted run acts instantly. Before it contains the attacker, let ~75 sim-seconds pass so
  // the results read like a real session (still before the attacker's first retry at 6 minutes).
  if (label === 'audit-detail') await b.run(`window.__dojo.engine.clock.advance(75);`);
};

try {
  console.log(`Recording ${baseUrl}`);
  await b.goto(baseUrl);
  await b.run(`document.head.append(Object.assign(document.createElement('style'), { textContent: '.toasts{display:none!important}' }));`);
  await shot('landing');
  const perfect = mfaFatigue.runs.find((r) => r.name === 'perfect');
  await perfect.play(b, shot);
  const verdict = await b.run(`return window.__dojo.result?.verdict;`);
  if (verdict !== 'PASS') throw new Error(`Expected the perfect run to PASS, got ${verdict}`);
  await b.run(`window.scrollTo(0, 0); await wait(150);`);
  await frame('Graded on close: PASS/FAIL, every error caught or missed, linked to the evidence', 4200);
  await b.run(`document.querySelector('[data-test="findings-breakdown"]').scrollIntoView({ block: 'center' }); await wait(150);`);
  await frame('Every point explained, next to a model answer. Then replay or try another scenario', 4200);

  const apng = assembleApng(frames, delays);
  writeFileSync(opts.out, apng);
  console.log(`Wrote ${opts.out}: ${frames.length} frames, ${(apng.length / 1024 / 1024).toFixed(2)} MB, ${(delays.reduce((a, c) => a + c, 0) / 1000).toFixed(1)} s`);
} finally {
  await b.close();
  server?.close();
  rmSync(tmp, { recursive: true, force: true });
}
