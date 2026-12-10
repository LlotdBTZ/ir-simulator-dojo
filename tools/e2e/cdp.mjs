// Minimal headless Chromium driver over the Chrome DevTools Protocol.
// Zero dependencies: Node 22+ provides fetch and WebSocket. Works with Chrome, Chromium or Edge.
//
// Browser lookup order: $BROWSER_PATH, $CHROME_PATH, then well-known install paths per OS.
import { spawn } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { delimiter, join } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';

export function findBrowser() {
  for (const p of [process.env.BROWSER_PATH, process.env.CHROME_PATH]) if (p && existsSync(p)) return p;
  const candidates = {
    win32: [
      join(process.env['PROGRAMFILES(X86)'] ?? 'C:/Program Files (x86)', 'Microsoft/Edge/Application/msedge.exe'),
      join(process.env.PROGRAMFILES ?? 'C:/Program Files', 'Microsoft/Edge/Application/msedge.exe'),
      join(process.env.PROGRAMFILES ?? 'C:/Program Files', 'Google/Chrome/Application/chrome.exe'),
      join(process.env.LOCALAPPDATA ?? '', 'Google/Chrome/Application/chrome.exe'),
    ],
    darwin: [
      '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
      '/Applications/Chromium.app/Contents/MacOS/Chromium',
      '/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge',
    ],
  }[process.platform];
  if (candidates) return candidates.find((p) => existsSync(p)) ?? null;
  // Linux and others: search PATH
  const names = ['google-chrome', 'google-chrome-stable', 'chromium', 'chromium-browser', 'microsoft-edge'];
  for (const dir of (process.env.PATH ?? '').split(delimiter)) {
    for (const n of names) if (existsSync(join(dir, n))) return join(dir, n);
  }
  return null;
}

export async function launch({ width = 1440, height = 900, headed = false } = {}) {
  const exe = findBrowser();
  if (!exe) throw new Error('No Chrome, Chromium or Edge found. Set BROWSER_PATH to a Chromium-based browser executable.');
  const profile = mkdtempSync(join(tmpdir(), 'ir-dojo-e2e-'));
  const args = [
    headed ? null : '--headless=new',
    '--remote-debugging-port=0', `--user-data-dir=${profile}`,
    '--no-first-run', '--no-default-browser-check', '--disable-extensions', `--window-size=${width},${height}`,
    // CI containers often lack the user namespaces Chrome's sandbox needs; this only ever loads the local app.
    process.platform === 'linux' ? '--no-sandbox' : null,
    'about:blank',
  ].filter(Boolean);
  const proc = spawn(exe, args, { stdio: 'ignore' });
  // If anything below fails, don't leave a headless browser or its temporary profile behind.
  const abandon = async (message) => {
    proc.kill();
    await sleep(300);
    try { rmSync(profile, { recursive: true, force: true }); } catch { /* Windows may still hold a lock */ }
    throw new Error(message);
  };

  // The browser writes its chosen debugging port to DevToolsActivePort in the profile directory.
  let port;
  for (let i = 0; i < 100 && !port; i++) {
    try { port = Number(readFileSync(join(profile, 'DevToolsActivePort'), 'utf8').split('\n')[0]); } catch { await sleep(100); }
  }
  if (!port) await abandon(`Browser did not start: ${exe}`);
  let page;
  for (let i = 0; i < 50 && !page; i++) {
    try { page = (await (await fetch(`http://127.0.0.1:${port}/json/list`)).json()).find((t) => t.type === 'page'); } catch { /* not ready */ }
    if (!page) await sleep(100);
  }
  if (!page) await abandon('Browser started but exposed no page to control');

  const ws = new WebSocket(page.webSocketDebuggerUrl);
  try {
    await new Promise((r, j) => { ws.addEventListener('open', r, { once: true }); ws.addEventListener('error', j, { once: true }); });
  } catch {
    await abandon('Could not connect to the browser over the DevTools protocol');
  }
  let id = 0;
  const pending = new Map();
  const errors = [];
  ws.addEventListener('message', (m) => {
    const msg = JSON.parse(m.data);
    if (msg.id && pending.has(msg.id)) {
      const { resolve, reject } = pending.get(msg.id);
      pending.delete(msg.id);
      if (msg.error) reject(new Error(msg.error.message));
      else resolve(msg.result);
    } else if (msg.method === 'Runtime.exceptionThrown') {
      errors.push(msg.params.exceptionDetails.exception?.description ?? msg.params.exceptionDetails.text);
    } else if (msg.method === 'Runtime.consoleAPICalled' && msg.params.type === 'error') {
      errors.push(msg.params.args.map((a) => a.value ?? a.description).join(' '));
    } else if (msg.method === 'Log.entryAdded' && msg.params.entry.level === 'error') {
      errors.push(`${msg.params.entry.text} ${msg.params.entry.url ?? ''}`.trim());
    } else if (msg.method === 'Page.javascriptDialogOpening') {
      // A native dialog (alert, confirm, beforeunload) blocks the page and every pending evaluate.
      errors.push(`Unexpected ${msg.params.type} dialog: ${msg.params.message}`);
      send('Page.handleJavaScriptDialog', { accept: msg.params.type !== 'beforeunload' }).catch(() => {});
    }
  });
  // Every command times out, so a stuck page fails the run with the step that hung instead of
  // hanging until the CI job is cancelled.
  const send = (method, params = {}, timeoutMs = 60000) => new Promise((resolve, reject) => {
    const n = ++id;
    const timer = setTimeout(() => {
      pending.delete(n);
      reject(new Error(`CDP ${method} timed out after ${timeoutMs / 1000}s` + (params.expression ? `\n--- script ---\n${params.expression.replace(PRELUDE, '').slice(0, 400)}` : '')));
    }, timeoutMs);
    pending.set(n, { resolve: (v) => { clearTimeout(timer); resolve(v); }, reject: (e) => { clearTimeout(timer); reject(e); } });
    ws.send(JSON.stringify({ id: n, method, params }));
  });
  await send('Runtime.enable');
  await send('Page.enable');
  await send('Log.enable');
  const setViewport = (w, h) => send('Emulation.setDeviceMetricsOverride', { width: w, height: h, deviceScaleFactor: 1, mobile: false });
  await setViewport(width, height);

  return {
    errors,
    send,
    setViewport,
    async goto(url) {
      await send('Page.navigate', { url });
      await sleep(800);
    },
    /** Evaluate an async page-side snippet and return its (JSON-serializable) value. */
    async run(code) {
      const expression = `(async () => { ${PRELUDE}\n${code}\n})()`;
      const r = await send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true });
      if (r.exceptionDetails) throw new Error(`Page script failed: ${r.exceptionDetails.exception?.description ?? r.exceptionDetails.text}\n--- script ---\n${code.trim().slice(0, 400)}`);
      return r.result.value;
    },
    async screenshot(path, { fullPage = false } = {}) {
      let clip;
      if (fullPage) {
        const { contentSize } = await send('Page.getLayoutMetrics');
        clip = { x: 0, y: 0, width, height: Math.min(Math.ceil(contentSize.height), 6000), scale: 1 };
        await setViewport(width, clip.height);
      }
      const r = await send('Page.captureScreenshot', { format: 'png', clip, captureBeyondViewport: fullPage });
      writeFileSync(path, Buffer.from(r.data, 'base64'));
      if (fullPage) await setViewport(width, height);
    },
    async close() {
      try { await send('Browser.close'); } catch { /* already gone */ }
      ws.close();
      proc.kill();
      await sleep(300);
      try { rmSync(profile, { recursive: true, force: true }); } catch { /* Windows may still hold a lock */ }
    },
  };
}

// Helpers available to every page-side snippet. Controls are located by their data-test attribute.
const PRELUDE = `
  const $ = (s) => document.querySelector(s);
  const $$ = (s) => [...document.querySelectorAll(s)];
  const T = (t) => document.querySelector('[data-test="' + t + '"]');
  const wait = (ms) => new Promise((r) => setTimeout(r, ms));
  async function until(fn, ms = 4000) {
    const end = Date.now() + ms;
    while (Date.now() < end) { const v = fn(); if (v) return v; await wait(50); }
    throw new Error('Timed out waiting for: ' + fn);
  }
  async function click(t) { const el = await until(() => (typeof t === 'string' ? T(t) || $(t) : t)); el.click(); await wait(60); return el; }
  function type(el, text) {
    el = typeof el === 'string' ? T(el) || $(el) : el;
    el.value = text;
    el.dispatchEvent(new Event('input', { bubbles: true }));
  }
  async function go(hash) { location.hash = hash; await wait(120); }
`;
