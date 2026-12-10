// App shell: landing page, scenario session, sim controls, tool rail, routing and notifications.
// The shell owns UI-only state (unread counts, drafts, filters); world state lives in the engine.
import { h, mount, icon } from './ui/dom.js';
import { modal, toast, confirmDialog, badge } from './ui/components.js';
import { fmtClock, fmtDay, tzAbbr, fmtDuration } from './ui/format.js';
import { parseHash, go } from './router.js';
import { createEngine, ActionError } from './engine/engine.js';
import { SPEEDS } from './engine/timeline.js';
import { scenarios, comingSoon } from '../scenarios/index.js';
import identity from './apps/identity/index.js';
import tickets from './apps/tickets/index.js';
import chat from './apps/chat/index.js';
import codereview from './apps/codereview/index.js';
import findings from './apps/findings.js';
import { SHORTCUTS, commandFor, stepSpeed } from './ui/shortcuts.js';
import { snapshot, restore, checkSnapshot } from './engine/persist.js';

const APPS = [identity, tickets, chat, codereview, findings];
const APP_BY_ID = Object.fromEntries(APPS.map((a) => [a.id, a]));

const main = document.getElementById('main');
const rail = document.getElementById('rail');
const controls = document.getElementById('sim-controls');

/** @type {null | {meta, module, engine, unread, chatUnread, ui, drafts, viewed:Set, result, grading:boolean}} */
let session = null;

// ------------------------------------------------------------------------------------------
// Saved progress (localStorage). A save is the responder's actions with their sim times; resuming
// replays them (src/engine/persist.js). Only one scenario is saved at a time.
const SAVE_KEY = 'ir-sim-dojo:progress';
function readSave() {
  let raw = null;
  try { raw = localStorage.getItem(SAVE_KEY); } catch { return null; } // storage disabled
  if (raw === null) return null;
  try {
    const snap = JSON.parse(raw);
    const scenario = scenarios.find((s) => s.id === snap?.scenarioId);
    if (!scenario) throw new Error('Saved progress is for an unknown scenario.');
    checkSnapshot(snap, scenario);
    return snap;
  } catch (e) {
    // Damaged, from an older version of the simulator, or for a scenario that no longer exists.
    console.warn('Discarding saved progress:', e.message);
    clearSave();
    toast({ title: 'Saved progress was discarded', body: `${e instanceof SyntaxError ? 'Saved progress is damaged.' : e.message} Start the scenario again from the list.` });
    return null;
  }
}
function clearSave() {
  try { localStorage.removeItem(SAVE_KEY); } catch { /* storage disabled */ }
}
/**
 * Save the session. A running session is saved continuously; a finished one is saved once after
 * grading (with its verdict for the landing page), so a reload can bring the results back.
 */
function saveNow({ finished = false } = {}) {
  if (!session || session.engine.finished !== finished) return;
  const { engine } = session;
  // A restored finished run keeps its saved verdict until it has been graded again.
  const result = !finished ? undefined
    : session.result && !session.result.error ? { verdict: session.result.verdict, score: session.result.score } : session.savedResult;
  try {
    localStorage.setItem(SAVE_KEY, JSON.stringify(snapshot(engine, { speed: engine.clock.speed || session.resumeSpeed || 1, drafts: session.drafts, finished, result })));
  } catch { /* storage full or disabled: progress just isn't saved */ }
}
let saveTimer = null;
const saveSoon = () => { clearTimeout(saveTimer); saveTimer = setTimeout(saveNow, 300); };

async function resumeSaved() {
  const snap = readSave();
  const meta = snap && scenarios.find((s) => s.id === snap.scenarioId);
  if (!meta) return;
  let module;
  try {
    module = await meta.load();
  } catch (e) {
    console.error(e);
    toast({ title: 'Could not load the scenario', body: 'Check your connection and try again. Your saved progress is kept.' });
    return;
  }
  try {
    const engine = restore(module, snap); // replays the ticket close too, if the run was finished
    beginSession(meta, module, { engine, drafts: snap.drafts ?? {}, resumeSpeed: snap.speed, savedResult: snap.result });
    if (!engine.finished) toast({ title: 'Progress restored', body: 'The clock is paused where you left off. Press p or pick a speed to continue.', timeout: 6000 });
  } catch (e) {
    console.warn('Could not restore saved progress:', e);
    clearSave();
    renderView();
    toast({ title: 'Saved progress could not be restored', body: 'The scenario has changed since it was saved. Start it again from the list.' });
  }
}

// ------------------------------------------------------------------------------------------
// Session lifecycle
async function startScenario(id) {
  const meta = scenarios.find((s) => s.id === id);
  if (!meta) return;
  const live = session && !session.engine.finished ? session.meta : null;
  const saved = !session && readSave();
  const inProgress = live ?? (saved && !saved.finished ? scenarios.find((s) => s.id === saved.scenarioId) : null);
  if (inProgress && !(await confirmDialog({
    title: 'Discard your progress?',
    message: `You have a scenario in progress: ${inProgress.title}. Starting a new one discards it.`,
    confirmLabel: 'Discard and continue',
    danger: true,
  }))) return;
  const module = await meta.load();
  const scn = module.default;
  modal({
    title: scn.title,
    wide: true,
    test: 'briefing',
    body: h('div', { class: 'stack' },
      ...scn.briefing.map((p) => h('p', { style: { margin: 0 } }, p)),
      h('div', { class: 'callout callout-info' },
        h('strong', null, 'Your objectives'),
        h('ul', { style: { margin: '6px 0 0', paddingLeft: '1.2em' } }, scn.objectives.map((o) => h('li', null, o)))),
      h('div', { class: 'callout callout-warn', dataset: { test: 'briefing-findings' } },
        h('strong', null, `This scenario has ${scn.answerKey.findings.length} planted errors to find.`),
        ' Flag each one with "⚑ Flag" on the evidence where you find it, and review your flags on the Findings page. Flagging something harmless costs points.'),
      h('p', { class: 'hint', style: { margin: 0 } },
        'The clock runs in simulated time. Use the speed control (pause to 10×) or "Skip to next event" in the top bar. ',
        'Every action you take is logged with a timestamp and graded when you close the ticket. Press ? for keyboard shortcuts.',
        scn.answerKey.attackerAccess ? ' The attacker keeps trying while you work: each attempt that still gets in costs points.' : null)),
    actions: [
      { label: 'Cancel' },
      { label: 'Start scenario', kind: 'primary', test: 'start-scenario', onClick: () => beginSession(meta, module) },
    ],
  });
}

/** Start a session: a new engine, or (`restored`) one rebuilt from saved progress, starting paused. */
function beginSession(meta, module, restored = null) {
  session?.engine.destroy();
  const engine = restored?.engine ?? createEngine(module);
  session = {
    meta, module, engine,
    unread: { identity: 0, tickets: 0, chat: 0, review: 0 },
    chatUnread: {},
    ui: {},
    drafts: { ...(restored?.drafts ?? {}) },
    // investigative views already logged (so they are not logged twice)
    viewed: new Set(engine.log.filter((e) => e.type.startsWith('view.')).map((e) => `${e.type.slice(5)}:${e.payload.id}`)),
    result: null,
    grading: false,
    resumeSpeed: restored?.resumeSpeed ?? 1,
    savedResult: restored?.savedResult,
  };
  engine.on('event', onEngineEvent);
  engine.on('change', () => scheduleRender());
  engine.on('tick', renderControls);
  engine.on('finished', onFinished);
  engine.on('action', saveSoon);
  if (engine.finished) {
    // A restored, already-closed run: grade it again (deterministic) and show the results.
    renderChrome();
    onFinished();
    return;
  }
  if (restored) engine.clock.setSpeed(0);
  else engine.clock.advance(0); // fire t=0 events
  engine.startClock();
  saveNow();
  go('#/tickets');
  renderChrome();
}

function endSession() {
  session?.engine.destroy();
  session = null;
  clearSave();
  renderChrome();
}

function onEngineEvent({ event, app, title, preview, route, quiet }) {
  if (quiet) return; // background activity (e.g. new sign-ins) shows up in the logs, not as a notification
  const { parts } = parseHash();
  const viewingApp = parts[0];
  if (event.type === 'chat.message') {
    const viewingChannel = viewingApp === 'chat' && (parts[1] ?? defaultChannel()) === event.channel;
    if (!viewingChannel) session.chatUnread[event.channel] = (session.chatUnread[event.channel] ?? 0) + 1;
  } else if (viewingApp !== app && app in session.unread) {
    session.unread[app]++;
  }
  const alreadyThere = route && (location.hash === route || (event.type === 'chat.message' && viewingApp === 'chat' && (parts[1] ?? defaultChannel()) === event.channel));
  if (!alreadyThere) toast({ title, body: preview, app, onClick: route ? () => go(route) : undefined });
  renderRail();
}

async function onFinished() {
  const s = session;
  clearTimeout(saveTimer);
  saveNow({ finished: true }); // right away, so a reload during grading still has the close
  s.grading = true;
  renderChrome();
  let result;
  try {
    const { gradeRun } = await import('./grader/grader.js');
    result = await gradeRun(s.engine);
  } catch (e) {
    console.error(e);
    result = { error: String(e.message ?? e) };
  }
  if (session !== s) return; // exited or started another run while grading
  s.result = result;
  s.grading = false;
  saveNow({ finished: true }); // now with the verdict; kept until you exit or start another run
  document.getElementById('toasts')?.replaceChildren();
  go('#/results');
  renderControls();
  renderRail();
}

export const defaultChannel = () => session?.engine.select.channels()[0]?.id;

// ------------------------------------------------------------------------------------------
// Context handed to apps
function makeCtx(appId) {
  const engine = session.engine;
  return {
    engine,
    select: engine.select,
    tz: engine.clock.tz,
    now: () => engine.clock.iso(),
    readOnly: engine.finished,
    nav: go,
    toast,
    /** Dispatch a responder action; show errors as toasts. Returns true on success. */
    act(type, payload, successMessage) {
      try {
        engine.dispatch(type, payload);
        if (successMessage) toast({ title: successMessage, app: appId, timeout: 3500 });
        return true;
      } catch (e) {
        if (!(e instanceof ActionError)) console.error(e);
        toast({ title: 'Action failed', body: e.message, app: appId });
        return false;
      }
    },
    /** Log an investigative view once per target (opening a sign-in, an audit entry, ...). */
    view(kind, id) {
      const key = `${kind}:${id}`;
      if (session.viewed.has(key) || engine.finished) return;
      session.viewed.add(key);
      engine.dispatch(`view.${kind}`, { id });
    },
    /** Persistent UI state per key (filters, selected tab) that survives re-renders. */
    state(key, defaults = {}) {
      session.ui[key] ??= { ...defaults };
      return session.ui[key];
    },
    /** Bind a text input/textarea to a persisted draft. */
    draft(el, key) {
      el.dataset.key = key;
      el.value = session.drafts[key] ?? '';
      el.addEventListener('input', () => (session.drafts[key] = el.value));
      return el;
    },
    clearDraft(key) {
      delete session.drafts[key];
    },
    unread: () => ({ ...session.chatUnread }),
    clearUnread(channelId) {
      if (channelId) delete session.chatUnread[channelId];
      renderRail();
    },
    rerender: () => scheduleRender(),
  };
}

// ------------------------------------------------------------------------------------------
// Rendering
let renderQueued = false;
function scheduleRender() {
  if (renderQueued) return;
  renderQueued = true;
  queueMicrotask(() => {
    renderQueued = false;
    renderView();
  });
}

function renderChrome() {
  renderControls();
  renderRail();
  renderView();
}

function renderControls() {
  if (!session) {
    controls.hidden = true;
    return;
  }
  controls.hidden = false;
  const { engine } = session;
  const iso = engine.clock.iso();
  const tz = engine.clock.tz;
  if (engine.finished) {
    controls.engine = null; // the running controls must be rebuilt for the next session
    mount(controls,
      h('div', { class: 'sim-clock' }, h('span', { class: 'time' }, fmtClock(iso, tz)), h('span', { class: 'date' }, `${fmtDay(iso, tz)} · ${tzAbbr(iso, tz)}`)),
      session.grading ? h('span', { class: 'sim-next' }, 'Grading…') : h('a', { class: 'btn btn-primary', href: '#/results', dataset: { test: 'view-results' } }, 'View results'));
    return;
  }
  const next = engine.clock.nextIn();
  const existing = controls.querySelector('.sim-clock .time');
  if (existing && controls.engine === engine && controls.dataset.speed === String(engine.clock.speed) && controls.dataset.pending === String(engine.clock.pending())) {
    // fast path: update text only (keeps button focus stable while the clock ticks)
    existing.textContent = fmtClock(iso, tz);
    const nextEl = controls.querySelector('.sim-next');
    if (nextEl) nextEl.textContent = next === null ? 'No more scheduled events' : `Next event in ${fmtDuration(next)}`;
    return;
  }
  controls.engine = engine;
  controls.dataset.speed = String(engine.clock.speed);
  controls.dataset.pending = String(engine.clock.pending());
  mount(controls,
    h('span', { class: 'sim-next', 'aria-live': 'off' }, next === null ? 'No more scheduled events' : `Next event in ${fmtDuration(next)}`),
    h('div', { class: 'sim-clock', title: 'Simulated time' },
      h('span', { class: 'time', 'aria-label': 'Simulated time' }, fmtClock(iso, tz)),
      h('span', { class: 'date' }, `${fmtDay(iso, tz)} · ${tzAbbr(iso, tz)}`)),
    h('div', { class: 'speed', role: 'group', 'aria-label': 'Simulation speed' },
      SPEEDS.map((s) =>
        h('button', {
          type: 'button', 'aria-pressed': String(engine.clock.speed === s), title: s === 0 ? 'Pause (p)' : `${s}× speed (+ / −)`,
          dataset: { test: `speed-${s}` },
          onclick: () => { setSpeed(s); renderControls(); },
        }, s === 0 ? '❚❚' : `${s}×`))),
    h('button', {
      class: 'btn btn-sm', type: 'button', disabled: next === null, dataset: { test: 'skip' },
      title: 'Jump the clock to the next scripted event (n)',
      onclick: () => engine.clock.skipToNext(),
    }, icon('skip'), 'Skip to next event'));
}

function renderRail() {
  if (!session) {
    rail.hidden = true;
    return;
  }
  rail.hidden = false;
  const current = parseHash().parts[0];
  const chatCount = Object.values(session.chatUnread).reduce((a, b) => a + b, 0);
  mount(rail,
    h('div', { class: 'rail-label' }, 'Tools'),
    APPS.map((app) => {
      const count = app.id === 'chat' ? chatCount : app.id === 'findings' ? session.engine.select.flags().length : session.unread[app.id];
      return h('a', {
        href: `#/${app.id}`, 'aria-current': current === app.id ? 'page' : undefined, dataset: { test: `nav-${app.id}` },
      },
      h('span', { class: 'app-ico', style: { background: app.color } }, icon(app.icon)),
      h('span', { class: 'label' }, app.label),
      count ? h('span', { class: ['count', app.id === 'findings' && 'count-neutral'], 'aria-label': app.id === 'findings' ? `${count} flagged` : `${count} unread` }, String(count)) : null);
    }),
    h('div', { class: 'rail-foot' },
      h('div', { class: 'mission' }, h('strong', null, session.meta.title)),
      session.engine.finished
        ? h('a', { class: 'btn btn-sm', href: '#/results' }, 'Results')
        : h('button', { class: 'btn btn-sm', type: 'button', onclick: () => showBriefing() }, 'Briefing'),
      h('button', { class: 'btn btn-sm btn-ghost', type: 'button', dataset: { test: 'open-shortcuts' }, onclick: () => showShortcuts() }, 'Keyboard shortcuts'),
      h('button', {
        class: 'btn btn-sm btn-ghost', type: 'button',
        onclick: async () => {
          if (session.engine.finished || (await confirmDialog({ title: 'Leave this scenario?', message: 'Your progress, including the saved copy in this browser, will be lost. The scenario is only graded when you close the ticket.', confirmLabel: 'Leave', danger: true }))) {
            endSession();
            go('#/');
          }
        },
      }, 'Exit scenario')));
}

// Single-key shortcuts can be switched off (WCAG 2.1.4, Character Key Shortcuts): speech-input users
// can trigger them by accident. The choice is remembered in this browser.
const SHORTCUTS_KEY = 'ir-sim-dojo:shortcuts';
function shortcutsEnabled() {
  try { return localStorage.getItem(SHORTCUTS_KEY) !== 'off'; } catch { return true; }
}
function setShortcutsEnabled(on) {
  try { localStorage.setItem(SHORTCUTS_KEY, on ? 'on' : 'off'); } catch { /* storage disabled: lasts for this page only */ }
  shortcutsOff = !on;
}
let shortcutsOff = !shortcutsEnabled();

function showShortcuts() {
  modal({
    title: 'Keyboard shortcuts',
    test: 'shortcuts',
    body: h('div', { class: 'stack' },
      h('label', { class: 'row', style: { gap: '8px' } },
        h('input', { type: 'checkbox', checked: !shortcutsOff, dataset: { test: 'shortcuts-toggle' }, onchange: (e) => setShortcutsEnabled(e.target.checked) }),
        h('span', null, 'Enable single-key shortcuts (they never fire while you type in a field)')),
      h('table', { class: 'table' },
        h('tbody', null, SHORTCUTS.map((s) =>
          h('tr', null,
            h('td', { style: { whiteSpace: 'nowrap' } }, s.keys.map((k, i) => [i ? ' ' : null, h('kbd', null, k)])),
            h('td', null, s.label)))))),
    actions: [{ label: 'Close', kind: 'primary' }],
  });
}

/** Set the clock speed, remembering the last running speed so "p" (and a restore) resume at it. */
function setSpeed(speed) {
  const { engine } = session;
  if (speed === 0 && engine.clock.speed > 0) session.resumeSpeed = engine.clock.speed;
  if (speed > 0) session.resumeSpeed = speed;
  engine.clock.setSpeed(speed);
  saveSoon(); // a reload resumes at the chosen speed
}

/** Keyboard shortcuts (see src/ui/shortcuts.js). Clock commands only apply while the scenario runs. */
function onShortcut(e) {
  if (!session || shortcutsOff) return;
  const c = commandFor(e, { dialogOpen: !!document.querySelector('.modal[role="dialog"]'), appIds: APPS.map((a) => a.id) });
  if (!c) return;
  const { engine } = session;
  const running = !engine.finished;
  switch (c.cmd) {
    case 'app': go(`#/${c.id}`); break;
    case 'help': showShortcuts(); break;
    case 'briefing': if (running) showBriefing(); else return; break;
    case 'pause':
      if (!running) return;
      setSpeed(engine.clock.speed === 0 ? session.resumeSpeed ?? 1 : 0);
      break;
    case 'skip': if (running) engine.clock.skipToNext(); else return; break;
    case 'faster': case 'slower':
      if (!running) return;
      setSpeed(stepSpeed(SPEEDS, engine.clock.speed, c.cmd === 'faster' ? 1 : -1));
      break;
    default: return;
  }
  e.preventDefault();
  renderControls();
}

function showBriefing() {
  const scn = session.engine.scenario;
  modal({
    title: 'Briefing',
    wide: true,
    body: h('div', { class: 'stack' },
      ...scn.briefing.map((p) => h('p', { style: { margin: 0 } }, p)),
      h('ul', null, scn.objectives.map((o) => h('li', null, o))),
      h('div', { class: 'callout callout-warn' }, `This scenario has ${scn.answerKey.findings.length} planted errors to find. Flag each one with "⚑ Flag" where you find it.`)),
    actions: [{ label: 'Close', kind: 'primary' }],
  });
}

function captureFocus() {
  const a = document.activeElement;
  const scrolls = [...main.querySelectorAll('[data-scroll]')].map((el) => [el.dataset.scroll, el.scrollTop, el.scrollHeight - el.scrollTop - el.clientHeight]);
  return {
    key: a?.dataset?.key ?? a?.dataset?.test,
    start: a?.selectionStart,
    end: a?.selectionEnd,
    scrolls,
    winY: window.scrollY,
  };
}
function restoreFocus(f) {
  for (const [key, top, fromBottom] of f.scrolls) {
    const el = main.querySelector(`[data-scroll="${key}"]`);
    if (!el) continue;
    // stick to bottom for chat-like panes if the user was at the bottom
    if (el.dataset.stick === 'bottom' && fromBottom < 40) el.scrollTop = el.scrollHeight;
    else el.scrollTop = top;
  }
  window.scrollTo(0, f.winY);
  if (!f.key) return;
  const el = main.querySelector(`[data-key="${CSS.escape(f.key)}"]`) ?? main.querySelector(`[data-test="${CSS.escape(f.key)}"]`);
  if (!el) return;
  el.focus({ preventScroll: true });
  if (typeof f.start === 'number' && el.setSelectionRange) el.setSelectionRange(f.start, f.end);
}

let lastRoute = '';
function renderView() {
  const { parts, query } = parseHash();
  const route = parts.join('/');
  const routeChanged = route !== lastRoute;
  lastRoute = route;
  const focus = routeChanged ? null : captureFocus();

  if (!parts.length || !session) {
    if (parts.length && !session) history.replaceState(null, '', '#/');
    document.title = 'IR Simulator Dojo';
    renderLanding();
    rail.hidden = true;
    controls.hidden = true;
    return;
  }

  if (parts[0] === 'results') {
    renderResults();
  } else {
    const app = APP_BY_ID[parts[0]];
    if (!app) {
      go('#/tickets');
      return;
    }
    if (app.id !== 'chat') session.unread[app.id] = 0;
    const ctx = makeCtx(app.id);
    const container = h('div', { class: `app app-${app.id}` });
    const banner = session.engine.finished
      ? h('div', { class: 'review-banner', role: 'note' },
        h('strong', null, 'Review mode.'), ' The scenario is finished and the environment is read-only.',
        h('span', { class: 'spacer' }),
        h('a', { class: 'btn btn-sm', href: '#/results' }, '← Back to results'))
      : null;
    mount(main, banner, container);
    app.render(container, ctx, parts.slice(1), query);
    document.title = `${app.label} · IR Simulator Dojo`;
  }
  renderRail();
  if (focus) restoreFocus(focus);
  else main.querySelector('[data-scroll][data-stick="bottom"]')?.scrollTo(0, 1e9);
}

async function renderResults() {
  document.title = 'Results · IR Simulator Dojo';
  if (!session.engine.finished) {
    mount(main, h('div', { class: 'empty' }, 'Results appear when you close the ticket.'));
    return;
  }
  if (!session.result) {
    mount(main, h('div', { class: 'empty' }, 'Grading…'));
    return;
  }
  try {
    const { renderResultsPage } = await import('./results/results.js');
    renderResultsPage(main, {
      result: session.result,
      engine: session.engine,
      onReplay: () => beginSession(session.meta, session.module),
      onExit: () => { endSession(); go('#/'); },
    });
  } catch (e) {
    console.error(e);
    mount(main, h('pre', { class: 'card card-pad pre-wrap' }, JSON.stringify(session.result, null, 2)));
  }
}

// ------------------------------------------------------------------------------------------
// Landing
function renderLanding() {
  const saved = !session ? readSave() : null;
  const savedMeta = saved && scenarios.find((s) => s.id === saved.scenarioId);
  mount(main,
    h('div', { class: 'landing' },
      h('section', { class: 'hero' },
        h('div', null,
          h('h1', null, 'IR Simulator Dojo'),
          h('p', { class: 'lede' },
            'Practice incident response the way it happens at work: a ticket lands, the logs tell a story, ',
            'a manager wants it fixed now, and a teammate has a "quick fix". Investigate with mock identity, ticketing, chat and code-review tools, ',
            'contain the threat, write it up, and get graded.'),
          h('div', { class: 'row', style: { marginTop: '16px' } },
            session && !session.engine.finished
              ? h('a', { class: 'btn btn-primary btn-lg', href: '#/tickets', dataset: { test: 'landing-resume' } }, `Resume: ${session.meta.title}`)
              : saved
                ? h('button', { class: 'btn btn-primary btn-lg', type: 'button', dataset: { test: 'resume-saved' }, onclick: () => resumeSaved() }, `${saved.finished ? 'View results' : 'Resume'}: ${savedMeta.title}`)
                : h('button', { class: 'btn btn-primary btn-lg', type: 'button', dataset: { test: 'landing-start' }, onclick: () => startScenario(scenarios[0].id) }, 'Start scenario 1'),
            h('a', { class: 'btn btn-lg', href: 'https://github.com/LlotdBTZ/ir-simulator-dojo#readme', target: '_blank', rel: 'noopener' }, 'How it works')),
          saved
            ? h('p', { class: 'muted small', dataset: { test: 'saved-note' } },
              saved.finished
                ? `Last run: ${savedMeta.title}${saved.result ? `, ${saved.result.verdict} with ${saved.result.score}` : ''}. `
                : `Saved progress: ${savedMeta.title}, ${fmtDuration(saved.t)} into the scenario, ${saved.actions.filter((a) => !a.type.startsWith('view.')).length} actions taken. `,
              h('button', {
                class: 'btn btn-sm btn-ghost', type: 'button', dataset: { test: 'discard-saved' },
                onclick: async () => {
                  if (saved.finished || await confirmDialog({ title: 'Discard saved progress?', message: `Your progress in ${savedMeta.title} will be lost.`, confirmLabel: 'Discard', danger: true })) {
                    clearSave();
                    renderView();
                  }
                },
              }, saved.finished ? 'Dismiss' : 'Discard'))
            : null),
        h('div', { class: 'hero-panel', 'aria-hidden': 'true' },
          h('div', null, h('span', { class: 'k' }, '01:58 '), 'push denied · 203.0.113.47 · Bucharest'),
          h('div', null, h('span', { class: 'k' }, '02:03 '), 'push denied · 203.0.113.47'),
          h('div', null, h('span', { class: 'k' }, '  … '), h('span', { class: 'bad' }, '13 more denied')),
          h('div', null, h('span', { class: 'k' }, '03:09 '), h('span', { class: 'ok' }, 'push approved')),
          h('div', null, h('span', { class: 'k' }, '03:14 '), 'User registered security info'),
          h('div', null, h('span', { class: 'k' }, '03:31 '), 'sign-in · 198.51.100.23 · Singapore'),
          h('div', null, h('span', { class: 'k' }, '08:02 '), 'HD-4127 assigned to you'))),
      h('div', { class: 'steps' },
        [['Triage', 'A ticket and chat messages arrive on a simulated clock.'],
          ['Investigate', 'Sign-in and audit logs, apps, devices and risk detections. Flag each planted error you find.'],
          ['Respond', 'Contain the threat and handle pressure, shortcuts and a risky PR.'],
          ['Debrief', 'PASS/FAIL, errors caught and missed linked to evidence, and a model answer.']]
          .map(([t, d], i) => h('div', { class: 'step' }, h('span', { class: 'n' }, String(i + 1)), h('b', null, t), h('span', { class: 'muted small' }, d)))),
      h('h2', null, 'Scenarios'),
      h('div', { class: 'scenario-grid' },
        scenarios.map((s) =>
          h('article', { class: 'card scenario-card' },
            h('h3', null, s.title),
            h('div', { class: 'meta' }, badge(s.difficulty, 'info'), badge(`~${s.estMinutes} min`), s.tags.slice(0, 2).map((t) => badge(t))),
            h('p', { class: 'muted', style: { margin: 0 } }, s.summary),
            h('div', { class: 'actions' }, h('button', { class: 'btn btn-primary', type: 'button', dataset: { test: `start-${s.id}` }, onclick: () => startScenario(s.id) }, 'Start')))),
        comingSoon.map((s) =>
          h('article', { class: 'card scenario-card locked', 'aria-disabled': 'true' },
            h('h3', null, s.title),
            h('div', { class: 'meta' }, badge('Coming soon')),
            h('p', { class: 'muted', style: { margin: 0 } }, s.summary)))),
      h('p', { class: 'landing-foot' },
        'IR Simulator Dojo is an independent, open-source training project. It is not affiliated with, endorsed by, or sponsored by Microsoft, Atlassian, Slack, GitHub or any other vendor. ',
        'All organizations, people, tenants and IP addresses are fictional (IPs are from documentation ranges).')));
}

// ------------------------------------------------------------------------------------------
window.addEventListener('hashchange', () => {
  renderView();
  main.focus({ preventScroll: true });
});
document.addEventListener('keydown', onShortcut);
// Progress is saved continuously, so leaving or reloading the page doesn't need a warning.
setInterval(saveNow, 5000); // the clock moves even when nothing else happens
addEventListener('pagehide', saveNow);
document.addEventListener('visibilitychange', () => document.visibilityState === 'hidden' && saveNow());
renderChrome();

// Expose a read-only handle for debugging and automated playtests.
Object.defineProperty(window, '__dojo', { get: () => (session ? { engine: session.engine, result: session.result } : null) });
