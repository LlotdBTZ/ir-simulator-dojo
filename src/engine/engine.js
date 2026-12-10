// The engine owns world state, the sim clock and the action log. Apps talk to it only via
// engine.select.* (read) and engine.dispatch(type, payload) (write). It has no DOM dependency,
// so the same engine runs in the browser and in node:test.
import { loadScenario } from './loader.js';
import { createWorld, createSelectors } from './state.js';
import { handlers, isViewAction, ActionError } from './actions.js';
import { createTimeline } from './timeline.js';
import { createActionLog } from './actionLog.js';
import { createEmitter } from './events.js';
import { firstMatch } from './match.js';

/** Which app an event or action belongs to (drives unread badges and toasts). */
export function appFor(type) {
  if (type.startsWith('ticket.')) return 'tickets';
  if (type.startsWith('chat.')) return 'chat';
  if (type.startsWith('pr.')) return 'review';
  return 'identity';
}

/** Deep merge for plain objects; arrays and scalars in `patch` replace those in `base`. */
function mergeDeep(base, patch) {
  for (const [k, v] of Object.entries(patch)) {
    base[k] = v && typeof v === 'object' && !Array.isArray(v) && base[k] && typeof base[k] === 'object' && !Array.isArray(base[k])
      ? mergeDeep(base[k], v)
      : structuredClone(v);
  }
  return base;
}

export function createEngine(scenarioModule, { wallClock = () => Date.now() } = {}) {
  const scenario = loadScenario(scenarioModule);
  const world = createWorld(scenario.seed);
  const select = createSelectors(world);
  const log = createActionLog();
  const bus = createEmitter();
  const startMs = Date.parse(scenario.clock.start);
  let ids = 0;
  let finished = false;
  let closure = null;
  let timer = null;
  // Outcomes of background sign-ins (signIn.add) as they fire, for grading attacker access.
  const background = [];

  const simIso = () => new Date(startMs + Math.round(timeline.now * 1000)).toISOString();
  const nextId = (prefix) => `${prefix}-${++ids}`;

  function makeCtx(actorId) {
    const actor =
      actorId === 'responder'
        ? { displayName: world.responder.displayName, userPrincipalName: world.responder.userPrincipalName, ipAddress: world.responder.ipAddress }
        : world.people.find((p) => p.id === actorId) ?? { displayName: actorId };
    const ctx = {
      now: simIso(),
      actorId,
      nextId,
      audit(partial) {
        world.directoryAudits.unshift({
          id: nextId('aud-live'),
          activityDateTime: ctx.now,
          result: 'success',
          resultReason: '',
          loggedByService: 'Core Directory',
          initiatedBy: actor.app
            ? { app: { displayName: actor.app } }
            : { user: { displayName: actor.displayName, userPrincipalName: actor.userPrincipalName ?? '', ipAddress: actor.ipAddress ?? '' } },
          additionalDetails: [],
          ...partial,
          live: true,
        });
      },
      /** Apply a declared side effect (e.g. a merged PR). Returns an error message if it could not apply. */
      applyEffect(effect) {
        const { type, actor, ...payload } = effect;
        const fn = Object.hasOwn(handlers, type) ? handlers[type] : null;
        if (!fn) throw new ActionError(`Unknown effect type: ${type}`);
        try {
          fn(world, payload, makeCtx(actor ?? 'automation'));
          return null;
        } catch (e) {
          if (!(e instanceof ActionError)) throw e;
          return e.message; // e.g. the target was already deleted; the world simply doesn't change
        }
      },
    };
    return ctx;
  }

  // ---- timeline events (scripted world changes; not responder actions, never logged) ----
  function applyEvent(ev) {
    const now = simIso();
    let title = ev.notify ?? '';
    const name = (id) => select.nameOf(id);
    switch (ev.type) {
      case 'ticket.create':
        world.tickets.push({ comments: [], status: 'Open', createdDateTime: now, updatedDateTime: now, ...structuredClone(ev.ticket) });
        title ||= `New ticket ${ev.ticket.key}: ${ev.ticket.summary}`;
        break;
      case 'ticket.comment': {
        const t = world.tickets.find((x) => x.key === ev.key);
        if (!t || t.status === 'Closed') return;
        t.comments.push({ id: ev.id ?? nextId('c'), author: ev.from, body: ev.text, createdDateTime: now });
        t.updatedDateTime = now;
        title ||= `${name(ev.from)} commented on ${ev.key}`;
        break;
      }
      case 'chat.message': {
        world.chat.messages.push({ id: ev.id ?? nextId('m'), channelId: ev.channel, from: ev.from, text: ev.text, createdDateTime: now });
        const ch = world.chat.channels.find((c) => c.id === ev.channel);
        title ||= `${name(ev.from)}${ch?.kind === 'dm' ? ' (direct message)' : ` in ${ch?.name ?? ev.channel}`}`;
        break;
      }
      case 'pr.open':
        world.pullRequests.push({ comments: [], reviews: [], state: 'open', createdDateTime: now, ...structuredClone(ev.pr) });
        title ||= `${name(ev.pr.author)} requested your review on #${ev.pr.number}`;
        break;
      case 'pr.comment': {
        const pr = world.pullRequests.find((p) => String(p.number) === String(ev.number));
        if (!pr) return;
        pr.comments.push({ id: ev.id ?? nextId('prc'), author: ev.from, body: ev.text, createdDateTime: now });
        title ||= `${name(ev.from)} commented on #${ev.number}`;
        break;
      }
      case 'pr.merge':
      case 'pr.close': {
        const pr = world.pullRequests.find((p) => String(p.number) === String(ev.number));
        if (!pr || pr.state !== 'open') return;
        handlers[ev.type](world, { number: ev.number, body: ev.text }, makeCtx(ev.from));
        title ||= `${name(ev.from)} ${ev.type === 'pr.merge' ? 'merged' : 'closed'} #${ev.number}`;
        break;
      }
      case 'effect': {
        // Someone other than the responder changes the world (for example the attacker re-adding a
        // credential). Each effect runs through an action handler as `ev.from`, so it writes the same
        // audit entries; failures are recorded on the event, never thrown. Quiet: no toast.
        const ctx = makeCtx(ev.from ?? 'automation');
        const errors = (ev.effects ?? []).map((effect) => ctx.applyEffect({ actor: ev.from, ...effect })).filter(Boolean);
        if (errors.length) (world.effectErrors ??= []).push({ eventId: ev.id, errors });
        bus.emit('event', { event: ev, app: 'identity', title: '', preview: '', route: null, quiet: true });
        bus.emit('change', { source: 'event', id: ev.id });
        return;
      }
      case 'signIn.add': {
        // Activity that keeps happening in the background (typically the attacker trying again).
        // The first variant whose `if` matches the responder's actions so far (and whose `unless`
        // doesn't) decides the outcome; `skip: true` means the attempt doesn't happen at all.
        // Timeline events that have fired are visible too, as { type: 'event', target: <event id> },
        // so a variant can react to what personas did (for example a teammate merging a PR).
        const fired = timeline.history().filter((f) => !f.skipped && f.id !== ev.id)
          .map((f, i) => ({ seq: 1e9 + i, type: 'event', target: f.id, t: f.t, payload: {} }));
        const done = [...log.all(), ...fired];
        const variant = (ev.variants ?? []).find((v) => firstMatch(done, v.if) && !(v.unless && firstMatch(done, v.unless)));
        if (variant?.skip) return;
        const record = mergeDeep(structuredClone(ev.signIn), variant?.signIn ?? {});
        record.id ??= `si-live-${ev.id}`;
        record.createdDateTime = now;
        record.authenticationDetails = (record.authenticationDetails ?? []).map((d) => ({ ...d, authenticationStepDateTime: now }));
        world.signIns.unshift(record);
        background.push({ eventId: ev.id, signInId: record.id, t: timeline.now, at: now, success: record.status?.errorCode === 0 });
        bus.emit('event', { event: ev, app: 'identity', title: '', preview: '', route: null, quiet: true });
        bus.emit('change', { source: 'event', id: ev.id });
        return;
      }
      case 'notify':
        break;
      default:
        return;
    }
    const app = ev.app ?? appFor(ev.type === 'notify' ? 'notify' : ev.type);
    bus.emit('event', { event: ev, app, title, preview: ev.text ?? (ev.ticket ? `Priority ${ev.ticket.priority ?? 'n/a'} · reported by ${ev.ticket.reporter ?? 'unknown'}` : ev.pr?.title ?? ''), route: ev.route ?? routeFor(ev) });
    bus.emit('change', { source: 'event', id: ev.id });
  }

  function routeFor(ev) {
    switch (ev.type) {
      case 'ticket.create': return `#/tickets/${ev.ticket.key}`;
      case 'ticket.comment': return `#/tickets/${ev.key}`;
      case 'chat.message': return `#/chat/${ev.channel}`;
      case 'pr.open': return `#/review/${ev.pr.number}`;
      case 'pr.comment': case 'pr.merge': case 'pr.close': return `#/review/${ev.number}`;
      default: return null;
    }
  }

  const timeline = createTimeline({ events: scenario.timeline, onFire: applyEvent, getLog: () => log.all() });

  // ---- responder actions ----
  /**
   * Perform a responder action. Throws ActionError if the action is invalid.
   * View actions are logged (investigation evidence) but never change state.
   * After the scenario is finished, the world is read-only and views are no longer logged.
   */
  function dispatch(type, payload = {}) {
    const view = isViewAction(type);
    if (finished) {
      if (view) return null;
      throw new ActionError('The scenario is finished. The environment is read-only.');
    }
    let target = payload.id ?? null;
    if (!view) {
      const fn = Object.hasOwn(handlers, type) ? handlers[type] : null;
      if (!fn) throw new ActionError(`Unknown action: ${type}`);
      ({ target } = fn(world, payload, makeCtx('responder')));
    }
    const entry = log.append({ t: timeline.now, at: simIso(), wall: new Date(wallClock()).toISOString(), type, target, payload });
    bus.emit('action', entry);
    timeline.notifyAction(entry);
    if (type === 'ticket.close') {
      finished = true;
      closure = { key: payload.key, notes: payload.notes ?? '', at: entry.at, t: entry.t };
      stopClock();
      bus.emit('finished', closure);
    }
    if (!view) bus.emit('change', { source: 'action', type });
    return entry;
  }

  // ---- real-time loop (browser only) ----
  function startClock(intervalMs = 250) {
    if (timer || finished) return;
    let last = wallClock();
    timer = setInterval(() => {
      const nowMs = wallClock();
      // At most 1 s of wall time per tick: after a laptop sleeps or a background tab is throttled,
      // the sim resumes where it was instead of jumping ahead and firing everything at once.
      const dt = Math.min(1, Math.max(0, (nowMs - last) / 1000));
      last = nowMs;
      timeline.tick(dt);
      bus.emit('tick', { t: timeline.now });
    }, intervalMs);
  }
  function stopClock() {
    if (timer) clearInterval(timer);
    timer = null;
  }

  return {
    scenario,
    select,
    dispatch,
    on: bus.on,
    get log() {
      return log.all();
    },
    /** Background sign-ins that have fired so far: { eventId, signInId, t, at, success }. */
    get background() {
      return background.map((b) => ({ ...b }));
    },
    get finished() {
      return finished;
    },
    get closure() {
      return closure;
    },
    clock: {
      get t() {
        return timeline.now;
      },
      get speed() {
        return timeline.speed;
      },
      iso: simIso,
      startIso: scenario.clock.start,
      tz: scenario.clock.tz ?? 'UTC',
      setSpeed: (s) => {
        timeline.setSpeed(s);
        bus.emit('tick', { t: timeline.now });
      },
      advance: (sec) => {
        timeline.advance(sec);
        bus.emit('tick', { t: timeline.now });
      },
      skipToNext: () => {
        const ok = timeline.skipToNext();
        bus.emit('tick', { t: timeline.now });
        return ok;
      },
      nextIn: () => timeline.nextIn(),
      pending: () => timeline.pendingCount(),
      history: () => timeline.history(),
    },
    startClock,
    stopClock,
    destroy() {
      stopClock();
      bus.clear();
    },
  };
}

export { ActionError };
