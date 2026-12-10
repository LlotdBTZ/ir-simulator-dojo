// Simulation clock and scripted events.
//
// Scheduled events: { at: seconds }          fire when sim time reaches `at`
// Triggered events: { on: matcher, delay }    scheduled `delay` seconds after a matching responder action
// Either kind may carry `unless: matcher`:    dropped at fire time if the responder already did that
//
// Time only moves through advance(): the browser calls tick() from a real-time loop scaled by speed,
// tests call advance() directly, and skipToNext() jumps straight to the next pending event.
import { matches, firstMatch } from './match.js';

export const SPEEDS = [0, 1, 2, 5, 10];

export function createTimeline({ events, onFire, getLog }) {
  let t = 0;
  let speed = 1;
  let counter = 0;
  const queue = [];
  const fired = [];
  const triggers = [];

  const enqueue = (ev, due) => {
    queue.push({ ...ev, _due: due, _seq: counter++ });
    queue.sort((a, b) => a._due - b._due || a._seq - b._seq);
  };

  events.forEach((ev, i) => {
    const withId = { id: ev.id ?? `ev-${i + 1}`, ...ev };
    if (typeof ev.at === 'number') enqueue(withId, ev.at);
    else if (ev.on) triggers.push({ ev: withId, used: false });
  });

  function fireDue() {
    let n = 0;
    while (queue.length && queue[0]._due <= t + 1e-9) {
      const ev = queue.shift();
      if (ev.unless && firstMatch(getLog(), ev.unless)) {
        fired.push({ id: ev.id, t, skipped: true });
        continue;
      }
      fired.push({ id: ev.id, t });
      onFire(ev);
      n++;
    }
    return n;
  }

  return {
    get now() {
      return t;
    },
    get speed() {
      return speed;
    },
    setSpeed(s) {
      speed = Math.max(0, Number(s) || 0);
    },
    /**
     * Advance sim time by `seconds`, firing anything that comes due. Each event fires with the clock
     * at its own due time (not at the end of the jump), so a long jump stamps events exactly as
     * real-time ticking would. Events triggered along the way are fired in order too.
     */
    advance(seconds) {
      const end = t + Math.max(0, seconds);
      let n = 0;
      while (queue.length && queue[0]._due <= end + 1e-9) {
        t = Math.max(t, queue[0]._due);
        n += fireDue();
      }
      t = Math.max(t, end);
      return n;
    },
    /** Real-time driver: scale wall-clock seconds by the current speed. */
    tick(wallSeconds) {
      if (speed > 0) this.advance(wallSeconds * speed);
    },
    /** Jump to the next event that will actually fire. Returns false if nothing is pending. */
    skipToNext() {
      while (queue.length) {
        t = Math.max(t, queue[0]._due);
        if (fireDue() > 0) return true;
      }
      return false;
    },
    /** Seconds until the next pending event, or null. */
    nextIn() {
      return queue.length ? Math.max(0, queue[0]._due - t) : null;
    },
    pendingCount() {
      return queue.length;
    },
    /** Called by the engine after each responder action so triggered events can be scheduled. */
    notifyAction(entry) {
      for (const trig of triggers) {
        if (trig.used || !matches(entry, trig.ev.on)) continue;
        if (trig.ev.once !== false) trig.used = true;
        enqueue(trig.ev, t + (trig.ev.delay ?? 5));
      }
    },
    history() {
      return fired.slice();
    },
  };
}
