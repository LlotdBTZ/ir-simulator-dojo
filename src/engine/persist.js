// Saved progress. The engine is deterministic, so a save only needs the responder's actions and
// when they happened (sim seconds): restoring replays them against a fresh engine at the same
// times, which rebuilds the world, the chat and ticket history, and every triggered event.
import { createEngine } from './engine.js';

// 2: events fire at their own due time during a clock jump (timeline.advance), which changes replays.
export const SAVE_VERSION = 2;

/** A JSON-serializable snapshot of a running scenario. `extra` carries UI state (drafts, speed). */
export function snapshot(engine, extra = {}) {
  return {
    v: SAVE_VERSION,
    scenarioId: engine.scenario.id,
    t: engine.clock.t,
    savedAt: new Date().toISOString(),
    actions: engine.log.map(({ t, type, payload }) => ({ t, type, payload })),
    ...extra,
  };
}

/** Throws if `snap` can't be used for this scenario (or scenario module): another scenario, an older format. */
export function checkSnapshot(snap, scenarioOrModule) {
  const scenario = scenarioOrModule?.default ?? scenarioOrModule;
  if (!snap || typeof snap !== 'object') throw new Error('No saved progress.');
  if (snap.v !== SAVE_VERSION) throw new Error('Saved progress is from an older version of the simulator.');
  if (snap.scenarioId !== scenario.id) throw new Error(`Saved progress is for "${snap.scenarioId}", not "${scenario.id}".`);
  if (!Array.isArray(snap.actions) || !(snap.t >= 0)) throw new Error('Saved progress is damaged.');
}

/**
 * Rebuild an engine from a snapshot by replaying its actions at their original sim times. Throws if
 * an action no longer applies (for example, the scenario changed since the save was made).
 */
export function restore(scenario, snap, engineOptions) {
  checkSnapshot(snap, scenario);
  const engine = createEngine(scenario, engineOptions);
  engine.clock.advance(0); // fire t=0 events, as a new session does
  const catchUp = (t) => {
    const dt = t - engine.clock.t;
    if (dt > 0) engine.clock.advance(dt);
  };
  for (const a of snap.actions) {
    catchUp(a.t);
    engine.dispatch(a.type, a.payload);
  }
  catchUp(snap.t);
  return engine;
}
