// Append-only record of everything the responder did. The grader reads only this log
// (plus the closing notes), so every app interaction that matters must go through engine.dispatch().

function deepFreeze(value) {
  if (value && typeof value === 'object' && !Object.isFrozen(value)) {
    Object.freeze(value);
    for (const v of Object.values(value)) deepFreeze(v);
  }
  return value;
}

export function createActionLog() {
  const entries = [];
  return {
    /** @param {{t:number, at:string, type:string, target:string|null, payload:object}} e */
    append(e) {
      const entry = deepFreeze({
        seq: entries.length + 1,
        t: e.t,
        at: e.at,
        wall: e.wall ?? new Date().toISOString(),
        type: e.type,
        target: e.target ?? null,
        payload: structuredClone(e.payload ?? {}),
      });
      entries.push(entry);
      return entry;
    },
    all() {
      return entries.slice();
    },
    get length() {
      return entries.length;
    },
    toJSON() {
      return entries.slice();
    },
  };
}
