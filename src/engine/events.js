// Minimal pub/sub. `*` listeners receive (type, data) for every event.
export function createEmitter() {
  const handlers = new Map();
  return {
    on(type, fn) {
      if (!handlers.has(type)) handlers.set(type, new Set());
      handlers.get(type).add(fn);
      return () => handlers.get(type)?.delete(fn);
    },
    emit(type, data) {
      for (const fn of [...(handlers.get(type) || [])]) fn(data);
      for (const fn of [...(handlers.get('*') || [])]) fn(type, data);
    },
    clear() {
      handlers.clear();
    },
  };
}
