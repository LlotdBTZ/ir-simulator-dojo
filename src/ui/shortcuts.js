// Keyboard shortcuts for a running scenario. Pure mapping from a key event to a command, so the
// rules (what is ignored while typing, which keys do what) are testable without a DOM.

export const SHORTCUTS = [
  { keys: ['1', '2', '3', '4', '5'], label: 'Switch tool: Identity console, Tickets, Chat, Code review, Findings' },
  { keys: ['p'], label: 'Pause or resume the clock' },
  { keys: ['n'], label: 'Skip to the next scheduled event' },
  { keys: ['+'], label: 'Speed up' },
  { keys: ['-'], label: 'Slow down' },
  { keys: ['b'], label: 'Show the briefing' },
  { keys: ['?'], label: 'Show these shortcuts' },
  { keys: ['Esc'], label: 'Close a dialog' },
];

const TYPING = new Set(['INPUT', 'TEXTAREA', 'SELECT']);

/**
 * Map a keydown to a command, or null if the key should be left alone.
 * @param {{key:string, ctrlKey?:boolean, metaKey?:boolean, altKey?:boolean, target?:{tagName?:string, isContentEditable?:boolean}}} e
 * @param {{dialogOpen?:boolean, appIds?:string[]}} env
 * @returns {null | {cmd:'app', id:string} | {cmd:'pause'|'skip'|'faster'|'slower'|'briefing'|'help'}}
 */
export function commandFor(e, { dialogOpen = false, appIds = [] } = {}) {
  if (e.ctrlKey || e.metaKey || e.altKey) return null; // leave browser and OS shortcuts alone
  const t = e.target;
  if (t && (TYPING.has(t.tagName) || t.isContentEditable)) return null; // typing in a field
  if (dialogOpen) return null; // a dialog owns the keyboard (Esc closes it)
  const k = e.key;
  if (/^[1-9]$/.test(k)) {
    const id = appIds[Number(k) - 1];
    return id ? { cmd: 'app', id } : null;
  }
  switch (k.length === 1 ? k.toLowerCase() : k) {
    case 'p': return { cmd: 'pause' };
    case 'n': return { cmd: 'skip' };
    case '+': case '=': return { cmd: 'faster' };
    case '-': case '_': return { cmd: 'slower' };
    case 'b': return { cmd: 'briefing' };
    case '?': return { cmd: 'help' };
    default: return null;
  }
}

/** Next speed in `speeds` (ascending) in direction `dir` (+1 / -1); stays at the ends. */
export function stepSpeed(speeds, current, dir) {
  const i = speeds.indexOf(current);
  const j = Math.min(speeds.length - 1, Math.max(0, (i < 0 ? 1 : i) + dir));
  return speeds[j];
}
