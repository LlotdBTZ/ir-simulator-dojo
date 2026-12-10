// Action matchers, shared by the timeline (triggered events) and the grader.
//
// Leaf matcher:  { type, target?, targetIn?, payload?, minLength? }
//   type      exact action type, an array of types, or a prefix wildcard such as 'pr.*'
//   target    exact target id (user id, method id, channel id, PR number as string, ...)
//   targetIn  any of these targets
//   payload   deep subset match against the action payload
//   minLength { field: n } trimmed string length of payload[field] must be >= n
//   latest    true: judge only the most recent entry with this type and target ("current state"),
//             so { type: 'user.setAccountEnabled', target: id, payload: { enabled: true }, latest: true }
//             means "the account is enabled now", not "it was enabled at some point". firstMatch() and
//             allMatches() (variants, grading) honor it; matches() on a single entry (triggered events)
//             does not, since those react to each action as it happens. `type` must be one exact type.
//             For a setting changed by a pair of actions, give the pair and the payload fields that
//             identify the setting: latest: { among: ['group.addMember', 'group.removeMember'], by: ['userId'] }
//             judges the most recent add or remove for that group and user.
// Combinators: { anyOf: [m, ...] }  earliest entry matching any
//              { allOf: [m, ...] }  every sub-matcher matched by some entry; completes at the latest of those

function typeMatches(actual, expected) {
  if (Array.isArray(expected)) return expected.some((t) => typeMatches(actual, t));
  if (expected.endsWith('*')) return actual.startsWith(expected.slice(0, -1));
  return actual === expected;
}

function isSubset(obj, pattern) {
  for (const [key, want] of Object.entries(pattern)) {
    const got = obj?.[key];
    if (want && typeof want === 'object' && !Array.isArray(want)) {
      if (!isSubset(got, want)) return false;
    } else if (got !== want) {
      return false;
    }
  }
  return true;
}

/** True if a single log entry satisfies a leaf (or anyOf of leaves) matcher. */
export function matches(entry, m) {
  if (!m || !entry) return false;
  if (m.anyOf) return m.anyOf.some((x) => matches(entry, x));
  if (m.allOf) return false; // compound: use firstMatch()
  if (m.type && !typeMatches(entry.type, m.type)) return false;
  if (m.target !== undefined && entry.target !== m.target) return false;
  if (m.targetIn && !m.targetIn.includes(entry.target)) return false;
  if (m.payload && !isSubset(entry.payload, m.payload)) return false;
  if (m.minLength) {
    for (const [field, n] of Object.entries(m.minLength)) {
      if (String(entry.payload?.[field] ?? '').trim().length < n) return false;
    }
  }
  return true;
}

/**
 * The entry at which matcher `m` is first satisfied, or null.
 * For allOf this is the latest of each part's first match (the moment the whole thing was done).
 */
export function firstMatch(entries, m) {
  if (!m) return null;
  if (m.allOf) {
    let last = null;
    for (const sub of m.allOf) {
      const e = firstMatch(entries, sub);
      if (!e) return null;
      if (!last || e.seq > last.seq) last = e;
    }
    return last;
  }
  if (m.anyOf) {
    let best = null;
    for (const sub of m.anyOf) {
      const e = firstMatch(entries, sub);
      if (e && (!best || e.seq < best.seq)) best = e;
    }
    return best;
  }
  if (m.latest) {
    const { payload, minLength, latest, ...key } = m;
    if (typeof latest === 'object') {
      // Same setting: any of the paired types, same target, same identifying payload fields
      key.type = latest.among;
      const ids = Object.fromEntries((latest.by ?? []).map((f) => [f, payload?.[f]]));
      if (Object.keys(ids).length) key.payload = ids;
    }
    for (let i = entries.length - 1; i >= 0; i--) {
      if (matches(entries[i], key)) return matches(entries[i], m) ? entries[i] : null;
    }
    return null;
  }
  return entries.find((e) => matches(e, m)) || null;
}

/** All entries matching a leaf/anyOf matcher, in order (with `latest`, at most the most recent one). */
export function allMatches(entries, m) {
  if (m?.latest) {
    const e = firstMatch(entries, m);
    return e ? [e] : [];
  }
  return entries.filter((e) => matches(e, m));
}
