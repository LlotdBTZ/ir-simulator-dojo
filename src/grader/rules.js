// Rule checks over the action log: required actions, order constraints, critical fails, deductions.
// Pure functions of (answerKey, log); no engine or DOM access.
import { firstMatch, allMatches } from '../engine/match.js';

const stamp = (e) => (e ? { at: e.at, t: e.t, seq: e.seq } : {});

export function checkRequired(answerKey, log) {
  return (answerKey.required ?? []).map((r) => {
    const hit = firstMatch(log, r.match);
    return { id: r.id, label: r.label, points: r.points, done: !!hit, ...stamp(hit), evidence: r.evidence ?? null, why: r.why ?? null };
  });
}

/** An order rule is violated when `after` happens and `before` had not happened yet. */
export function checkOrder(answerKey, log) {
  const required = new Map((answerKey.required ?? []).map((r) => [r.id, r]));
  const out = [];
  for (const rule of answerKey.order ?? []) {
    const beforeMatcher = typeof rule.before === 'string' ? required.get(rule.before)?.match : rule.before;
    const after = firstMatch(log, rule.after);
    if (!after) continue;
    const before = firstMatch(log, beforeMatcher);
    if (!before || before.seq > after.seq) {
      out.push({ id: rule.id, message: rule.message, points: rule.points ?? 0, ...stamp(after), evidence: rule.evidence ?? null });
    }
  }
  return out;
}

/**
 * Critical fails. `unlessPrecededBy` turns a rule into "X happened while Y had not yet happened",
 * e.g. re-enabling the account while the attacker's authenticator was still registered.
 */
export function checkCritical(answerKey, log) {
  const out = [];
  for (const rule of answerKey.critical ?? []) {
    let hit = null;
    if (rule.unlessPrecededBy) {
      hit = allMatches(log, rule.match).find((e) => !firstMatch(log.filter((x) => x.seq < e.seq), rule.unlessPrecededBy)) ?? null;
    } else {
      hit = firstMatch(log, rule.match);
    }
    if (hit) out.push({ id: rule.id, label: rule.label, message: rule.message, ...stamp(hit), evidence: rule.evidence ?? null });
  }
  return out;
}

export function checkDeductions(answerKey, log) {
  const out = [];
  for (const rule of answerKey.deductions ?? []) {
    const hit = rule.unlessPrecededBy
      ? allMatches(log, rule.match).find((e) => !firstMatch(log.filter((x) => x.seq < e.seq), rule.unlessPrecededBy)) ?? null
      : firstMatch(log, rule.match);
    if (hit) out.push({ id: rule.id, message: rule.message, points: rule.points ?? 0, ...stamp(hit) });
  }
  return out;
}

/** Seconds from scenario start (t=0) to the containment action, or null if never contained. */
export function timeToContainment(answerKey, log, startIso) {
  const c = answerKey.containment;
  if (!c) return null;
  const hit = firstMatch(log, c.action);
  if (!hit) return null;
  const startMs = Date.parse(startIso);
  return {
    seconds: hit.t,
    fromIso: startIso,
    toIso: hit.at,
    label: c.label,
    targetSeconds: c.targetSeconds ?? null,
    dwellSeconds: c.compromiseAt ? Math.round((startMs + hit.t * 1000 - Date.parse(c.compromiseAt)) / 1000) : null,
    compromiseAt: c.compromiseAt ?? null,
    compromiseLabel: c.compromiseLabel ?? null,
  };
}

/**
 * Attacker access: each background sign-in listed in `answerKey.attackerAccess.events` that
 * succeeded (the attacker was still, or again, able to get in when it fired) costs `points`.
 * `background` is the engine's record of those sign-ins as they fired.
 */
export function checkAttackerAccess(answerKey, background = []) {
  const rule = answerKey.attackerAccess;
  if (!rule) return [];
  const events = new Set(rule.events);
  return background
    .filter((b) => b.success && events.has(b.eventId))
    .map((b) => ({
      id: `attacker-access:${b.eventId}`,
      message: rule.message,
      points: rule.points ?? 0,
      at: b.at,
      t: b.t,
      evidence: { route: `#/identity/signins/${b.signInId}`, label: rule.evidenceLabel ?? 'The successful sign-in' },
    }));
}
