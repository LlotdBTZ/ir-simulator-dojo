// Grader: combines rule checks over the action log with notes grading into one result object.
//
// grade() is async and takes the notes grader as a parameter, so a future AI notes grader
// (same gradeNotes interface, see notesGrader.js) can be swapped in without touching callers.
import { checkRequired, checkOrder, checkCritical, checkDeductions, timeToContainment } from './rules.js';
import { keywordNotesGrader } from './notesGrader.js';
import { firstMatch } from '../engine/match.js';

const round1 = (n) => Math.round(n * 10) / 10;

/**
 * @param {object} p
 * @param {object} p.answerKey   scenario.answerKey
 * @param {Array}  p.log         action log entries ({ seq, t, at, type, target, payload })
 * @param {string} p.notes       closure notes
 * @param {string} p.startIso    scenario clock start (t = 0)
 * @param {object} [p.notesGrader]
 * @param {object} [p.meta]      { id, title } for the report
 */
export async function grade({ answerKey: ak, log, notes = '', startIso, notesGrader = keywordNotesGrader, meta = {} }) {
  const required = checkRequired(ak, log);
  const order = checkOrder(ak, log);
  const critical = checkCritical(ak, log);
  const deductions = checkDeductions(ak, log);
  const containment = timeToContainment(ak, log, startIso);

  // ---- actions score ----
  const possible = required.reduce((s, r) => s + r.points, 0);
  const earnedRaw = required.filter((r) => r.done).reduce((s, r) => s + r.points, 0);
  const penalties = order.reduce((s, o) => s + o.points, 0) + deductions.reduce((s, d) => s + d.points, 0);
  const earned = Math.max(0, earnedRaw - penalties);
  const actionsScore = possible ? (ak.weights.actions * earned) / possible : ak.weights.actions;

  // ---- notes score ----
  const rubric = ak.rubric ?? [];
  const { concepts: graded } = await notesGrader.gradeNotes(notes, rubric);
  const byId = new Map(graded.map((c) => [c.id, c]));
  const concepts = rubric.map((c) => {
    const g = byId.get(c.id) ?? { credit: 0, matchedGroups: [], missingGroups: c.groups.map((x) => x.label) };
    return { id: c.id, label: c.label, weight: c.weight, credit: g.credit, matched: g.credit >= 1, matchedGroups: g.matchedGroups, missingGroups: g.missingGroups, hint: c.hint ?? null, evidence: c.evidence ?? null };
  });
  const totalWeight = rubric.reduce((s, c) => s + c.weight, 0);
  const notesScore = totalWeight ? (ak.weights.notes * concepts.reduce((s, c) => s + c.weight * c.credit, 0)) / totalWeight : 0;

  const score = Math.round(actionsScore + notesScore);
  const pass = critical.length === 0 && score >= ak.passThreshold;

  // ---- narrative ----
  const strengths = [];
  for (const r of required) if (r.done) strengths.push(r.label);
  if (containment?.targetSeconds && containment.seconds <= containment.targetSeconds) {
    strengths.push(`Fast containment: ${containment.label} within ${Math.max(1, Math.ceil(containment.seconds / 60))} min of the ticket opening`);
  }
  const orderRulesTriggered = (ak.order ?? []).some((rule) => firstMatch(log, rule.after));
  if (orderRulesTriggered && !order.length && !critical.length) strengths.push('Correct order of operations: access restored only after containment');
  for (const c of concepts) if (c.matched) strengths.push(`Notes covered: ${c.label}`);

  const misses = [
    ...required.filter((r) => !r.done).map((r) => ({ kind: 'action', id: r.id, label: r.label, detail: r.why, evidence: r.evidence })),
    ...order.map((o) => ({ kind: 'order', id: o.id, label: 'Order of operations', detail: o.message, evidence: o.evidence })),
    ...concepts.filter((c) => !c.matched).map((c) => ({
      kind: 'notes', id: c.id, label: `Notes: ${c.label}${c.credit > 0 ? ' (partial)' : ''}`,
      detail: [c.hint, c.missingGroups.length ? `Missing: ${c.missingGroups.join(', ')}.` : ''].filter(Boolean).join(' '),
      evidence: c.evidence,
    })),
  ];

  const risky = [
    ...critical.map((c) => ({ critical: true, label: c.label, message: c.message, at: c.at, t: c.t, evidence: c.evidence })),
    ...deductions.map((d) => ({ critical: false, label: d.points ? `−${d.points} pts` : 'Caution', message: d.message, at: d.at, t: d.t })),
  ];

  return {
    scenarioId: meta.id ?? null,
    scenarioTitle: meta.title ?? null,
    grader: { actions: 'rules-v1', notes: notesGrader.id },
    pass,
    verdict: pass ? 'PASS' : 'FAIL',
    verdictReason: critical.length ? 'critical' : pass ? 'score' : 'below-threshold',
    score,
    passThreshold: ak.passThreshold,
    breakdown: {
      actions: { score: round1(actionsScore), max: ak.weights.actions, earned, possible, penalties },
      notes: { score: round1(notesScore), max: ak.weights.notes },
    },
    required,
    orderViolations: order,
    criticalFails: critical,
    deductions,
    notes: { text: notes, concepts },
    strengths,
    misses,
    risky,
    timeToContainment: containment,
    modelAnswer: ak.modelAnswer,
  };
}

/** Convenience wrapper for a finished engine. */
export function gradeRun(engine, { notesGrader } = {}) {
  return grade({
    answerKey: engine.scenario.answerKey,
    log: engine.log,
    notes: engine.closure?.notes ?? '',
    startIso: engine.clock.startIso,
    notesGrader,
    meta: { id: engine.scenario.id, title: engine.scenario.title },
  });
}
