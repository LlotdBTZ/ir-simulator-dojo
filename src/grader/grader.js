// Grader: combines rule checks over the action log (response actions) with the planted errors the
// responder caught (flagged evidence) into one result object. Pure and synchronous: no network,
// no AI, the same result every time for the same log.
import { checkRequired, checkOrder, checkCritical, checkDeductions, checkAttackerAccess, timeToContainment } from './rules.js';
import { scoreFindings } from './findings.js';
import { firstMatch } from '../engine/match.js';
import { evidenceKeys } from '../engine/loader.js';

const round1 = (n) => Math.round(n * 10) / 10;

/**
 * @param {object} p
 * @param {object} p.answerKey   scenario.answerKey
 * @param {Array}  p.log         action log entries ({ seq, t, at, type, target, payload })
 * @param {string} p.notes       closure notes (shown in the report, not scored)
 * @param {string} p.startIso    scenario clock start (t = 0)
 * @param {object} [p.meta]      { id, title } for the report
 * @param {Array}  [p.background] background sign-ins that fired ({ eventId, signInId, t, at, success })
 */
export function grade({ answerKey: ak, log, notes = '', startIso, meta = {}, knownKeys = null, background = [] }) {
  const required = checkRequired(ak, log);
  const order = checkOrder(ak, log);
  const critical = checkCritical(ak, log);
  const deductions = [...checkDeductions(ak, log), ...checkAttackerAccess(ak, background)];
  const containment = timeToContainment(ak, log, startIso);
  const findings = scoreFindings(ak, log, { knownKeys });

  // ---- actions score ----
  const possible = required.reduce((s, r) => s + r.points, 0);
  const earnedRaw = required.filter((r) => r.done).reduce((s, r) => s + r.points, 0);
  const penalties = order.reduce((s, o) => s + o.points, 0) + deductions.reduce((s, d) => s + d.points, 0);
  const earned = Math.max(0, earnedRaw - penalties);
  const actionsScore = possible ? (ak.weights.actions * earned) / possible : ak.weights.actions;

  const score = Math.round(actionsScore + findings.score);
  const pass = critical.length === 0 && score >= ak.passThreshold;

  // ---- narrative ----
  const strengths = [];
  for (const f of findings.findings) if (f.caught) strengths.push(`Caught: ${f.label}`);
  for (const r of required) if (r.done) strengths.push(r.label);
  if (containment?.targetSeconds && containment.seconds <= containment.targetSeconds) {
    strengths.push(`Fast containment: ${containment.label} within ${Math.max(1, Math.ceil(containment.seconds / 60))} min of the ticket opening`);
  }
  const orderRulesTriggered = (ak.order ?? []).some((rule) => firstMatch(log, rule.after));
  if (orderRulesTriggered && !order.length && !critical.length) strengths.push('Correct order of operations: access restored only after containment');

  const misses = [
    ...findings.findings.filter((f) => !f.caught).map((f) => ({ kind: 'finding', id: f.id, label: f.label, detail: f.why, evidence: f.evidence })),
    ...findings.falsePositives.filter((f) => !f.neutral).map((f) => ({ kind: 'false-positive', id: f.key, label: f.label, detail: `${f.message} (−${f.points})`, evidence: null })),
    ...required.filter((r) => !r.done).map((r) => ({ kind: 'action', id: r.id, label: r.label, detail: r.why, evidence: r.evidence })),
    ...order.map((o) => ({ kind: 'order', id: o.id, label: 'Order of operations', detail: o.message, evidence: o.evidence })),
  ];

  const risky = [
    ...critical.map((c) => ({ critical: true, label: c.label, message: c.message, at: c.at, t: c.t, evidence: c.evidence })),
    ...deductions.map((d) => ({ critical: false, label: d.points ? `−${d.points} pts` : 'Caution', message: d.message, at: d.at, t: d.t, evidence: d.evidence ?? null })),
  ];

  return {
    scenarioId: meta.id ?? null,
    scenarioTitle: meta.title ?? null,
    grader: { actions: 'rules-v1', findings: 'planted-errors-v1' },
    pass,
    verdict: pass ? 'PASS' : 'FAIL',
    verdictReason: critical.length ? 'critical' : pass ? 'score' : 'below-threshold',
    score,
    passThreshold: ak.passThreshold,
    breakdown: {
      actions: { score: round1(actionsScore), max: ak.weights.actions, earned, possible, penalties },
      findings: { score: round1(findings.score), max: findings.max, caught: findings.caught, total: findings.total, penalty: findings.penalty },
    },
    findings,
    required,
    orderViolations: order,
    criticalFails: critical,
    deductions,
    notes: { text: notes },
    strengths,
    misses,
    risky,
    timeToContainment: containment,
    modelAnswer: ak.modelAnswer,
  };
}

/** Convenience wrapper for a finished engine. */
export function gradeRun(engine) {
  return grade({
    answerKey: engine.scenario.answerKey,
    log: engine.log,
    notes: engine.closure?.notes ?? '',
    startIso: engine.clock.startIso,
    meta: { id: engine.scenario.id, title: engine.scenario.title },
    knownKeys: evidenceKeys(engine.scenario),
    background: engine.background,
  });
}
