// Findings: each scenario plants a fixed set of errors. The responder catches one by flagging any
// piece of evidence listed in its `targets` (keys of the form "kind:id", e.g. "signIn:<id>").
// Flags on anything else are false positives; flags on listed decoys (tempting but benign
// evidence) cost the decoy's own points. Each flag may carry a one-line reason (finding.note):
// it is reported back in the debrief but never scored.

const DEFAULT_FALSE_POSITIVE_POINTS = 1;
const DEFAULT_DECOY_POINTS = 3;

/** Flags still held when the scenario ended (a later unflag removes an earlier flag). */
export function flagsAtClose(log) {
  const held = new Map();
  for (const e of log) {
    if (e.type === 'finding.flag') held.set(e.target, { key: e.target, kind: e.payload.kind, id: String(e.payload.id), label: e.payload.label ?? e.target, reason: '', at: e.at, t: e.t, seq: e.seq });
    else if (e.type === 'finding.note' && held.has(e.target)) held.get(e.target).reason = String(e.payload.reason ?? '').trim();
    else if (e.type === 'finding.unflag') held.delete(e.target);
  }
  return [...held.values()].sort((a, b) => a.seq - b.seq);
}

/**
 * @param knownKeys optional Set of every "kind:id" that existed in the scenario up front. Flags on anything
 *   else (evidence that only appeared during play, such as the attacker's later sign-in attempts) are
 *   listed as not scored instead of counting as false positives.
 */
export function scoreFindings(answerKey, log, { knownKeys = null } = {}) {
  const flags = flagsAtClose(log);
  const planted = answerKey.findings ?? [];
  const findings = planted.map((f) => {
    const hit = flags.find((fl) => f.targets.includes(fl.key)) ?? null;
    return {
      id: f.id, label: f.label, points: f.points, caught: !!hit,
      at: hit?.at ?? null, t: hit?.t ?? null, flag: hit?.key ?? null, flagLabel: hit?.label ?? null, reason: hit?.reason || null,
      evidence: f.evidence ?? null, why: f.why ?? null,
    };
  });

  const plantedTargets = new Set(planted.flatMap((f) => f.targets));
  const decoyByTarget = new Map((answerKey.decoys ?? []).flatMap((d) => d.targets.map((t) => [t, d])));
  const falsePositives = flags
    .filter((fl) => !plantedTargets.has(fl.key))
    .map((fl) => {
      const decoy = decoyByTarget.get(fl.key);
      const neutral = !decoy && knownKeys && !knownKeys.has(fl.key);
      return {
        key: fl.key, label: fl.label, reason: fl.reason || null, at: fl.at, t: fl.t,
        decoy: !!decoy, decoyId: decoy?.id ?? null, neutral: !!neutral,
        message: decoy?.message ?? (neutral ? 'Evidence that appeared during the scenario, not one of the planted errors: not scored.' : 'Flagged as a finding, but it is not one of the planted errors.'),
        points: decoy ? decoy.points ?? DEFAULT_DECOY_POINTS : neutral ? 0 : answerKey.falsePositivePoints ?? DEFAULT_FALSE_POSITIVE_POINTS,
      };
    });

  const possible = planted.reduce((s, f) => s + f.points, 0);
  const caughtPoints = findings.filter((f) => f.caught).reduce((s, f) => s + f.points, 0);
  const penalty = falsePositives.reduce((s, f) => s + f.points, 0);
  const weight = answerKey.weights.findings;
  const score = possible ? Math.max(0, (weight * (caughtPoints - penalty)) / possible) : 0;

  return {
    findings,
    falsePositives,
    flags,
    caught: findings.filter((f) => f.caught).length,
    total: findings.length,
    caughtPoints,
    possible,
    penalty,
    score,
    max: weight,
  };
}
