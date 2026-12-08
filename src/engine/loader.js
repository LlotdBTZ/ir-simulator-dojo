// Scenario loader: validates a scenario module's shape and returns a normalized copy.
// Validation errors are collected and thrown together so authors can fix them in one pass.
import { handlers } from './actions.js';

export class ScenarioError extends Error {
  constructor(id, problems) {
    super(`Scenario "${id}" is invalid:\n  - ${problems.join('\n  - ')}`);
    this.problems = problems;
  }
}

export const EVENT_TYPES = ['ticket.create', 'ticket.comment', 'chat.message', 'pr.open', 'pr.comment', 'pr.merge', 'pr.close', 'notify'];

function checkMatcher(m, where, problems) {
  if (!m || typeof m !== 'object') return problems.push(`${where}: matcher missing`);
  if (m.anyOf || m.allOf) {
    const list = m.anyOf ?? m.allOf;
    if (!Array.isArray(list) || !list.length) problems.push(`${where}: anyOf/allOf must be a non-empty array`);
    else list.forEach((x, i) => checkMatcher(x, `${where}[${i}]`, problems));
    return;
  }
  if (!m.type) return problems.push(`${where}: matcher needs a type`);
  const types = [].concat(m.type);
  for (const type of types) {
    if (!type.endsWith('*') && !type.startsWith('view.') && !handlers[type]) problems.push(`${where}: unknown action type "${type}"`);
  }
}

export function validateScenario(scn) {
  const problems = [];
  const id = scn?.id ?? '(no id)';
  for (const key of ['id', 'title', 'briefing', 'clock', 'seed', 'timeline', 'answerKey']) {
    if (scn?.[key] === undefined) problems.push(`missing "${key}"`);
  }
  if (problems.length) throw new ScenarioError(id, problems);

  if (Number.isNaN(Date.parse(scn.clock.start))) problems.push('clock.start must be an ISO date-time');

  // ids referenced by the seed must be unique
  const seen = new Set();
  for (const coll of ['users', 'groups', 'conditionalAccessPolicies', 'signIns', 'directoryAudits', 'servicePrincipals', 'oauth2PermissionGrants', 'riskDetections', 'devices']) {
    for (const item of scn.seed[coll] ?? []) {
      if (!item.id) problems.push(`seed.${coll}: item without id`);
      else if (seen.has(item.id)) problems.push(`seed: duplicate id "${item.id}"`);
      else seen.add(item.id);
    }
  }

  scn.timeline.forEach((ev, i) => {
    const where = `timeline[${i}]${ev.id ? ` (${ev.id})` : ''}`;
    if (!EVENT_TYPES.includes(ev.type)) problems.push(`${where}: unknown event type "${ev.type}"`);
    if (typeof ev.at !== 'number' && !ev.on) problems.push(`${where}: needs "at" (seconds) or "on" (matcher)`);
    if (ev.on) checkMatcher(ev.on, `${where}.on`, problems);
    if (ev.unless) checkMatcher(ev.unless, `${where}.unless`, problems);
  });

  const ak = scn.answerKey;
  if (typeof ak.passThreshold !== 'number') problems.push('answerKey.passThreshold must be a number');
  if (!ak.weights || typeof ak.weights.actions !== 'number' || typeof ak.weights.notes !== 'number') {
    problems.push('answerKey.weights needs numeric "actions" and "notes"');
  } else if (ak.weights.actions + ak.weights.notes !== 100) {
    problems.push('answerKey.weights.actions + weights.notes must equal 100');
  }
  const reqIds = new Set();
  (ak.required ?? []).forEach((r, i) => {
    if (!r.id || !r.label || typeof r.points !== 'number') problems.push(`answerKey.required[${i}]: needs id, label, points`);
    reqIds.add(r.id);
    checkMatcher(r.match, `answerKey.required[${i}].match`, problems);
  });
  (ak.order ?? []).forEach((o, i) => {
    if (typeof o.before === 'string' ? !reqIds.has(o.before) : !o.before) problems.push(`answerKey.order[${i}]: "before" must name a required id or be a matcher`);
    else if (typeof o.before !== 'string') checkMatcher(o.before, `answerKey.order[${i}].before`, problems);
    checkMatcher(o.after, `answerKey.order[${i}].after`, problems);
  });
  (ak.critical ?? []).forEach((c, i) => {
    checkMatcher(c.match, `answerKey.critical[${i}].match`, problems);
    if (c.unlessPrecededBy) checkMatcher(c.unlessPrecededBy, `answerKey.critical[${i}].unlessPrecededBy`, problems);
  });
  (ak.deductions ?? []).forEach((d, i) => {
    checkMatcher(d.match, `answerKey.deductions[${i}].match`, problems);
    if (d.unlessPrecededBy) checkMatcher(d.unlessPrecededBy, `answerKey.deductions[${i}].unlessPrecededBy`, problems);
  });
  (ak.rubric ?? []).forEach((c, i) => {
    if (!c.id || typeof c.weight !== 'number' || !Array.isArray(c.groups) || !c.groups.length) {
      problems.push(`answerKey.rubric[${i}]: needs id, weight and a non-empty groups array`);
    } else {
      c.groups.forEach((g, j) => {
        if (!Array.isArray(g.terms) || !g.terms.length) problems.push(`answerKey.rubric[${i}].groups[${j}]: needs terms`);
      });
    }
  });
  if (!ak.modelAnswer) problems.push('answerKey.modelAnswer is required');

  if (problems.length) throw new ScenarioError(id, problems);
  return scn;
}

/** Validate and return a defensive copy so a running engine can never alter the module's data. */
export function loadScenario(mod) {
  const scn = mod?.default ?? mod;
  validateScenario(scn);
  return structuredClone(scn);
}
