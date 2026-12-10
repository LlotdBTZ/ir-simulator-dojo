// Scenario loader: validates a scenario module's shape and returns a normalized copy.
// Validation errors are collected and thrown together so authors can fix them in one pass.
import { handlers, FLAG_KINDS } from './actions.js';

export class ScenarioError extends Error {
  constructor(id, problems) {
    super(`Scenario "${id}" is invalid:\n  - ${problems.join('\n  - ')}`);
    this.problems = problems;
  }
}

export const EVENT_TYPES = ['ticket.create', 'ticket.comment', 'chat.message', 'pr.open', 'pr.comment', 'pr.merge', 'pr.close', 'notify', 'signIn.add', 'effect'];

/**
 * Validate a matcher. `eventIds` (signIn.add variants only) also allows { type: 'event', target }
 * for a timeline event that has fired.
 */
function checkMatcher(m, where, problems, eventIds = null) {
  if (!m || typeof m !== 'object') return problems.push(`${where}: matcher missing`);
  if (m.anyOf || m.allOf) {
    const list = m.anyOf ?? m.allOf;
    if (!Array.isArray(list) || !list.length) problems.push(`${where}: anyOf/allOf must be a non-empty array`);
    else list.forEach((x, i) => checkMatcher(x, `${where}[${i}]`, problems, eventIds));
    return;
  }
  if (!m.type) return problems.push(`${where}: matcher needs a type`);
  if (m.type === 'event') {
    if (!eventIds) problems.push(`${where}: "event" matchers are only available in signIn.add variants`);
    else if (!eventIds.has(m.target)) problems.push(`${where}: "${m.target}" is not a timeline event id`);
    return;
  }
  const types = [].concat(m.type);
  for (const type of types) {
    if (!type.endsWith('*') && !type.startsWith('view.') && !Object.hasOwn(handlers, type)) problems.push(`${where}: unknown action type "${type}"`);
  }
  if (m.latest && (typeof m.type !== 'string' || m.type.endsWith('*'))) problems.push(`${where}: "latest" needs a single exact action type`);
  if (m.latest && typeof m.latest === 'object') {
    const { among, by = [] } = m.latest;
    if (!Array.isArray(among) || !among.includes(m.type)) problems.push(`${where}: latest.among must list the action types of the setting, including "${m.type}"`);
    else for (const t of among) if (!Object.hasOwn(handlers, t)) problems.push(`${where}: latest.among has unknown action type "${t}"`);
    if (!Array.isArray(by) || by.some((f) => m.payload?.[f] === undefined)) problems.push(`${where}: every latest.by field must be set in the matcher's payload`);
  }
}

/** Timeline event ids as the engine assigns them (explicit id, or ev-<position>). */
const timelineIds = (scn) => (scn.timeline ?? []).map((ev, i) => ev.id ?? `ev-${i + 1}`);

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
  for (const coll of ['users', 'groups', 'conditionalAccessPolicies', 'signIns', 'directoryAudits', 'servicePrincipals', 'oauth2PermissionGrants', 'riskDetections', 'devices', 'roleDefinitions', 'roleAssignments', 'roleEligibilities']) {
    for (const item of scn.seed[coll] ?? []) {
      if (!item.id) problems.push(`seed.${coll}: item without id`);
      else if (seen.has(item.id)) problems.push(`seed: duplicate id "${item.id}"`);
      else seen.add(item.id);
    }
  }

  const eventIds = new Set(timelineIds(scn));
  scn.timeline.forEach((ev, i) => {
    const where = `timeline[${i}]${ev.id ? ` (${ev.id})` : ''}`;
    if (!EVENT_TYPES.includes(ev.type)) problems.push(`${where}: unknown event type "${ev.type}"`);
    if (typeof ev.at !== 'number' && !ev.on) problems.push(`${where}: needs "at" (seconds) or "on" (matcher)`);
    if (ev.on) checkMatcher(ev.on, `${where}.on`, problems);
    if (ev.unless) checkMatcher(ev.unless, `${where}.unless`, problems);
    if (ev.type === 'effect') {
      if (!Array.isArray(ev.effects) || !ev.effects.length) problems.push(`${where}: effect needs a non-empty effects array`);
      else ev.effects.forEach((e, j) => { if (!Object.hasOwn(handlers, e?.type)) problems.push(`${where}.effects[${j}]: unknown action type "${e?.type}"`); });
    }
    if (ev.type === 'signIn.add') {
      if (!ev.signIn || typeof ev.signIn !== 'object') problems.push(`${where}: signIn.add needs a signIn record`);
      (ev.variants ?? []).forEach((v, j) => {
        checkMatcher(v.if, `${where}.variants[${j}].if`, problems, eventIds);
        if (v.unless) checkMatcher(v.unless, `${where}.variants[${j}].unless`, problems, eventIds);
      });
    }
  });

  const ak = scn.answerKey;
  if (typeof ak.passThreshold !== 'number') problems.push('answerKey.passThreshold must be a number');
  if (!ak.weights || typeof ak.weights.actions !== 'number' || typeof ak.weights.findings !== 'number') {
    problems.push('answerKey.weights needs numeric "actions" and "findings"');
  } else if (ak.weights.actions + ak.weights.findings !== 100) {
    problems.push('answerKey.weights.actions + weights.findings must equal 100');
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
  if (ak.attackerAccess) {
    const aa = ak.attackerAccess;
    const ids = timelineIds(scn);
    const bg = new Set((scn.timeline ?? []).flatMap((ev, i) => (ev.type === 'signIn.add' ? [ids[i]] : [])));
    if (!Array.isArray(aa.events) || !aa.events.length) problems.push('answerKey.attackerAccess.events: needs a non-empty array of signIn.add event ids');
    else for (const id of aa.events) if (!bg.has(id)) problems.push(`answerKey.attackerAccess.events: "${id}" is not a signIn.add event in the timeline`);
    if (!(aa.points >= 0)) problems.push('answerKey.attackerAccess.points: must be a number ≥ 0');
    if (!aa.message) problems.push('answerKey.attackerAccess.message: required');
  }
  // Planted errors and decoys: every target must point at evidence that exists in the scenario.
  const known = evidenceKeys(scn);
  const checkTargets = (targets, where) => {
    if (!Array.isArray(targets) || !targets.length) return problems.push(`${where}: needs a non-empty targets array`);
    for (const t of targets) {
      const [kind] = String(t).split(':');
      if (!FLAG_KINDS.includes(kind)) problems.push(`${where}: unknown target kind in "${t}"`);
      else if (!known.has(t)) problems.push(`${where}: target "${t}" does not exist in the scenario`);
    }
  };
  if (!Array.isArray(ak.findings) || !ak.findings.length) {
    problems.push('answerKey.findings: needs at least one planted error');
  } else {
    ak.findings.forEach((f, i) => {
      if (!f.id || !f.label || typeof f.points !== 'number') problems.push(`answerKey.findings[${i}]: needs id, label, points`);
      checkTargets(f.targets, `answerKey.findings[${i}]`);
    });
    const total = ak.findings.reduce((n, f) => n + (f.points ?? 0), 0);
    if (ak.weights && total !== ak.weights.findings) problems.push(`answerKey.findings points must sum to weights.findings (${total} ≠ ${ak.weights.findings})`);
    const seen = new Map();
    ak.findings.forEach((f) => (f.targets ?? []).forEach((t) => {
      if (seen.has(t)) problems.push(`answerKey.findings: target "${t}" belongs to both "${seen.get(t)}" and "${f.id}"`);
      seen.set(t, f.id);
    }));
  }
  (ak.decoys ?? []).forEach((d, i) => {
    if (!d.id || !d.message) problems.push(`answerKey.decoys[${i}]: needs id and message`);
    checkTargets(d.targets, `answerKey.decoys[${i}]`);
  });
  if (!ak.modelAnswer) problems.push('answerKey.modelAnswer is required');

  if (problems.length) throw new ScenarioError(id, problems);
  return scn;
}

/** Every "kind:id" key a responder could flag in this scenario (seed objects and timeline events). */
export function evidenceKeys(scn) {
  const seed = scn.seed ?? {};
  const keys = new Set(['consentSettings:authorizationPolicy']);
  const add = (kind, items, idOf = (x) => x.id) => (items ?? []).forEach((x) => keys.add(`${kind}:${idOf(x)}`));
  add('signIn', seed.signIns);
  add('audit', seed.directoryAudits);
  add('user', seed.users);
  add('authMethod', (seed.users ?? []).flatMap((u) => u.authenticationMethods ?? []));
  add('group', seed.groups);
  add('caPolicy', seed.conditionalAccessPolicies);
  add('servicePrincipal', seed.servicePrincipals);
  add('grant', seed.oauth2PermissionGrants);
  add('device', seed.devices);
  add('riskDetection', seed.riskDetections);
  add('roleAssignment', seed.roleAssignments);
  add('roleEligibility', seed.roleEligibilities);
  add('application', seed.applications);
  add('credential', (seed.applications ?? []).flatMap((a) => [...(a.passwordCredentials ?? []), ...(a.keyCredentials ?? [])].map((c) => ({ id: `${a.id}:${c.keyId}` }))));
  add('appRoleAssignment', seed.appRoleAssignments);
  add('pr', seed.pullRequests, (p) => p.number);
  add('chat', seed.chat?.messages);
  add('ticketComment', (seed.tickets ?? []).flatMap((t) => t.comments ?? []));
  for (const ev of scn.timeline ?? []) {
    if (ev.type === 'pr.open') keys.add(`pr:${ev.pr.number}`);
    if (ev.type === 'chat.message' && ev.id) keys.add(`chat:${ev.id}`);
    if (ev.type === 'ticket.comment' && ev.id) keys.add(`ticketComment:${ev.id}`);
  }
  return keys;
}

/** Validate and return a defensive copy so a running engine can never alter the module's data. */
export function loadScenario(mod) {
  const scn = mod?.default ?? mod;
  validateScenario(scn);
  return structuredClone(scn);
}
