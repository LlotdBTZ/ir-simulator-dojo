// Results screen: verdict, score, containment time, strengths, misses linked to evidence,
// risky actions, scoring breakdown, notes vs model answer, and the action log.
import { h, mount, icon } from '../ui/dom.js';
import { badge, markdown, button } from '../ui/components.js';
import { fmtClock, fmtDuration, fmtShort, methodDetail, methodLabel } from '../ui/format.js';

const ACTION_LABELS = {
  'user.setAccountEnabled': (p) => (p.enabled ? 'Enabled account' : 'Disabled account'),
  'user.resetPassword': (p) => `Reset password${p.forceChangePasswordNextSignIn ? ' (force change)' : ''}`,
  'user.revokeSessions': () => 'Revoked sessions',
  'authMethod.delete': () => 'Deleted authentication method',
  'group.addMember': () => 'Added group member',
  'group.removeMember': () => 'Removed group member',
  'ca.addExclusion': () => 'Added CA exclusion',
  'ca.removeExclusion': () => 'Removed CA exclusion',
  'servicePrincipal.setAccountEnabled': (p) => (p.enabled ? 'Enabled application' : 'Disabled application'),
  'servicePrincipal.delete': () => 'Deleted application',
  'servicePrincipal.grantAdminConsent': () => 'Granted admin consent',
  'oauth2Grant.delete': () => 'Revoked permission grant',
  'tenant.setUserConsent': (p) => `Set user consent: ${{ all: 'allow all apps', verifiedLow: 'verified publishers, low impact', none: 'not allowed' }[p.policy] ?? p.policy}`,
  'riskyUser.confirmCompromised': () => 'Confirmed user compromised',
  'riskyUser.dismiss': () => 'Dismissed user risk',
  'device.setAccountEnabled': (p) => (p.enabled ? 'Enabled device' : 'Disabled device'),
  'device.delete': () => 'Deleted device',
  'finding.flag': () => 'Flagged finding',
  'finding.unflag': () => 'Removed flag',
  'finding.note': (p) => (p.reason ? 'Gave reason' : 'Cleared reason'),
  'ticket.comment': () => 'Commented on ticket',
  'ticket.setStatus': (p) => `Set ticket status: ${p.status}`,
  'ticket.close': () => 'Closed ticket',
  'chat.post': () => 'Posted in chat',
  'pr.comment': () => 'Commented on PR',
  'pr.approve': () => 'Approved PR',
  'pr.requestChanges': () => 'Requested changes on PR',
  'pr.merge': () => 'Merged PR',
  'pr.close': () => 'Closed PR',
  'view.signIn': () => 'Viewed sign-in',
  'view.audit': () => 'Viewed audit entry',
  'view.user': () => 'Viewed user',
  'view.authMethods': () => 'Viewed authentication methods',
  'view.group': () => 'Viewed group',
  'view.caPolicy': () => 'Viewed CA policy',
  'view.pr': () => 'Opened PR',
  'view.prFiles': () => 'Reviewed PR diff',
  'view.ticket': () => 'Opened ticket',
  'view.servicePrincipal': () => 'Viewed application',
  'view.appPermissions': () => 'Reviewed application permissions',
  'view.consentSettings': () => 'Viewed consent settings',
  'view.riskyUser': () => 'Viewed risky user',
  'view.riskDetection': () => 'Viewed risk detection',
  'view.device': () => 'Viewed device',
  'view.role': () => 'Viewed role',
  'role.removeAssignment': () => 'Removed role assignment',
  'role.removeEligibility': () => 'Removed PIM eligibility',
  'ca.setState': (p) => `Set CA policy state: ${{ enabled: 'On', disabled: 'Off', enabledForReportingButNotEnforced: 'Report-only' }[p.state] ?? p.state}`,
  'view.channel': () => 'Opened chat channel',
  'application.removePassword': () => 'Removed client secret',
  'application.removeKey': () => 'Removed certificate',
  'application.removeOwner': () => 'Removed app owner',
  'servicePrincipal.removeAppRoleAssignment': () => 'Removed application permission',
  'view.application': () => 'Viewed app registration',
  'view.appCredentials': () => 'Reviewed app credentials',
};

/** Human-readable target for an action log entry, resolved against the (final) world. */
export function describeTarget(entry, engine) {
  const s = engine.select;
  const p = entry.payload ?? {};
  switch (entry.type) {
    case 'authMethod.delete': {
      // the method is gone from state, so describe it from the original seed
      const u = engine.scenario.seed.users.find((x) => x.id === p.userId);
      const m = u?.authenticationMethods.find((x) => x.id === p.methodId);
      return m ? `${methodLabel(m)} "${methodDetail(m)}" (${u.displayName})` : entry.target;
    }
    case 'group.addMember':
    case 'group.removeMember':
      return `${s.nameOf(p.userId)} → ${s.nameOf(p.groupId)}`;
    case 'ca.addExclusion':
    case 'ca.removeExclusion':
      return `${s.nameOf(p.userId ?? p.groupId)} on ${s.policy(p.policyId)?.displayName ?? p.policyId}`;
    case 'view.signIn': {
      const si = s.signIn(entry.target);
      return si ? `${fmtShort(si.createdDateTime, engine.clock.tz)} · ${si.ipAddress} · ${si.location?.city ?? ''}` : entry.target;
    }
    case 'view.audit': {
      const a = s.audit(entry.target);
      return a ? `${a.activityDisplayName} (${fmtShort(a.activityDateTime, engine.clock.tz)})` : entry.target;
    }
    case 'servicePrincipal.setAccountEnabled':
    case 'servicePrincipal.delete':
    case 'servicePrincipal.grantAdminConsent':
    case 'view.servicePrincipal':
    case 'view.appPermissions':
      return spName(engine, p.servicePrincipalId ?? entry.target);
    case 'oauth2Grant.delete': {
      const g = engine.scenario.seed.oauth2PermissionGrants?.find((x) => x.id === entry.target);
      const principal = g?.principalId ?? p.principalId;
      const client = g?.clientId ?? p.clientId;
      return `${spName(engine, client)} for ${principal ? s.nameOf(principal) : 'all users'}`;
    }
    case 'role.removeAssignment':
    case 'role.removeEligibility': {
      const seedList = entry.type === 'role.removeAssignment' ? engine.scenario.seed.roleAssignments : engine.scenario.seed.roleEligibilities;
      const a = seedList?.find((x) => x.id === entry.target);
      return a ? `${s.role(a.roleDefinitionId)?.displayName ?? a.roleDefinitionId} for ${s.nameOf(a.principalId)}` : entry.target;
    }
    case 'view.role':
      return s.role(entry.target)?.displayName ?? entry.target;
    case 'application.removePassword':
    case 'application.removeKey': {
      // the credential is gone from state, so describe it from the original seed
      const app = engine.scenario.seed.applications?.find((a) => a.id === p.applicationId || a.appId === p.applicationId);
      const cred = app && [...(app.passwordCredentials ?? []), ...(app.keyCredentials ?? [])].find((c) => c.keyId === p.keyId);
      return app ? `"${cred?.displayName ?? p.keyId}" on ${app.displayName}` : entry.target;
    }
    case 'application.removeOwner':
      return `${s.nameOf(p.userId)} from ${s.application(p.applicationId)?.displayName ?? p.applicationId}`;
    case 'view.application':
    case 'view.appCredentials':
      return s.application(entry.target)?.displayName ?? entry.target;
    case 'servicePrincipal.removeAppRoleAssignment': {
      const a = engine.scenario.seed.appRoleAssignments?.find((x) => x.id === entry.target);
      return a ? `${s.appRole(a.resourceId, a.appRoleId)?.value ?? a.appRoleId} for ${s.nameOf(a.principalId)}` : entry.target;
    }
    case 'ca.setState':
      return s.policy(entry.target)?.displayName ?? entry.target;
    case 'device.setAccountEnabled':
    case 'device.delete':
    case 'view.device':
      return s.device(entry.target)?.displayName ?? engine.scenario.seed.devices?.find((d) => d.id === entry.target)?.displayName ?? entry.target;
    case 'view.riskDetection': {
      const d = s.riskDetection(entry.target);
      return d ? `${d.userDisplayName}: ${d.riskEventType} (${d.ipAddress ?? ''})` : entry.target;
    }
    case 'finding.flag':
    case 'finding.unflag':
      return p.label ?? flagLabel(engine, entry.target);
    case 'finding.note':
      return `${flagLabel(engine, entry.target)}${p.reason ? `: "${truncate(p.reason, 90)}"` : ' (cleared)'}`;
    case 'tenant.setUserConsent':
    case 'view.consentSettings':
      return 'Tenant user consent settings';
    case 'view.caPolicy':
      return s.policy(entry.target)?.displayName ?? entry.target;
    case 'chat.post':
      return `${s.channels().find((c) => c.id === entry.target)?.name ?? entry.target}: "${truncate(p.text, 80)}"`;
    case 'pr.comment':
    case 'pr.requestChanges':
    case 'pr.approve':
    case 'pr.close':
      return `#${entry.target}${p.body ? `: "${truncate(p.body, 80)}"` : ''}`;
    case 'pr.merge':
    case 'view.pr':
    case 'view.prFiles':
      return `#${entry.target}`;
    case 'view.channel':
      return s.channels().find((c) => c.id === entry.target)?.name ?? entry.target;
    default:
      return s.nameOf(entry.target ?? '') || '—';
  }
}
function spName(engine, id) {
  return engine.select.servicePrincipal(id)?.displayName ?? engine.scenario.seed.servicePrincipals?.find((x) => x.id === id)?.displayName ?? id;
}
/** The label a flag was given when it was set (looked up from the log), falling back to its kind:id key. */
function flagLabel(engine, key) {
  return engine.log.find((e) => e.type === 'finding.flag' && e.target === key)?.payload.label ?? key;
}
const reasonLine = (reason) => (reason ? h('div', { class: 'reason-line' }, h('span', { class: 'muted' }, 'Your reason: '), reason) : null);
const MISS_KINDS = { finding: ['Missed error', 'bad'], 'false-positive': ['False positive', 'warn'], order: ['Order', 'warn'], action: ['Action', 'bad'] };
const truncate = (t = '', n) => (t.length > n ? `${t.slice(0, n)}…` : t);

function scoreRing(score, pass) {
  const r = 52;
  const c = 2 * Math.PI * r;
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('viewBox', '0 0 120 120');
  svg.setAttribute('class', 'ring');
  svg.setAttribute('role', 'img');
  svg.setAttribute('aria-label', `Score ${score} out of 100`);
  const circle = (stroke, dash) => {
    const el = document.createElementNS(ns, 'circle');
    Object.entries({ cx: 60, cy: 60, r, fill: 'none', stroke, 'stroke-width': 10, 'stroke-linecap': 'round', transform: 'rotate(-90 60 60)' }).forEach(([k, v]) => el.setAttribute(k, v));
    if (dash !== undefined) el.setAttribute('stroke-dasharray', `${dash} ${c}`);
    return el;
  };
  svg.append(circle('#e2e8f0'), circle(pass ? '#16a34a' : '#dc2626', (c * Math.max(0, Math.min(100, score))) / 100));
  return h('div', { class: 'ring-wrap' }, svg, h('div', { class: 'ring-label' }, h('span', { class: 'ring-score' }, String(score)), h('span', { class: 'muted small' }, '/ 100')));
}

const evidenceLink = (ev) => (ev?.route ? h('a', { class: 'evidence-link', href: ev.route }, icon('arrow'), ev.label ?? 'View evidence') : null);

export function renderResultsPage(el, { result: r, engine, onReplay, onExit }) {
  if (r.error) {
    mount(el, h('div', { class: 'callout callout-bad' }, `Grading failed: ${r.error}`));
    return;
  }
  const tz = engine.clock.tz;
  const ttc = r.timeToContainment;
  const log = engine.log;
  const st = { showViews: false };

  const download = () => {
    const blob = new Blob([JSON.stringify({ result: r, actionLog: log }, null, 2)], { type: 'application/json' });
    const a = h('a', { href: URL.createObjectURL(blob), download: `ir-dojo-${r.scenarioId}-result.json` });
    document.body.append(a);
    a.click();
    a.remove();
  };

  const stat = (label, value, sub) => h('div', { class: 'r-stat' }, h('span', { class: 'r-stat-label' }, label), h('strong', { class: 'r-stat-value' }, value), sub ? h('span', { class: 'muted small' }, sub) : null);

  const logList = h('ol', { class: 'r-log' });
  const renderLog = () => {
    const entries = log.filter((e) => st.showViews || !e.type.startsWith('view.'));
    logList.replaceChildren(...entries.map((e) =>
      h('li', { class: ['r-log-item', e.type.startsWith('view.') && 'is-view', r.criticalFails.some((c) => c.seq === e.seq) && 'is-critical'] },
        h('span', { class: 'mono r-log-time' }, fmtClock(e.at, tz)),
        h('span', { class: 'r-log-action' }, (ACTION_LABELS[e.type] ?? (() => e.type))(e.payload ?? {})),
        h('span', { class: 'r-log-target' }, describeTarget(e, engine)))));
  };
  renderLog();

  mount(el,
    h('div', { class: 'results' },
      h('section', { class: ['card', 'r-hero', r.pass ? 'is-pass' : 'is-fail'], dataset: { test: 'results-hero' } },
        scoreRing(r.score, r.pass),
        h('div', { class: 'r-hero-main' },
          h('div', { class: 'row' },
            h('span', { class: ['verdict', r.pass ? 'verdict-pass' : 'verdict-fail'], dataset: { test: 'verdict' } }, r.verdict),
            h('span', { class: 'muted' }, r.scenarioTitle)),
          h('p', { class: 'r-hero-text' },
            r.verdictReason === 'critical'
              ? `Critical failure: ${r.criticalFails.map((c) => c.label).join('; ')}. Any critical failure is an automatic FAIL, whatever the score.`
              : r.pass
                ? `Score ${r.score} meets the pass mark of ${r.passThreshold}.`
                : `Score ${r.score} is below the pass mark of ${r.passThreshold}.`),
          h('div', { class: 'r-stats' },
            stat('Time to containment', ttc ? fmtDuration(ttc.seconds) : 'Not contained', ttc ? `ticket opened → ${ttc.label}` : `never reached: ${engine.scenario.answerKey.containment?.label ?? 'containment'}`),
            stat('Attacker dwell time', ttc?.dwellSeconds ? fmtDuration(ttc.dwellSeconds) : '—', ttc?.compromiseLabel ? `from ${ttc.compromiseLabel}` : null),
            stat('Actions', `${r.breakdown.actions.score} / ${r.breakdown.actions.max}`, r.breakdown.actions.penalties ? `−${r.breakdown.actions.penalties} pts in penalties` : 'no penalties'),
            stat('Errors caught', `${r.breakdown.findings.caught} / ${r.breakdown.findings.total}`, `${r.breakdown.findings.score} / ${r.breakdown.findings.max} pts${r.breakdown.findings.penalty ? ` · −${r.breakdown.findings.penalty} false positives` : ''}`))),
        h('div', { class: 'r-hero-actions' },
          button('Replay scenario', { kind: 'primary', ico: 'replay', onClick: onReplay, test: 'replay' }),
          h('a', { class: 'btn', href: '#/identity/signins' }, 'Review the environment'),
          button('Download result (JSON)', { ico: 'download', onClick: download }),
          button('All scenarios', { kind: 'ghost', onClick: onExit }))),

      r.criticalFails.length
        ? h('section', { class: 'card r-section r-critical', dataset: { test: 'critical-list' } },
          h('h2', null, icon('alert'), 'Critical failures'),
          h('ul', { class: 'r-list' }, r.criticalFails.map((c) =>
            h('li', null, h('strong', null, c.label), h('span', { class: 'muted small' }, ` at ${fmtClock(c.at, tz)}`), h('p', null, c.message), evidenceLink(c.evidence)))))
        : null,

      h('div', { class: 'r-grid' },
        h('section', { class: 'card r-section r-good' },
          h('h2', null, icon('check'), 'What went well'),
          r.strengths.length ? h('ul', { class: 'r-list r-checks' }, r.strengths.map((s) => h('li', null, s))) : h('p', { class: 'muted' }, 'Nothing yet. Replay and try again.')),
        h('section', { class: 'card r-section r-miss', dataset: { test: 'misses' } },
          h('h2', null, icon('x'), 'What you missed'),
          r.misses.length
            ? h('ul', { class: 'r-list' }, r.misses.map((m) =>
              h('li', null,
                h('div', { class: 'row', style: { gap: '6px' } }, badge(MISS_KINDS[m.kind]?.[0] ?? 'Action', MISS_KINDS[m.kind]?.[1] ?? 'bad'), h('strong', null, m.label)),
                m.detail ? h('p', null, m.detail) : null,
                evidenceLink(m.evidence))))
            : h('p', { class: 'muted' }, 'Nothing missed. Excellent work.'))),

      r.risky.length
        ? h('section', { class: 'card r-section r-risky' },
          h('h2', null, icon('alert'), 'Risky actions'),
          h('ul', { class: 'r-list' }, r.risky.map((x) =>
            h('li', null, h('div', { class: 'row', style: { gap: '6px' } }, badge(x.critical ? 'Critical' : x.label, x.critical ? 'bad' : 'warn'), x.critical ? h('strong', null, x.label) : null, h('span', { class: 'muted small' }, fmtClock(x.at, tz))), h('p', null, x.message), evidenceLink(x.evidence)))))
        : null,

      h('section', { class: 'card r-section' },
        h('h2', null, 'Scoring breakdown'),
        h('div', { class: 'r-breakdown' },
          h('div', null,
            h('h3', null, `Required actions (${r.breakdown.actions.score} / ${r.breakdown.actions.max})`),
            h('table', { class: 'table' },
              h('tbody', null,
                r.required.map((q) => h('tr', null,
                  h('td', { style: { width: '28px' } }, q.done ? h('span', { class: 'tick ok' }, '✓') : h('span', { class: 'tick bad' }, '✗')),
                  h('td', null, q.label),
                  h('td', { class: 'num muted' }, q.done ? fmtClock(q.at, tz) : '—'),
                  h('td', { class: 'num' }, `${q.done ? q.points : 0}/${q.points}`))),
                [...r.orderViolations, ...r.deductions.filter((d) => d.points)].map((o) => h('tr', { class: 'penalty' },
                  h('td', null, h('span', { class: 'tick bad' }, '−')),
                  h('td', null, o.message),
                  h('td', { class: 'num muted' }, fmtClock(o.at, tz)),
                  h('td', { class: 'num' }, `−${o.points}`)))))),
          h('div', { dataset: { test: 'findings-breakdown' } },
            h('h3', null, `Planted errors caught: ${r.breakdown.findings.caught} of ${r.breakdown.findings.total} (${r.breakdown.findings.score} / ${r.breakdown.findings.max})`),
            h('table', { class: 'table' },
              h('tbody', null,
                r.findings.findings.map((f) => h('tr', null,
                  h('td', { style: { width: '28px' } }, f.caught ? h('span', { class: 'tick ok' }, '✓') : h('span', { class: 'tick bad' }, '✗')),
                  h('td', null, f.label, f.caught ? reasonLine(f.reason) : h('div', null, evidenceLink(f.evidence))),
                  h('td', { class: 'num muted' }, f.caught ? fmtClock(f.at, tz) : '—'),
                  h('td', { class: 'num' }, `${f.caught ? f.points : 0}/${f.points}`))),
                r.findings.falsePositives.map((f) => h('tr', { class: 'penalty' },
                  h('td', null, h('span', { class: 'tick bad' }, '−')),
                  h('td', null, `${f.decoy ? 'Decoy' : f.neutral ? 'Not scored' : 'False positive'}: ${f.label}`, reasonLine(f.reason), h('div', { class: 'small' }, f.message)),
                  h('td', { class: 'num muted' }, fmtClock(f.at, tz)),
                  h('td', { class: 'num' }, f.points ? `−${f.points}` : '0'))))))),
        h('p', { class: 'hint', style: { marginTop: '10px' } },
          `Score = response actions (${r.breakdown.actions.max}) + planted errors caught (${r.breakdown.findings.max}). False positives and decoys cost points. Pass mark ${r.passThreshold}; any critical failure is an automatic FAIL. Closure notes are not scored: compare yours with the model answer.`)),

      h('div', { class: 'r-grid' },
        h('section', { class: 'card r-section' },
          h('h2', null, 'Your closure notes'),
          r.notes.text.trim() ? h('div', { class: 'pre-wrap r-notes' }, r.notes.text) : h('p', { class: 'muted' }, '(empty)')),
        h('section', { class: 'card r-section r-model', dataset: { test: 'model-answer' } },
          h('h2', null, 'Model answer'),
          markdown(r.modelAnswer))),

      h('section', { class: 'card r-section' },
        h('div', { class: 'row' },
          h('h2', { style: { margin: 0 } }, `Your actions (${log.filter((e) => !e.type.startsWith('view.')).length})`),
          h('span', { class: 'spacer' }),
          h('label', { class: 'check small' },
            h('input', { type: 'checkbox', onchange: (e) => { st.showViews = e.target.checked; renderLog(); } }),
            `Show investigation views (${log.filter((e) => e.type.startsWith('view.')).length})`)),
        logList)));
  window.scrollTo(0, 0);
}
