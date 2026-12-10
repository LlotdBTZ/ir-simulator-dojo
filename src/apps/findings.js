// Findings: the evidence the responder has flagged, with links back to each item.
import { h, mount } from '../ui/dom.js';
import { table, pageHead, button } from '../ui/components.js';
import { fmtShort } from '../ui/format.js';
import { REASON_MAX } from '../engine/actions.js';

const KIND_LABELS = {
  signIn: 'Sign-in', audit: 'Audit entry', user: 'User', authMethod: 'Authentication method', group: 'Group', caPolicy: 'CA policy',
  servicePrincipal: 'Enterprise app', grant: 'Permission grant', device: 'Device', riskDetection: 'Risk detection',
  consentSettings: 'Consent settings', roleAssignment: 'Role assignment', roleEligibility: 'PIM eligibility', application: 'App registration', credential: 'App credential', appRoleAssignment: 'Application permission', pr: 'Pull request', chat: 'Chat message', ticketComment: 'Ticket comment',
};

/** Where a flagged item lives in the tools. */
export function routeForFlag(ctx, f) {
  const s = ctx.select;
  switch (f.kind) {
    case 'signIn': return `#/identity/signins/${f.id}`;
    case 'audit': return `#/identity/audit/${f.id}`;
    case 'user': return `#/identity/users/${f.id}`;
    case 'authMethod': {
      const u = s.users().find((x) => x.authenticationMethods.some((m) => m.id === f.id));
      return u ? `#/identity/users/${u.id}/methods` : '#/identity/users';
    }
    case 'group': return `#/identity/groups/${f.id}`;
    case 'caPolicy': return `#/identity/ca/${f.id}`;
    case 'servicePrincipal': return `#/identity/apps/${f.id}`;
    case 'application': return `#/identity/appreg/${f.id}`;
    case 'credential': return `#/identity/appreg/${String(f.id).split(':')[0]}/credentials`;
    case 'appRoleAssignment': {
      const a = s.appRoleAssignments().find((x) => x.id === f.id);
      const sp = a && s.servicePrincipal(a.principalId);
      const reg = sp && s.applications().find((x) => x.appId === sp.appId);
      return reg ? `#/identity/appreg/${reg.id}/permissions` : a ? `#/identity/apps/${a.principalId}/permissions` : '#/identity/appreg';
    }
    case 'grant': {
      const g = s.grants().find((x) => x.id === f.id);
      return g ? `#/identity/apps/${g.clientId}/permissions` : '#/identity/apps';
    }
    case 'device': return `#/identity/devices/${f.id}`;
    case 'riskDetection': return `#/identity/detections/${f.id}`;
    case 'consentSettings': return '#/identity/consent';
    case 'roleAssignment': {
      const a = s.roleAssignments().find((x) => x.id === f.id);
      return a ? `#/identity/roles/${a.roleDefinitionId}` : '#/identity/roles';
    }
    case 'roleEligibility': {
      const e = s.roleEligibilities().find((x) => x.id === f.id);
      return e ? `#/identity/roles/${e.roleDefinitionId}` : '#/identity/roles';
    }
    case 'pr': return `#/review/${f.id}`;
    case 'chat': return `#/chat/${s.allMessages().find((m) => m.id === f.id)?.channelId ?? ''}`;
    case 'ticketComment': {
      const t = s.tickets().find((x) => x.comments.some((c) => c.id === f.id));
      return t ? `#/tickets/${t.key}` : '#/tickets';
    }
    default: return '#/';
  }
}

/** One-line reason for a flag. Saved (as a logged action) on Enter or when the field loses focus. */
function reasonInput(ctx, f) {
  const drafts = ctx.state('findings.reasons', {});
  const save = (el) => {
    const value = el.value.trim();
    delete drafts[f.key];
    if (value !== (f.reason ?? '')) ctx.act('finding.note', { kind: f.kind, id: f.id, reason: value }, value ? 'Reason saved' : 'Reason cleared');
  };
  return h('input', {
    class: 'input reason-input', type: 'text', maxlength: String(REASON_MAX), disabled: ctx.readOnly,
    placeholder: 'e.g. 15 denied pushes from one foreign IP = MFA fatigue',
    value: drafts[f.key] ?? f.reason ?? '', 'aria-label': `Reason for: ${f.label}`,
    dataset: { key: `reason-${f.key}`, test: `reason-${f.key}` },
    oninput: (e) => { drafts[f.key] = e.target.value; },
    onkeydown: (e) => { if (e.key === 'Enter') { e.preventDefault(); save(e.target); } },
    onblur: (e) => { if (drafts[f.key] !== undefined) save(e.target); },
  });
}

export default {
  id: 'findings',
  label: 'Findings',
  icon: 'shield',
  color: '#b45309',
  render(el, ctx) {
    const flags = ctx.select.flags();
    const total = ctx.engine.scenario.answerKey.findings.length;
    mount(el,
      pageHead({ crumbs: [{ label: 'Investigation' }], title: 'Findings' }),
      h('div', { class: 'card findings-intro' },
        h('span', { class: 'big', dataset: { test: 'findings-count' } }, `${flags.length}`),
        h('div', null,
          h('strong', null, `flagged · this scenario has ${total} planted errors to find`),
          h('div', { class: 'muted small' }, 'Flag a piece of evidence with "⚑ Flag" wherever you find it: sign-ins, audit entries, users, methods, apps, grants, devices, detections, policies, PRs, chat messages and ticket comments. Add a one-line reason for each flag: it isn\'t scored, but it is shown in your debrief next to the error it caught. Flagging something harmless is a false positive and costs points.'))),
      h('div', { class: 'card' },
        table({
          columns: [
            {
              label: 'Finding, and why it is an error (one line, optional)',
              render: (f) => h('div', { class: 'finding-cell' }, h('a', { href: routeForFlag(ctx, f) }, f.label), reasonInput(ctx, f)),
            },
            { label: 'Type', render: (f) => KIND_LABELS[f.kind] ?? f.kind },
            { label: 'Flagged', class: 'nowrap', render: (f) => fmtShort(f.flaggedAt, ctx.tz) },
            {
              label: '', class: 'num',
              render: (f) => button('Remove', { size: 'sm', disabled: ctx.readOnly, test: `unflag-${f.key}`, onClick: () => ctx.act('finding.unflag', { kind: f.kind, id: f.id }, 'Flag removed') }),
            },
          ],
          rows: flags,
          empty: 'Nothing flagged yet. Open a piece of evidence and use "⚑ Flag".',
        })));
  },
};
