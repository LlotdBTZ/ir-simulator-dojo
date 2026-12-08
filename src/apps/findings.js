// Findings: the evidence the responder has flagged, with links back to each item.
import { h, mount } from '../ui/dom.js';
import { table, pageHead, button } from '../ui/components.js';
import { fmtShort } from '../ui/format.js';

const KIND_LABELS = {
  signIn: 'Sign-in', audit: 'Audit entry', user: 'User', authMethod: 'Authentication method', group: 'Group', caPolicy: 'CA policy',
  servicePrincipal: 'Enterprise app', grant: 'Permission grant', device: 'Device', riskDetection: 'Risk detection',
  consentSettings: 'Consent settings', pr: 'Pull request', chat: 'Chat message', ticketComment: 'Ticket comment',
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
    case 'grant': {
      const g = s.grants().find((x) => x.id === f.id);
      return g ? `#/identity/apps/${g.clientId}/permissions` : '#/identity/apps';
    }
    case 'device': return `#/identity/devices/${f.id}`;
    case 'riskDetection': return `#/identity/detections/${f.id}`;
    case 'consentSettings': return '#/identity/consent';
    case 'pr': return `#/review/${f.id}`;
    case 'chat': return `#/chat/${s.allMessages().find((m) => m.id === f.id)?.channelId ?? ''}`;
    case 'ticketComment': {
      const t = s.tickets().find((x) => x.comments.some((c) => c.id === f.id));
      return t ? `#/tickets/${t.key}` : '#/tickets';
    }
    default: return '#/';
  }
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
          h('div', { class: 'muted small' }, 'Flag a piece of evidence with "⚑ Flag" wherever you find it: sign-ins, audit entries, users, methods, apps, grants, devices, detections, policies, PRs, chat messages and ticket comments. Flagging something harmless is a false positive and costs points.'))),
      h('div', { class: 'card' },
        table({
          columns: [
            { label: 'Finding', render: (f) => h('a', { href: routeForFlag(ctx, f) }, f.label) },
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
