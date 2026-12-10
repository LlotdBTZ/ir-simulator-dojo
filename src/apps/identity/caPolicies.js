import { h, mount } from '../../ui/dom.js';
import { table, badge, kv, pageHead, modal, confirmDialog, button, flagButton } from '../../ui/components.js';
import { fmtDateTime, CA_STATE_LABELS } from '../../ui/format.js';

const stateBadge = (s) => badge(CA_STATE_LABELS[s] ?? s, s === 'enabled' ? 'ok' : s === 'disabled' ? '' : 'warn');
const CONTROL_LABELS = { mfa: 'Require multifactor authentication', block: 'Block access', compliantDevice: 'Require device to be marked as compliant', domainJoinedDevice: 'Require hybrid joined device' };
const FLOW_LABELS = { deviceCodeFlow: 'Device code flow', authenticationTransfer: 'Authentication transfer' };
const CLIENT_LABELS = { all: 'All client apps', browser: 'Browser', mobileAppsAndDesktopClients: 'Mobile apps and desktop clients', exchangeActiveSync: 'Exchange ActiveSync clients', other: 'Other (legacy) clients' };

/** Change the policy state (On / Off / Report-only); confirmed and logged. */
function stateControl(ctx, p) {
  const sel = h('select', { class: 'select', style: { width: 'auto' }, disabled: ctx.readOnly, 'aria-label': 'Policy state', dataset: { test: 'ca-state' } },
    Object.entries(CA_STATE_LABELS).map(([v, l]) => h('option', { value: v, selected: p.state === v }, l)));
  const apply = button('Apply', {
    size: 'sm', disabled: ctx.readOnly, test: 'ca-state-apply',
    onClick: async () => {
      if (sel.value === p.state) return;
      const ok = await confirmDialog({
        title: `Set "${p.displayName}" to ${CA_STATE_LABELS[sel.value]}?`,
        message: sel.value === 'enabled' ? 'The policy is enforced on every matching sign-in immediately.' : 'The policy stops being enforced immediately. The change is logged.',
        confirmLabel: 'Apply', danger: sel.value !== 'enabled', test: 'confirm-ca-state',
      });
      if (ok) ctx.act('ca.setState', { policyId: p.id, state: sel.value }, `Policy set to ${CA_STATE_LABELS[sel.value]}`);
    },
  });
  return h('span', { class: 'row', style: { gap: '6px' } }, sel, apply);
}

export function renderPolicies(el, ctx, rest) {
  const [policyId] = rest;
  if (policyId) return renderPolicy(el, ctx, policyId);
  mount(el,
    pageHead({ crumbs: [{ label: 'Identity console' }], title: 'Conditional Access policies' }),
    h('div', { class: 'card' },
      table({
        columns: [
          { label: 'Policy name', render: (p) => h('a', { href: `#/identity/ca/${p.id}` }, p.displayName) },
          { label: 'State', render: (p) => stateBadge(p.state) },
          { label: 'Created', class: 'nowrap', render: (p) => fmtDateTime(p.createdDateTime, ctx.tz) },
          { label: 'Modified', class: 'nowrap', render: (p) => fmtDateTime(p.modifiedDateTime, ctx.tz) },
        ],
        rows: ctx.select.policies(),
        onRowClick: (p) => ctx.nav(`#/identity/ca/${p.id}`),
      })));
}

function renderPolicy(el, ctx, policyId) {
  const p = ctx.select.policy(policyId);
  if (!p) return mount(el, h('div', { class: 'empty' }, 'Policy not found.'));
  ctx.view('caPolicy', p.id);
  const ro = ctx.readOnly;
  const users = p.conditions.users;
  const name = (id) => ctx.select.nameOf(id);
  const link = (kind, id) => (id === 'All' ? 'All users' : h('a', { href: `#/identity/${kind}/${id}` }, name(id)));
  const list = (items) => (items.length ? h('ul', { class: 'plain-list' }, items.map((x) => h('li', null, x))) : h('span', { class: 'muted' }, 'None'));

  const removeExclusion = async (kind, id) => {
    const ok = await confirmDialog({
      title: 'Remove exclusion?',
      message: `${name(id)} will no longer be excluded from "${p.displayName}". The change takes effect immediately and is logged.`,
      confirmLabel: 'Remove exclusion', danger: true,
    });
    if (ok) ctx.act('ca.removeExclusion', { policyId: p.id, [kind === 'users' ? 'userId' : 'groupId']: id }, 'Exclusion removed');
  };

  const addExclusion = () => {
    const kindSel = h('select', { class: 'select' }, h('option', { value: 'user' }, 'User'), h('option', { value: 'group' }, 'Group'));
    const targetSel = h('select', { class: 'select', dataset: { test: 'exclusion-target' } });
    const fill = () => {
      const opts = kindSel.value === 'user'
        ? ctx.select.users().filter((u) => !users.excludeUsers.includes(u.id)).map((u) => [u.id, `${u.displayName} (${u.userPrincipalName})`])
        : ctx.select.groups().filter((g) => !users.excludeGroups.includes(g.id)).map((g) => [g.id, g.displayName]);
      targetSel.replaceChildren(...opts.map(([v, l]) => h('option', { value: v }, l)));
    };
    kindSel.addEventListener('change', fill);
    fill();
    modal({
      title: `Add exclusion: ${p.displayName}`,
      test: 'add-exclusion',
      body: h('div', { class: 'stack' },
        h('div', { class: 'callout callout-warn' }, 'Excluded users and groups bypass this policy entirely. Exclusions should be rare, documented and reviewed.'),
        h('label', { class: 'field' }, 'Type', kindSel),
        h('label', { class: 'field' }, 'User or group', targetSel)),
      actions: [
        { label: 'Cancel' },
        {
          label: 'Add exclusion', kind: 'primary', test: 'confirm',
          onClick: () => ctx.act('ca.addExclusion', { policyId: p.id, [kindSel.value === 'user' ? 'userId' : 'groupId']: targetSel.value }, 'Exclusion added'),
        },
      ],
    });
  };

  const exclusionRow = (kind, id) =>
    h('li', { class: 'excl-row' },
      kind === 'users' ? link('users', id) : link('groups', id),
      h('span', { class: 'muted small' }, kind === 'users' ? 'User' : 'Group'),
      button('Remove', { kind: 'danger', size: 'sm', disabled: ro, onClick: () => removeExclusion(kind, id) }));

  const apps = p.conditions.applications.includeApplications.map((a) => (a === 'All' ? 'All cloud apps' : h('span', { class: 'mono' }, a)));

  mount(el,
    pageHead({ crumbs: [{ label: 'Identity console' }, { label: 'Conditional Access', href: '#/identity/ca' }], title: p.displayName, actions: [flagButton(ctx, 'caPolicy', p.id, `CA policy: ${p.displayName}`)] }),
    p.state === 'enabledForReportingButNotEnforced'
      ? h('div', { class: 'callout callout-warn', style: { marginBottom: '14px' } }, 'Report-only: this policy is evaluated and logged on every sign-in, but it is not enforced.')
      : null,
    h('div', { class: 'ca-grid' },
      h('section', { class: 'card card-pad' },
        h('h3', null, 'Overview'),
        kv([
          ['State', h('div', { class: 'row', style: { gap: '8px' } }, stateBadge(p.state), stateControl(ctx, p))],
          ['Policy ID', h('span', { class: 'mono' }, p.id)],
          ['Created', fmtDateTime(p.createdDateTime, ctx.tz)],
          ['Modified', fmtDateTime(p.modifiedDateTime, ctx.tz)],
        ])),
      h('section', { class: 'card card-pad' },
        h('h3', null, 'Grant'),
        h('p', { class: 'muted small' }, p.grantControls.operator === 'AND' ? 'Require all the selected controls' : 'Require one of the selected controls'),
        list(p.grantControls.builtInControls.map((c) => CONTROL_LABELS[c] ?? c))),
      h('section', { class: 'card card-pad' },
        h('h3', null, 'Assignments: users'),
        h('h4', null, 'Include'),
        list([
          ...users.includeUsers.map((id) => link('users', id)),
          ...users.includeGroups.map((id) => link('groups', id)),
          ...(users.includeRoles ?? []).map((r) => `Role: ${ctx.select.role(r)?.displayName ?? r}`),
        ]),
        h('div', { class: 'row', style: { marginTop: '12px' } }, h('h4', { style: { margin: 0 } }, 'Exclude'), h('span', { class: 'spacer' }), button('Add exclusion', { size: 'sm', disabled: ro, onClick: addExclusion, test: 'add-exclusion' })),
        users.excludeUsers.length || users.excludeGroups.length
          ? h('ul', { class: 'plain-list excl-list' }, users.excludeUsers.map((id) => exclusionRow('users', id)), users.excludeGroups.map((id) => exclusionRow('groups', id)))
          : h('p', { class: 'muted' }, 'None')),
      h('section', { class: 'card card-pad' },
        h('h3', null, 'Target resources and conditions'),
        kv([
          ['Cloud apps', h('span', null, apps)],
          ['Client apps', p.conditions.clientAppTypes.map((c) => CLIENT_LABELS[c] ?? c).join(', ')],
          ['Sign-in risk', p.conditions.signInRiskLevels.length ? p.conditions.signInRiskLevels.join(', ') : 'Not configured'],
          ['User risk', p.conditions.userRiskLevels.length ? p.conditions.userRiskLevels.join(', ') : 'Not configured'],
          ['Locations', p.conditions.locations ? 'Configured' : 'Not configured'],
          ['Authentication flows', p.conditions.authenticationFlows?.transferMethods
            ? String(p.conditions.authenticationFlows.transferMethods).split(',').map((m) => FLOW_LABELS[m.trim()] ?? m.trim()).join(', ')
            : 'Not configured'],
        ]))));
}
