import { h, mount } from '../../ui/dom.js';
import { table, badge, kv, pageHead, modal, confirmDialog, button, flagButton } from '../../ui/components.js';
import { fmtDateTime } from '../../ui/format.js';

export function renderGroups(el, ctx, rest) {
  const [groupId] = rest;
  if (groupId) return renderGroup(el, ctx, groupId);
  const rows = ctx.select.groups().sort((a, b) => a.displayName.localeCompare(b.displayName));
  mount(el,
    pageHead({ crumbs: [{ label: 'Identity console' }], title: 'Groups' }),
    h('div', { class: 'card' },
      table({
        columns: [
          { label: 'Name', render: (g) => h('a', { href: `#/identity/groups/${g.id}` }, g.displayName) },
          { label: 'Description', render: (g) => g.description },
          { label: 'Members', class: 'num', render: (g) => String(g.members.length) },
          { label: 'Type', render: (g) => (g.securityEnabled ? 'Security' : 'Distribution') },
        ],
        rows,
        rowTest: (g) => `group-row-${g.displayName.replace(/\W+/g, '-').toLowerCase()}`,
        onRowClick: (g) => ctx.nav(`#/identity/groups/${g.id}`),
      })));
}

function renderGroup(el, ctx, groupId) {
  const g = ctx.select.group(groupId);
  if (!g) return mount(el, h('div', { class: 'empty' }, 'Group not found.'));
  ctx.view('group', g.id);
  const ro = ctx.readOnly;
  const members = g.members.map((id) => ctx.select.user(id)).filter(Boolean);
  const usedBy = ctx.select.policies().filter((p) => p.conditions.users.excludeGroups?.includes(g.id) || p.conditions.users.includeGroups?.includes(g.id));

  const addMember = () => {
    const candidates = ctx.select.users().filter((u) => !g.members.includes(u.id)).sort((a, b) => a.displayName.localeCompare(b.displayName));
    const sel = h('select', { class: 'select', dataset: { test: 'add-member-select' } }, candidates.map((u) => h('option', { value: u.id }, `${u.displayName} (${u.userPrincipalName})`)));
    modal({
      title: `Add member to ${g.displayName}`,
      test: 'add-member',
      body: h('div', { class: 'stack' },
        g.isManagedByCode ? h('div', { class: 'callout callout-warn' }, 'This group is managed in code (identity-infra). Changes made here are outside change control and will be flagged as drift.') : null,
        h('label', { class: 'field' }, 'User', sel)),
      actions: [
        { label: 'Cancel' },
        { label: 'Add member', kind: 'primary', test: 'confirm', onClick: () => ctx.act('group.addMember', { groupId: g.id, userId: sel.value }, 'Member added') },
      ],
    });
  };

  mount(el,
    pageHead({ crumbs: [{ label: 'Identity console' }, { label: 'Groups', href: '#/identity/groups' }], title: g.displayName, actions: [flagButton(ctx, 'group', g.id, `Group: ${g.displayName}`)] }),
    h('div', { class: 'card card-pad' },
      kv([
        ['Description', g.description],
        ['Object ID', h('span', { class: 'mono' }, g.id)],
        ['Group type', g.securityEnabled ? 'Security' : 'Distribution'],
        ['Created', fmtDateTime(g.createdDateTime, ctx.tz)],
        ['Managed by', g.isManagedByCode ? badge('identity-infra (Terraform)', 'info') : 'Portal'],
        ['Used by Conditional Access', usedBy.length ? h('span', null, usedBy.flatMap((p, i) => [i ? ', ' : '', h('a', { href: `#/identity/ca/${p.id}` }, p.displayName)])) : 'None'],
      ])),
    h('div', { class: 'card', style: { marginTop: '14px' } },
      h('div', { class: 'card-head' }, h('h3', null, `Members (${members.length})`), button('Add member', { disabled: ro, onClick: addMember, test: 'add-member' })),
      table({
        columns: [
          { label: 'Name', render: (u) => h('a', { href: `#/identity/users/${u.id}` }, u.displayName) },
          { label: 'User principal name', render: (u) => u.userPrincipalName },
          {
            label: '', class: 'num',
            render: (u) => button('Remove', {
              kind: 'danger', size: 'sm', disabled: ro, test: `remove-member-${u.userPrincipalName.split('@')[0]}`,
              onClick: async () => {
                if (await confirmDialog({ title: 'Remove member?', message: `Remove ${u.displayName} from ${g.displayName}?`, confirmLabel: 'Remove', danger: true })) {
                  ctx.act('group.removeMember', { groupId: g.id, userId: u.id }, 'Member removed');
                }
              },
            }),
          },
        ],
        rows: members,
        empty: 'No members.',
      })));
}
