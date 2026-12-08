import { h, mount, icon } from '../../ui/dom.js';
import { table, badge, pageHead, avatar } from '../../ui/components.js';

export function renderUsers(el, ctx) {
  const st = ctx.state('idc.users', { q: '' });
  const q = st.q.trim().toLowerCase();
  const rows = ctx.select.users()
    .filter((u) => !q || `${u.displayName} ${u.userPrincipalName} ${u.department ?? ''} ${u.jobTitle ?? ''}`.toLowerCase().includes(q))
    .sort((a, b) => a.displayName.localeCompare(b.displayName));

  const search = h('input', {
    class: 'input', type: 'search', placeholder: 'Search by name, UPN or department', 'aria-label': 'Search users', value: st.q,
    dataset: { key: 'idc-users-q' },
    oninput: (e) => { st.q = e.target.value; ctx.rerender(); },
  });

  mount(el,
    pageHead({ crumbs: [{ label: 'Identity console' }], title: 'Users' }),
    h('div', { class: 'toolbar' }, h('div', { class: 'search-box' }, icon('search'), search), h('span', { class: 'muted small' }, `${rows.length} users`)),
    h('div', { class: 'card' },
      table({
        columns: [
          { label: 'Display name', render: (u) => h('span', { class: 'row', style: { gap: '8px', flexWrap: 'nowrap' } }, avatar({ displayName: u.displayName, color: colorFor(u.id) }, 'sm'), h('a', { href: `#/identity/users/${u.id}` }, u.displayName)) },
          { label: 'User principal name', render: (u) => u.userPrincipalName },
          { label: 'Job title', render: (u) => u.jobTitle ?? '—' },
          { label: 'Department', render: (u) => u.department ?? '—' },
          { label: 'Account', render: (u) => (u.accountEnabled ? badge('Enabled', 'ok') : badge('Disabled', 'bad')) },
        ],
        rows,
        rowTest: (u) => `user-row-${u.userPrincipalName.split('@')[0]}`,
        onRowClick: (u) => ctx.nav(`#/identity/users/${u.id}`),
      })));
}

const PALETTE = ['#0f766e', '#4338ca', '#b45309', '#be185d', '#1d4ed8', '#15803d', '#7c3aed', '#475569'];
export function colorFor(id) {
  let n = 0;
  for (const c of id) n = (n * 31 + c.charCodeAt(0)) >>> 0;
  return PALETTE[n % PALETTE.length];
}
