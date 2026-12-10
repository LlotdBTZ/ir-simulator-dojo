import { h, mount, icon } from '../../ui/dom.js';
import { table, badge, pageHead, avatar } from '../../ui/components.js';
import { fmtDate, daysBetween } from '../../ui/format.js';

// Views over account lifecycle. Microsoft notes there is no built-in report for inactive accounts:
// they are found from signInActivity (90 to 180 days is a common window) and the HR leave date.
const VIEWS = [
  ['all', 'All users'],
  ['leftEnabled', 'Left the organization, still enabled'],
  ['inactive90', 'Enabled, no successful sign-in for 90+ days'],
  ['disabled', 'Disabled accounts'],
];

export function renderUsers(el, ctx) {
  const st = ctx.state('idc.users', { q: '', view: 'all' });
  const q = st.q.trim().toLowerCase();
  const now = ctx.now();
  const activity = (u) => ctx.select.signInActivity(u.id);
  const hasLeft = (u) => u.employeeLeaveDateTime && Date.parse(u.employeeLeaveDateTime) <= Date.parse(now);
  const inView = (u) => {
    if (st.view === 'leftEnabled') return u.accountEnabled && hasLeft(u);
    if (st.view === 'disabled') return !u.accountEnabled;
    if (st.view === 'inactive90') {
      const last = activity(u).lastSuccessfulSignInDateTime;
      return u.accountEnabled && (!last || daysBetween(last, now) >= 90);
    }
    return true;
  };
  const rows = ctx.select.users()
    .filter((u) => !q || `${u.displayName} ${u.userPrincipalName} ${u.department ?? ''} ${u.jobTitle ?? ''}`.toLowerCase().includes(q))
    .filter(inView)
    .sort((a, b) => a.displayName.localeCompare(b.displayName));
  const viewSel = h('select', { class: 'select', style: { maxWidth: '340px' }, 'aria-label': 'Users view', dataset: { key: 'idc-users-view' }, onchange: (e) => { st.view = e.target.value; ctx.rerender(); } },
    VIEWS.map(([v, l]) => h('option', { value: v, selected: st.view === v }, l)));
  const leave = (u) => {
    if (!u.employeeLeaveDateTime) return '—';
    const d = daysBetween(u.employeeLeaveDateTime, now);
    return h('span', { class: 'row', style: { gap: '6px', flexWrap: 'nowrap' } }, fmtDate(u.employeeLeaveDateTime, ctx.tz), d >= 0 ? badge(`left ${d} d ago`, u.accountEnabled ? 'bad' : '') : badge(`in ${-d} d`, 'info'));
  };
  const lastSignIn = (u) => {
    const last = activity(u).lastSuccessfulSignInDateTime;
    return last ? h('span', null, fmtDate(last, ctx.tz), h('span', { class: 'muted small' }, ` (${daysBetween(last, now)} d)`)) : h('span', { class: 'muted' }, 'Never');
  };

  const search = h('input', {
    class: 'input', type: 'search', placeholder: 'Search by name, UPN or department', 'aria-label': 'Search users', value: st.q,
    dataset: { key: 'idc-users-q' },
    oninput: (e) => { st.q = e.target.value; ctx.rerender(); },
  });

  mount(el,
    pageHead({ crumbs: [{ label: 'Identity console' }], title: 'Users' }),
    h('div', { class: 'toolbar' }, h('div', { class: 'search-box' }, icon('search'), search), viewSel, h('span', { class: 'muted small' }, `${rows.length} users`)),
    h('div', { class: 'card' },
      table({
        columns: [
          { label: 'Display name', render: (u) => h('span', { class: 'row', style: { gap: '8px', flexWrap: 'nowrap' } }, avatar({ displayName: u.displayName, color: colorFor(u.id) }, 'sm'), h('a', { href: `#/identity/users/${u.id}` }, u.displayName)) },
          { label: 'User principal name', render: (u) => u.userPrincipalName },
          { label: 'Job title', render: (u) => u.jobTitle ?? '—' },
          { label: 'Department', render: (u) => u.department ?? '—' },
          { label: 'Account', render: (u) => (u.accountEnabled ? badge('Enabled', 'ok') : badge('Disabled', 'bad')) },
          { label: 'Leave date', class: 'nowrap', render: leave },
          { label: 'Last successful sign-in', class: 'nowrap', render: lastSignIn },
        ],
        rows,
        empty: 'No users in this view.',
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
