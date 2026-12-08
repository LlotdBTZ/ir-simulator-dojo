// Audit logs (directoryAudit): filterable list with a detail pane.
import { h, mount, icon } from '../../ui/dom.js';
import { table, badge, kv, pageHead, flagButton } from '../../ui/components.js';
import { fmtDateTime, fmtShort } from '../../ui/format.js';

const actorOf = (a) => a.initiatedBy?.user?.userPrincipalName || a.initiatedBy?.user?.displayName || a.initiatedBy?.app?.displayName || '—';
const targetsOf = (a) => (a.targetResources ?? []).map((t) => t.userPrincipalName || t.displayName).join(', ');

export function renderAudit(el, ctx, rest) {
  const [selectedId] = rest;
  const all = ctx.select.audits();
  const st = ctx.state('idc.audit', { q: '', category: 'all', service: 'all' });
  const categories = [...new Set(all.map((a) => a.category))].sort();
  const services = [...new Set(all.map((a) => a.loggedByService))].sort();
  const q = st.q.trim().toLowerCase();
  const rows = all.filter((a) => {
    if (st.category !== 'all' && a.category !== st.category) return false;
    if (st.service !== 'all' && a.loggedByService !== st.service) return false;
    if (q && !`${a.activityDisplayName} ${actorOf(a)} ${targetsOf(a)}`.toLowerCase().includes(q)) return false;
    return true;
  });
  const selected = selectedId ? ctx.select.audit(selectedId) : null;
  if (selected) ctx.view('audit', selected.id);

  const select = (key, label, values) =>
    h('label', { class: 'field' }, label,
      h('select', { class: 'select', dataset: { key: `aud-f-${key}` }, onchange: (e) => { st[key] = e.target.value; ctx.rerender(); } },
        h('option', { value: 'all' }, 'All'), values.map((v) => h('option', { value: v, selected: st[key] === v }, v))));

  mount(el,
    pageHead({ crumbs: [{ label: 'Identity console' }], title: 'Audit logs' }),
    h('div', { class: 'filters card' },
      h('label', { class: 'field filters-wide' }, 'Search',
        h('input', { class: 'input', type: 'search', placeholder: 'Activity, initiated by or target', value: st.q, dataset: { key: 'aud-f-q' }, oninput: (e) => { st.q = e.target.value; ctx.rerender(); } })),
      select('service', 'Service', services),
      select('category', 'Category', categories),
      h('div', { class: 'filters-foot' }, h('span', { class: 'muted small' }, `${rows.length} of ${all.length} entries`))),
    h('div', { class: ['split', selected && 'split-open'] },
      h('div', { class: 'card split-main', dataset: { scroll: 'aud-table' } },
        table({
          columns: [
            { label: 'Date', class: 'nowrap', render: (a) => fmtShort(a.activityDateTime, ctx.tz) },
            { label: 'Service', render: (a) => a.loggedByService },
            { label: 'Category', render: (a) => a.category },
            { label: 'Activity', render: (a) => h('span', null, a.activityDisplayName, a.live ? h('span', { class: 'badge badge-info', style: { marginLeft: '6px' } }, 'new') : null) },
            { label: 'Status', render: (a) => (a.result === 'success' ? badge('Success', 'ok') : badge(a.result, 'bad')) },
            { label: 'Target(s)', render: (a) => targetsOf(a) },
            { label: 'Initiated by (actor)', render: (a) => actorOf(a) },
          ],
          rows,
          empty: 'No audit entries match these filters.',
          rowClass: (a) => (a.id === selectedId ? (ctx.readOnly ? 'selected evidence' : 'selected') : ''),
          rowTest: (a) => `audit-${a.id}`,
          onRowClick: (a) => ctx.nav(`#/identity/audit/${a.id}`),
        })),
      selected ? auditDetail(ctx, selected) : null));
}

function auditDetail(ctx, a) {
  const actor = a.initiatedBy?.user
    ? kv([
      ['Type', 'User'],
      ['Display name', a.initiatedBy.user.displayName],
      ['User principal name', a.initiatedBy.user.userPrincipalName],
      ['IP address', h('span', { class: 'mono' }, a.initiatedBy.user.ipAddress || '—')],
    ])
    : kv([['Type', 'Application'], ['Display name', a.initiatedBy?.app?.displayName]]);
  return h('aside', { class: 'card split-pane', 'aria-label': 'Audit entry details', dataset: { test: 'audit-detail' } },
    h('div', { class: 'pane-head' },
      h('div', null, h('h3', null, a.activityDisplayName), h('span', { class: 'muted small' }, fmtDateTime(a.activityDateTime, ctx.tz))),
      h('div', { class: 'row', style: { gap: '4px', flexWrap: 'nowrap' } },
        flagButton(ctx, 'audit', a.id, `Audit: ${a.activityDisplayName} (${targetsOf(a)}, ${fmtShort(a.activityDateTime, ctx.tz)})`),
        h('a', { class: 'btn btn-sm btn-ghost', href: '#/identity/audit', 'aria-label': 'Close details' }, icon('x')))),
    h('div', { class: 'pane-body stack', dataset: { scroll: 'aud-pane' } },
      h('h4', null, 'Activity'),
      kv([
        ['Date', fmtDateTime(a.activityDateTime, ctx.tz)],
        ['Activity type', a.activityDisplayName],
        ['Correlation ID', h('span', { class: 'mono' }, a.id)],
        ['Category', a.category],
        ['Service', a.loggedByService],
        ['Operation', a.operationType],
        ['Status', a.result],
        ['Status reason', a.resultReason || '—'],
      ]),
      h('h4', null, 'Initiated by (actor)'),
      actor,
      h('h4', null, 'Target(s)'),
      ...(a.targetResources ?? []).map((t) =>
        h('div', { class: 'subcard' },
          kv([['Type', t.type], ['Display name', t.displayName], t.userPrincipalName ? ['User principal name', t.userPrincipalName] : null, ['Object ID', h('span', { class: 'mono' }, t.id)]]),
          t.modifiedProperties?.length
            ? table({
              columns: [
                { label: 'Property', render: (m) => m.displayName },
                { label: 'Old value', class: 'mono', render: (m) => m.oldValue || '—' },
                { label: 'New value', class: 'mono', render: (m) => m.newValue || '—' },
              ],
              rows: t.modifiedProperties,
            })
            : null)),
      a.additionalDetails?.length ? h('h4', null, 'Additional details') : null,
      a.additionalDetails?.length ? kv(a.additionalDetails.map((d) => [d.key, d.value])) : null));
}
