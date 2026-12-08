// Identity Protection: risky users (microsoft.graph.riskyUser) and risk detections (microsoft.graph.riskDetection).
import { h, mount, icon } from '../../ui/dom.js';
import { table, badge, kv, pageHead, confirmDialog, button, flagButton } from '../../ui/components.js';
import { fmtDateTime, fmtShort, fmtLocation, RISK_EVENT_LABELS } from '../../ui/format.js';
import { riskBadge } from './signIns.js';

const STATE_LABELS = { atRisk: ['At risk', 'warn'], confirmedCompromised: ['Confirmed compromised', 'bad'], dismissed: ['Dismissed', ''], remediated: ['Remediated', 'ok'], none: ['None', ''] };
export const riskStateBadge = (s) => {
  const [label, kind] = STATE_LABELS[s] ?? [s, ''];
  return badge(label, kind);
};
const eventLabel = (t) => RISK_EVENT_LABELS[t] ?? t;

// ---------------- Risky users ----------------
export function renderRiskyUsers(el, ctx, rest) {
  const [userId] = rest;
  if (userId) return renderRiskyUser(el, ctx, userId);
  const order = { high: 3, medium: 2, low: 1, none: 0 };
  const rows = ctx.select.riskyUsers().sort((a, b) => (order[b.riskLevel] ?? 0) - (order[a.riskLevel] ?? 0) || a.userDisplayName.localeCompare(b.userDisplayName));
  mount(el,
    pageHead({ crumbs: [{ label: 'Identity console' }, { label: 'Identity Protection' }], title: 'Risky users' }),
    h('div', { class: 'card' },
      table({
        columns: [
          { label: 'User', render: (r) => h('a', { href: `#/identity/risky/${r.id}` }, r.userDisplayName) },
          { label: 'User principal name', render: (r) => r.userPrincipalName },
          { label: 'Risk level', render: (r) => riskBadge(r.riskLevel) },
          { label: 'Risk state', render: (r) => riskStateBadge(r.riskState) },
          { label: 'Detections', class: 'num', render: (r) => String(ctx.select.riskDetectionsForUser(r.id).length) },
          { label: 'Risk last updated', class: 'nowrap', render: (r) => fmtShort(r.riskLastUpdatedDateTime, ctx.tz) },
        ],
        rows,
        empty: 'No risky users.',
        rowTest: (r) => `risky-row-${r.userPrincipalName.split('@')[0]}`,
        onRowClick: (r) => ctx.nav(`#/identity/risky/${r.id}`),
      })));
}

function renderRiskyUser(el, ctx, userId) {
  const ru = ctx.select.riskyUser(userId);
  if (!ru) return mount(el, h('div', { class: 'empty' }, 'This user has no risk record.'));
  ctx.view('riskyUser', ru.id);
  const ro = ctx.readOnly;
  const detections = ctx.select.riskDetectionsForUser(ru.id);
  const devices = ctx.select.devicesForUser(ru.id);

  const confirm = async () => {
    if (await confirmDialog({
      title: `Confirm ${ru.userDisplayName} compromised?`,
      message: 'Sets the user risk to high and records your decision. Risk-based Conditional Access policies will treat the user as high risk until the risk is remediated.',
      confirmLabel: 'Confirm compromised', danger: true, test: 'confirm-compromised',
    })) ctx.act('riskyUser.confirmCompromised', { userId: ru.id }, 'User confirmed compromised');
  };
  const dismiss = async () => {
    if (await confirmDialog({
      title: `Dismiss risk for ${ru.userDisplayName}?`,
      message: 'Dismisses the user risk and closes all of their open risk detections. Only do this when you have established the activity is benign.',
      confirmLabel: 'Dismiss user risk', test: 'confirm-dismiss-risk',
    })) ctx.act('riskyUser.dismiss', { userId: ru.id }, 'User risk dismissed');
  };

  mount(el,
    pageHead({ crumbs: [{ label: 'Identity console' }, { label: 'Risky users', href: '#/identity/risky' }], title: ru.userDisplayName }),
    h('div', { class: 'card user-head' },
      h('div', { class: 'user-head-main' },
        h('div', { class: 'row' }, h('strong', { class: 'user-name' }, ru.userDisplayName), riskBadge(ru.riskLevel), riskStateBadge(ru.riskState)),
        h('div', { class: 'muted' }, ru.userPrincipalName),
        h('div', { class: 'row small', style: { gap: '12px' } },
          h('a', { href: `#/identity/users/${ru.id}/overview` }, 'User profile'),
          h('a', { href: `#/identity/users/${ru.id}/signins` }, 'Sign-in logs'),
          h('a', { href: `#/identity/users/${ru.id}/devices` }, `Devices (${devices.length})`))),
      h('div', { class: 'user-actions' },
        flagButton(ctx, 'user', ru.id, `User: ${ru.userDisplayName}`),
        button('Confirm user compromised', { kind: 'danger', disabled: ro || ru.riskState === 'confirmedCompromised', onClick: confirm, test: 'confirm-user-compromised' }),
        button('Dismiss user risk', { disabled: ro || ru.riskState === 'dismissed', onClick: dismiss, test: 'dismiss-user-risk' }))),
    h('div', { class: 'card card-pad', style: { marginBottom: '14px' } },
      kv([
        ['Risk level', riskBadge(ru.riskLevel)],
        ['Risk state', riskStateBadge(ru.riskState)],
        ['Risk detail', ru.riskDetail ?? '—'],
        ['Risk last updated', fmtDateTime(ru.riskLastUpdatedDateTime, ctx.tz)],
      ])),
    h('div', { class: 'card' },
      h('div', { class: 'card-head' }, h('h3', null, 'Risk detections')),
      detectionTable(ctx, detections, null, { showUser: false })));
}

// ---------------- Risk detections ----------------
export function renderDetections(el, ctx, rest) {
  const [selectedId] = rest;
  const all = ctx.select.riskDetections();
  const st = ctx.state('idc.detections', { state: 'all', type: 'all' });
  const types = [...new Set(all.map((d) => d.riskEventType))].sort();
  const rows = all.filter((d) => (st.state === 'all' || d.riskState === st.state) && (st.type === 'all' || d.riskEventType === st.type));
  const selected = selectedId ? ctx.select.riskDetection(selectedId) : null;
  if (selected) ctx.view('riskDetection', selected.id);
  const select = (key, label, options) =>
    h('label', { class: 'field' }, label,
      h('select', { class: 'select', dataset: { key: `rd-f-${key}` }, onchange: (e) => { st[key] = e.target.value; ctx.rerender(); } },
        options.map(([v, l]) => h('option', { value: v, selected: st[key] === v }, l))));
  mount(el,
    pageHead({ crumbs: [{ label: 'Identity console' }, { label: 'Identity Protection' }], title: 'Risk detections' }),
    h('div', { class: 'filters card' },
      select('state', 'Risk state', [['all', 'All'], ['atRisk', 'At risk'], ['confirmedCompromised', 'Confirmed compromised'], ['dismissed', 'Dismissed'], ['remediated', 'Remediated']]),
      select('type', 'Detection type', [['all', 'All'], ...types.map((t) => [t, eventLabel(t)])]),
      h('div', { class: 'filters-foot' }, h('span', { class: 'muted small' }, `${rows.length} of ${all.length} detections`))),
    h('div', { class: ['split', selected && 'split-open'] },
      h('div', { class: 'card split-main', dataset: { scroll: 'rd-table' } }, detectionTable(ctx, rows, selectedId)),
      selected ? detectionDetail(ctx, selected) : null));
}

function detectionTable(ctx, rows, selectedId, { showUser = true } = {}) {
  return table({
    columns: [
      { label: 'Detected', class: 'nowrap', render: (d) => fmtShort(d.detectedDateTime, ctx.tz) },
      showUser && { label: 'User', render: (d) => d.userDisplayName },
      { label: 'Detection type', render: (d) => eventLabel(d.riskEventType) },
      { label: 'Risk level', render: (d) => riskBadge(d.riskLevel) },
      { label: 'Risk state', render: (d) => riskStateBadge(d.riskState) },
      { label: 'IP address', class: 'mono nowrap', render: (d) => d.ipAddress ?? '—' },
      { label: 'Location', render: (d) => fmtLocation(d.location) },
    ].filter(Boolean),
    rows,
    empty: 'No risk detections.',
    rowClass: (d) => (d.id === selectedId ? (ctx.readOnly ? 'selected evidence' : 'selected') : ''),
    rowTest: (d) => `detection-${d.id}`,
    onRowClick: (d) => ctx.nav(`#/identity/detections/${d.id}`),
  });
}

function detectionDetail(ctx, d) {
  return h('aside', { class: 'card split-pane', 'aria-label': 'Risk detection details', dataset: { test: 'detection-detail' } },
    h('div', { class: 'pane-head' },
      h('div', null, h('h3', null, eventLabel(d.riskEventType)), h('span', { class: 'muted small' }, `${d.userDisplayName} · ${fmtDateTime(d.detectedDateTime, ctx.tz)}`)),
      h('div', { class: 'row', style: { gap: '4px', flexWrap: 'nowrap' } },
        flagButton(ctx, 'riskDetection', d.id, `Risk detection: ${eventLabel(d.riskEventType)} for ${d.userDisplayName} (${d.ipAddress ?? ''})`),
        h('a', { class: 'btn btn-sm btn-ghost', href: '#/identity/detections', 'aria-label': 'Close details' }, icon('x')))),
    h('div', { class: 'pane-body stack', dataset: { scroll: 'rd-pane' } },
      kv([
        ['Detection type', eventLabel(d.riskEventType)],
        ['Risk level', riskBadge(d.riskLevel)],
        ['Risk state', riskStateBadge(d.riskState)],
        ['Risk detail', d.riskDetail ?? '—'],
        ['User', h('a', { href: `#/identity/risky/${d.userId}` }, d.userDisplayName)],
        ['Activity', d.activity === 'signin' ? 'Sign-in' : 'User'],
        ['Detection timing', d.detectionTimingType === 'realtime' ? 'Real-time' : 'Offline'],
        ['Activity time', fmtDateTime(d.activityDateTime, ctx.tz)],
        ['Detected', fmtDateTime(d.detectedDateTime, ctx.tz)],
        ['IP address', h('span', { class: 'mono' }, d.ipAddress ?? '—')],
        ['Location', fmtLocation(d.location)],
        ['Source', d.source ?? 'IdentityProtection'],
        ['Detection ID', h('span', { class: 'mono' }, d.id)],
      ]),
      d.additionalInfo ? h('div', { class: 'callout callout-info' }, d.additionalInfo) : null,
      d.requestId ? h('a', { class: 'btn btn-sm', href: `#/identity/signins/${d.requestId}`, dataset: { test: 'detection-signin' } }, 'View the sign-in that triggered this') : null));
}
