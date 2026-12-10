// Sign-in logs: filterable table with a detail pane (basic info, location, device, auth details, CA).
import { h, mount, icon } from '../../ui/dom.js';
import { table, badge, kv, pageHead, flagButton } from '../../ui/components.js';
import { fmtDateTime, fmtShort, fmtLocation, signInStatus, RISK_EVENT_LABELS } from '../../ui/format.js';

const RANGES = { '24h': 86400e3, '7d': 7 * 86400e3, all: Infinity };

/** Service principal sign-ins: an app authenticating with its own credential, no user involved. */
export const isAppSignIn = (s) => (s.signInEventTypes ?? []).includes('servicePrincipal');
const who = (s) => (isAppSignIn(s) ? s.servicePrincipalName : s.userDisplayName);
// signIn.authenticationProtocol / originalTransferMethod (beta), as labelled in the console
export const PROTOCOL_LABELS = { none: 'None', oAuth2: 'OAuth 2.0', ropc: 'ROPC', wsFederation: 'WS-Federation', saml20: 'SAML 2.0', deviceCode: 'Device code', authenticationTransfer: 'Authentication transfer', nativeAuth: 'Native auth' };
const TRANSFER_LABELS = { none: 'None', deviceCodeFlow: 'Device code flow', authenticationTransfer: 'Authentication transfer' };
const CREDENTIAL_TYPES = { clientSecret: 'Client secret', certificate: 'Certificate', clientAssertion: 'Client assertion', federatedIdentityCredential: 'Federated identity credential', managedIdentity: 'Managed identity', none: 'None' };

export function renderSignIns(el, ctx, rest) {
  const selectedId = rest[0];
  const all = ctx.select.signIns();
  const st = ctx.state('idc.signins', { user: '', status: 'all', ip: '', location: '', app: 'all', range: '7d', kind: 'all', code: '', protocol: 'all' });
  const now = Date.parse(ctx.now());
  const apps = [...new Set(all.map((s) => s.appDisplayName))].sort();
  const protocols = [...new Set(all.map((s) => s.authenticationProtocol).filter(Boolean))].sort();

  const rows = all.filter((s) => {
    if (now - Date.parse(s.createdDateTime) > RANGES[st.range]) return false;
    if (st.user && !`${s.userDisplayName ?? ''} ${s.userPrincipalName ?? ''} ${s.servicePrincipalName ?? ''}`.toLowerCase().includes(st.user.toLowerCase())) return false;
    if (st.status !== 'all' && signInStatus(s).toLowerCase() !== st.status) return false;
    if (st.ip && !s.ipAddress.includes(st.ip.trim())) return false;
    if (st.location && !fmtLocation(s.location).toLowerCase().includes(st.location.toLowerCase())) return false;
    if (st.app !== 'all' && s.appDisplayName !== st.app) return false;
    if (st.kind === 'serviceprincipal' ? !isAppSignIn(s) : st.kind !== 'all' && (isAppSignIn(s) || (st.kind === 'interactive') !== (s.isInteractive !== false))) return false;
    if (st.code.trim() && !String(s.status.errorCode).startsWith(st.code.trim())) return false;
    if (st.protocol !== 'all' && (s.authenticationProtocol ?? '') !== st.protocol) return false;
    return true;
  });

  const text = (key, label, placeholder) =>
    h('label', { class: 'field' }, label,
      h('input', { class: 'input', type: 'search', value: st[key], placeholder, dataset: { key: `si-f-${key}` }, oninput: (e) => { st[key] = e.target.value; ctx.rerender(); } }));
  const select = (key, label, options) =>
    h('label', { class: 'field' }, label,
      h('select', { class: 'select', dataset: { key: `si-f-${key}` }, onchange: (e) => { st[key] = e.target.value; ctx.rerender(); } },
        options.map(([v, l]) => h('option', { value: v, selected: st[key] === v }, l))));

  const selected = selectedId ? ctx.select.signIn(selectedId) : null;
  if (selected) ctx.view('signIn', selected.id);

  mount(el,
    pageHead({ crumbs: [{ label: 'Identity console' }], title: 'Sign-in logs' }),
    h('div', { class: 'filters card' },
      select('range', 'Date', [['24h', 'Last 24 hours'], ['7d', 'Last 7 days'], ['all', 'All']]),
      text('user', 'User or app', 'Name, UPN or app'),
      select('status', 'Status', [['all', 'All'], ['success', 'Success'], ['failure', 'Failure']]),
      text('ip', 'IP address', 'e.g. 203.0.113.'),
      text('location', 'Location', 'City or country'),
      select('app', 'Application', [['all', 'All'], ...apps.map((a) => [a, a])]),
      select('kind', 'Sign-in type', [['all', 'All'], ['interactive', 'Interactive user'], ['noninteractive', 'Non-interactive user'], ['serviceprincipal', 'Service principal']]),
      text('code', 'Error code', 'e.g. 50126'),
      protocols.length ? select('protocol', 'Authentication protocol', [['all', 'All'], ...protocols.map((p) => [p, PROTOCOL_LABELS[p] ?? p])]) : null,
      h('div', { class: 'filters-foot' },
        h('span', { class: 'muted small' }, `${rows.length} of ${all.length} sign-ins`),
        h('button', { class: 'btn btn-sm btn-ghost', type: 'button', onclick: () => { Object.assign(st, { user: '', status: 'all', ip: '', location: '', app: 'all', range: '7d', kind: 'all', code: '', protocol: 'all' }); ctx.rerender(); } }, 'Reset filters'))),
    h('div', { class: ['split', selected && 'split-open'] },
      h('div', { class: 'card split-main', dataset: { scroll: 'si-table' } }, signInTable(ctx, rows, selectedId, (s) => `#/identity/signins/${s.id}`)),
      selected ? signInDetail(ctx, selected, '#/identity/signins') : null));
}

export function signInTable(ctx, rows, selectedId, hrefFor, { showUser = true } = {}) {
  return table({
    columns: [
      { label: '', render: (s) => (ctx.select.isFlagged('signIn', s.id) ? h('span', { class: 'flag-dot', title: 'Flagged as a finding' }, '⚑') : '') },
      { label: 'Date', class: 'nowrap', render: (s) => fmtShort(s.createdDateTime, ctx.tz) },
      showUser && { label: 'User', render: (s) => (isAppSignIn(s) ? h('span', { class: 'row', style: { gap: '6px', flexWrap: 'nowrap', whiteSpace: 'nowrap' } }, s.servicePrincipalName, badge('App', 'info')) : s.userDisplayName) },
      { label: 'Application', render: (s) => s.appDisplayName },
      { label: 'Status', render: (s) => statusBadge(s) },
      { label: 'Error code', class: 'mono num', render: (s) => (s.status.errorCode ? String(s.status.errorCode) : '—') },
      { label: 'IP address', class: 'mono nowrap', render: (s) => s.ipAddress },
      { label: 'Location', render: (s) => fmtLocation(s.location) },
      { label: 'Risk', render: (s) => riskBadge(s.riskLevelDuringSignIn) },
      { label: 'Conditional Access', render: (s) => caStatusBadge(s.conditionalAccessStatus) },
    ].filter(Boolean),
    rows,
    empty: 'No sign-ins match these filters.',
    rowClass: (s) => (s.id === selectedId ? (ctx.readOnly ? 'selected evidence' : 'selected') : ''),
    rowTest: (s) => `signin-${s.id}`,
    onRowClick: (s) => ctx.nav(hrefFor(s)),
  });
}

export const statusBadge = (s) => (s.status.errorCode === 0 ? badge('Success', 'ok') : badge('Failure', 'bad'));
export function riskBadge(level) {
  if (!level || level === 'none') return h('span', { class: 'muted' }, 'None');
  return badge(level[0].toUpperCase() + level.slice(1), level === 'high' ? 'bad' : level === 'medium' ? 'warn' : 'info');
}
function caStatusBadge(status) {
  if (status === 'success') return badge('Success', 'ok');
  if (status === 'failure') return badge('Failure', 'bad');
  return h('span', { class: 'muted' }, 'Not applied');
}
function caResultBadge(result) {
  const map = {
    success: ['Success', 'ok'], failure: ['Failure', 'bad'], notApplied: ['Not applied', ''], notEnabled: ['Not enabled', ''],
    reportOnlySuccess: ['Report-only: success', 'info'], reportOnlyFailure: ['Report-only: failure', 'warn'],
    reportOnlyNotApplied: ['Report-only: not applied', ''], reportOnlyInterrupted: ['Report-only: interrupted', 'warn'],
  };
  const [label, kind] = map[result] ?? [result, ''];
  return badge(label, kind);
}

const yesNo = (v) => (v ? 'Yes' : 'No');

/** Basic-info rows for a service principal sign-in, linking the credential it used to its app registration. */
function appRows(ctx, s) {
  const sp = ctx.select.servicePrincipal(s.servicePrincipalId);
  const reg = ctx.select.applications().find((a) => a.appId === s.appId);
  const keyLink = (id) => (reg ? h('a', { class: 'mono', href: `#/identity/appreg/${reg.id}/credentials` }, id) : h('span', { class: 'mono' }, id));
  return [
    ['Service principal', sp ? h('a', { href: `#/identity/apps/${sp.id}` }, s.servicePrincipalName) : s.servicePrincipalName],
    ['Service principal ID', h('span', { class: 'mono' }, s.servicePrincipalId)],
    ['Client credential type', CREDENTIAL_TYPES[s.clientCredentialType] ?? s.clientCredentialType ?? '—'],
    s.servicePrincipalCredentialKeyId ? ['Credential key ID', keyLink(s.servicePrincipalCredentialKeyId)] : null,
    s.servicePrincipalCredentialThumbprint ? ['Certificate thumbprint', h('span', { class: 'mono' }, s.servicePrincipalCredentialThumbprint)] : null,
  ].filter(Boolean);
}

/** Detail pane for one sign-in; `closeHref` returns to the list. */
export function signInDetail(ctx, s, closeHref) {
  const detections = ctx.select.riskDetectionsForSignIn(s.id);
  const st = ctx.state('idc.signinPane', { tab: 'basic' });
  const tabsDef = [
    ['basic', 'Basic info'], ['location', 'Location'], ['device', 'Device info'], ['auth', 'Authentication details'], ['ca', 'Conditional Access'],
  ];
  let body;
  switch (st.tab) {
    case 'location':
      body = kv([
        ['IP address', h('span', { class: 'mono' }, s.ipAddress)],
        ['Location', fmtLocation(s.location)],
        ['Latitude, longitude', s.location?.geoCoordinates ? `${s.location.geoCoordinates.latitude}, ${s.location.geoCoordinates.longitude}` : '—'],
      ]);
      break;
    case 'device':
      body = kv([
        ['Device ID', s.deviceDetail.deviceId ? h('span', { class: 'mono' }, s.deviceDetail.deviceId) : '—'],
        ['Device name', s.deviceDetail.displayName || '—'],
        ['Operating system', s.deviceDetail.operatingSystem || '—'],
        ['Browser', s.deviceDetail.browser || '—'],
        ['Compliant', yesNo(s.deviceDetail.isCompliant)],
        ['Managed', yesNo(s.deviceDetail.isManaged)],
        ['Join type', s.deviceDetail.trustType || 'Unregistered'],
      ]);
      break;
    case 'auth':
      if (isAppSignIn(s)) {
        body = h('div', { class: 'stack' },
          kv([['Client credential type', CREDENTIAL_TYPES[s.clientCredentialType] ?? s.clientCredentialType ?? '—']]),
          h('div', { class: 'empty' }, 'App-only sign-in: the application authenticated with its own credential, so there are no user authentication steps.'));
        break;
      }
      body = h('div', { class: 'stack' },
        kv([['Authentication requirement', s.authenticationRequirement === 'multiFactorAuthentication' ? 'Multifactor authentication' : 'Single-factor authentication']]),
        // One card per step (instead of a wide table) so the result detail is always readable in the pane.
        s.authenticationDetails.length
          ? h('ol', { class: 'auth-steps' },
            s.authenticationDetails.map((d) =>
              h('li', { class: 'subcard' },
                h('div', { class: 'row', style: { gap: '8px' } },
                  h('strong', null, d.authenticationStepRequirement ?? 'Authentication step'),
                  d.succeeded ? badge('Succeeded', 'ok') : badge('Failed', 'bad'),
                  h('span', { class: 'spacer' }),
                  h('span', { class: 'muted small' }, fmtShort(d.authenticationStepDateTime, ctx.tz))),
                kv([
                  ['Method', d.authenticationMethod],
                  ['Method detail', d.authenticationMethodDetail ?? '—'],
                  ['Result detail', d.authenticationStepResultDetail],
                ]))))
          : h('div', { class: 'empty' }, 'No authentication steps recorded.'));
      break;
    case 'ca':
      body = table({
        columns: [
          { label: 'Policy name', render: (p) => h('a', { href: `#/identity/ca/${p.id}` }, p.displayName) },
          { label: 'Grant controls', render: (p) => p.enforcedGrantControls.join(', ') || '—' },
          { label: 'Result', render: (p) => caResultBadge(p.result) },
        ],
        rows: s.appliedConditionalAccessPolicies,
      });
      break;
    default:
      body = kv([
        ['Date', fmtDateTime(s.createdDateTime, ctx.tz)],
        ['Request ID', h('span', { class: 'mono' }, s.id)],
        ['Correlation ID', h('span', { class: 'mono' }, s.correlationId)],
        ...(isAppSignIn(s) ? appRows(ctx, s) : [
          ['User', h('a', { href: `#/identity/users/${s.userId}` }, s.userDisplayName)],
          ['Username', s.userPrincipalName],
        ]),
        ['Application', s.appDisplayName],
        ['Resource', s.resourceDisplayName],
        ['Client app', s.clientAppUsed],
        s.authenticationProtocol ? ['Authentication protocol', PROTOCOL_LABELS[s.authenticationProtocol] ?? s.authenticationProtocol] : null,
        s.originalTransferMethod ? ['Original transfer method', TRANSFER_LABELS[s.originalTransferMethod] ?? s.originalTransferMethod] : null,
        ['Interactive', yesNo(s.isInteractive)],
        ['Status', statusBadge(s)],
        ['Sign-in error code', String(s.status.errorCode)],
        ['Failure reason', s.status.failureReason ?? 'Other.'],
        ['Additional details', s.status.additionalDetails ?? '—'],
        ['IP address', h('span', { class: 'mono' }, s.ipAddress)],
        ['Location', fmtLocation(s.location)],
        ['Risk level during sign-in', riskBadge(s.riskLevelDuringSignIn)],
        ['Risk state', s.riskState],
        ['Risk event types', s.riskEventTypes_v2.length ? s.riskEventTypes_v2.map((r) => RISK_EVENT_LABELS[r] ?? r).join(', ') : '—'],
        ['Conditional Access', caStatusBadge(s.conditionalAccessStatus)],
        ['Device', s.deviceDetail.displayName || 'Unregistered device'],
        ['Risk detections', detections.length ? h('span', null, detections.flatMap((d, i) => [i ? ', ' : '', h('a', { href: `#/identity/detections/${d.id}` }, RISK_EVENT_LABELS[d.riskEventType] ?? d.riskEventType)])) : 'None'],
      ]);
  }
  return h('aside', { class: 'card split-pane', 'aria-label': 'Sign-in details', dataset: { test: 'signin-detail' } },
    h('div', { class: 'pane-head' },
      h('div', null, h('h3', null, 'Activity details: sign-ins'), h('span', { class: 'muted small' }, `${fmtDateTime(s.createdDateTime, ctx.tz)} · ${s.ipAddress}`)),
      h('div', { class: 'row', style: { gap: '4px', flexWrap: 'nowrap' } },
        flagButton(ctx, 'signIn', s.id, `Sign-in: ${who(s)}${isAppSignIn(s) ? ' (service principal)' : ''}, ${s.appDisplayName} from ${s.ipAddress} (${fmtShort(s.createdDateTime, ctx.tz)})`),
        h('a', { class: 'btn btn-sm btn-ghost', href: closeHref, 'aria-label': 'Close details' }, icon('x')))),
    h('div', { class: 'tabs pane-tabs', role: 'tablist' },
      tabsDef.map(([id, label]) =>
        h('button', { class: 'tab', role: 'tab', type: 'button', 'aria-selected': String(st.tab === id), dataset: { test: `si-tab-${id}` }, onclick: () => { st.tab = id; ctx.rerender(); } }, label))),
    h('div', { class: 'pane-body', dataset: { scroll: 'si-pane' } }, body));
}
