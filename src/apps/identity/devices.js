// Devices (microsoft.graph.device): registered and joined devices with their owners.
import { h, mount } from '../../ui/dom.js';
import { table, badge, kv, pageHead, confirmDialog, button, flagButton } from '../../ui/components.js';
import { fmtDateTime, fmtShort } from '../../ui/format.js';

const JOIN_TYPES = { AzureAd: 'Joined', ServerAd: 'Hybrid joined', Workplace: 'Registered' };
export const joinType = (d) => JOIN_TYPES[d.trustType] ?? d.trustType ?? '—';
const yesNo = (v, goodWhenTrue = true) => (v ? badge('Yes', goodWhenTrue ? 'ok' : 'warn') : badge('No', goodWhenTrue ? 'warn' : ''));

export function deviceTable(ctx, rows, { showOwner = true } = {}) {
  return table({
    columns: [
      { label: 'Name', render: (d) => h('a', { href: `#/identity/devices/${d.id}` }, d.displayName) },
      { label: 'Enabled', render: (d) => (d.accountEnabled ? badge('Yes', 'ok') : badge('No', 'bad')) },
      { label: 'OS', render: (d) => [d.operatingSystem, d.operatingSystemVersion].filter(Boolean).join(' ') || '—' },
      { label: 'Join type', render: (d) => joinType(d) },
      showOwner && { label: 'Owner', render: (d) => d.registeredOwners.map((id) => ctx.select.nameOf(id)).join(', ') || '—' },
      { label: 'Compliant', render: (d) => yesNo(d.isCompliant) },
      { label: 'Registered', class: 'nowrap', render: (d) => fmtShort(d.registrationDateTime, ctx.tz) },
      { label: 'Last activity', class: 'nowrap', render: (d) => fmtShort(d.approximateLastSignInDateTime, ctx.tz) },
    ].filter(Boolean),
    rows,
    empty: 'No devices.',
    rowTest: (d) => `device-row-${d.displayName.toLowerCase()}`,
    onRowClick: (d) => ctx.nav(`#/identity/devices/${d.id}`),
  });
}

export function renderDevices(el, ctx, rest) {
  const [deviceId] = rest;
  if (deviceId) return renderDevice(el, ctx, deviceId);
  const rows = ctx.select.devices().sort((a, b) => String(b.registrationDateTime).localeCompare(String(a.registrationDateTime)));
  mount(el,
    pageHead({ crumbs: [{ label: 'Identity console' }], title: 'Devices' }),
    h('div', { class: 'card' }, deviceTable(ctx, rows)));
}

function renderDevice(el, ctx, deviceId) {
  const d = ctx.select.device(deviceId);
  if (!d) return mount(el, pageHead({ crumbs: [{ label: 'Identity console' }, { label: 'Devices', href: '#/identity/devices' }], title: 'Device not found' }), h('div', { class: 'empty' }, 'This device no longer exists in the directory (it may have been deleted).'));
  ctx.view('device', d.id);
  const ro = ctx.readOnly;
  const toggle = async () => {
    const enable = !d.accountEnabled;
    if (await confirmDialog({
      title: `${enable ? 'Enable' : 'Disable'} ${d.displayName}?`,
      message: enable
        ? 'The device will be able to authenticate to the directory again.'
        : 'The device can no longer authenticate to the directory or obtain tokens. Its record is kept for the investigation.',
      confirmLabel: enable ? 'Enable device' : 'Disable device', danger: !enable, test: 'confirm-device-enabled',
    })) ctx.act('device.setAccountEnabled', { deviceObjectId: d.id, enabled: enable }, enable ? 'Device enabled' : 'Device disabled');
  };
  const del = async () => {
    if (await confirmDialog({
      title: `Delete ${d.displayName}?`,
      message: 'The device object is removed from the directory. Its sign-in and audit history remain in the logs.',
      confirmLabel: 'Delete device', danger: true, test: 'confirm-delete-device',
    }) && ctx.act('device.delete', { deviceObjectId: d.id }, 'Device deleted')) ctx.nav('#/identity/devices');
  };
  mount(el,
    pageHead({ crumbs: [{ label: 'Identity console' }, { label: 'Devices', href: '#/identity/devices' }], title: d.displayName }),
    d.trustType === 'Workplace' && !d.isCompliant ? h('div', { class: 'callout callout-warn', style: { marginBottom: '14px' } }, 'Personal (registered) device that is not managed or compliant.') : null,
    h('div', { class: 'card user-head' },
      h('div', { class: 'user-head-main' },
        h('div', { class: 'row' }, h('strong', { class: 'user-name' }, d.displayName), d.accountEnabled ? badge('Enabled', 'ok') : badge('Disabled', 'bad')),
        h('div', { class: 'muted' }, [d.operatingSystem, d.operatingSystemVersion].filter(Boolean).join(' '), ' · ', joinType(d))),
      h('div', { class: 'user-actions' },
        flagButton(ctx, 'device', d.id, `Device: ${d.displayName} (${joinType(d)}, owner ${d.registeredOwners.map((id) => ctx.select.nameOf(id)).join(', ')})`),
        button(d.accountEnabled ? 'Disable' : 'Enable', { kind: d.accountEnabled ? 'danger' : undefined, disabled: ro, onClick: toggle, test: 'toggle-device' }),
        button('Delete', { kind: 'danger', disabled: ro, onClick: del, test: 'delete-device' }))),
    h('div', { class: 'card card-pad' },
      kv([
        ['Name', d.displayName],
        ['Object ID', h('span', { class: 'mono' }, d.id)],
        ['Device ID', h('span', { class: 'mono' }, d.deviceId)],
        ['Operating system', [d.operatingSystem, d.operatingSystemVersion].filter(Boolean).join(' ') || '—'],
        ['Join type', joinType(d)],
        ['Owner', h('span', null, d.registeredOwners.flatMap((id, i) => [i ? ', ' : '', h('a', { href: `#/identity/users/${id}` }, ctx.select.nameOf(id))]))],
        ['Compliant', yesNo(d.isCompliant)],
        ['Managed', yesNo(d.isManaged)],
        ['Registered', fmtDateTime(d.registrationDateTime, ctx.tz)],
        ['Last activity', fmtDateTime(d.approximateLastSignInDateTime, ctx.tz)],
      ])));
}
