// Roles and administrators: directory roles with their active assignments and PIM eligibilities.
import { h, mount } from '../../ui/dom.js';
import { table, badge, kv, pageHead, confirmDialog, button, flagButton } from '../../ui/components.js';
import { fmtDateTime as fmtShort } from '../../ui/format.js';

const typeBadge = (a) => (a.assignmentType === 'Activated' ? badge('Activated (PIM)', 'warn') : badge('Assigned', ''));
const endText = (iso, tz) => (iso ? fmtShort(iso, tz) : 'Permanent');

export function renderRoles(el, ctx, rest) {
  const [roleId] = rest;
  if (roleId) return renderRole(el, ctx, roleId);
  const assignments = ctx.select.roleAssignments();
  const eligibilities = ctx.select.roleEligibilities();
  const rows = ctx.select.roles().sort((a, b) => Number(b.isPrivileged) - Number(a.isPrivileged) || a.displayName.localeCompare(b.displayName));
  mount(el,
    pageHead({ crumbs: [{ label: 'Identity console' }], title: 'Roles and administrators' }),
    h('div', { class: 'card' },
      table({
        columns: [
          { label: 'Role', render: (r) => h('span', { class: 'row', style: { gap: '6px' } }, h('a', { href: `#/identity/roles/${r.id}` }, r.displayName), r.isPrivileged ? badge('Privileged', 'warn') : null) },
          { label: 'Description', render: (r) => h('span', { class: 'muted small' }, r.description) },
          { label: 'Active', class: 'num', render: (r) => String(assignments.filter((a) => a.roleDefinitionId === r.id).length) },
          { label: 'Eligible', class: 'num', render: (r) => String(eligibilities.filter((e) => e.roleDefinitionId === r.id).length) },
        ],
        rows,
        empty: 'No directory roles.',
        rowTest: (r) => `role-row-${r.displayName.replace(/\W+/g, '-').toLowerCase()}`,
        onRowClick: (r) => ctx.nav(`#/identity/roles/${r.id}`),
      })));
}

function renderRole(el, ctx, roleId) {
  const role = ctx.select.role(roleId);
  if (!role) return mount(el, h('div', { class: 'empty' }, 'Role not found.'));
  ctx.view('role', role.id);
  const ro = ctx.readOnly;
  const name = (id) => ctx.select.nameOf(id);
  const userLink = (id) => h('a', { href: `#/identity/users/${id}` }, name(id));

  const removeAssignment = async (a) => {
    if (await confirmDialog({
      title: `Remove ${role.displayName} from ${name(a.principalId)}?`,
      message: `${name(a.principalId)} loses the ${role.displayName} role immediately. The change is logged.`,
      confirmLabel: 'Remove assignment', danger: true, test: 'confirm-remove-assignment',
    })) ctx.act('role.removeAssignment', { assignmentId: a.id }, 'Role assignment removed');
  };
  const removeEligibility = async (e) => {
    if (await confirmDialog({
      title: `Remove ${name(e.principalId)}'s eligibility for ${role.displayName}?`,
      message: 'They will no longer be able to activate this role through PIM. Active assignments are not affected.',
      confirmLabel: 'Remove eligibility', danger: true, test: 'confirm-remove-eligibility',
    })) ctx.act('role.removeEligibility', { eligibilityId: e.id }, 'Eligibility removed');
  };
  const slug = (s) => s.replace(/\W+/g, '-').toLowerCase();

  mount(el,
    pageHead({ crumbs: [{ label: 'Identity console' }, { label: 'Roles and administrators', href: '#/identity/roles' }], title: role.displayName }),
    h('div', { class: 'card card-pad', style: { marginBottom: '14px' } },
      kv([
        ['Description', role.description],
        ['Privileged', role.isPrivileged ? badge('Yes', 'warn') : 'No'],
        ['Role ID', h('span', { class: 'mono' }, role.id)],
      ])),
    h('div', { class: 'card', style: { marginBottom: '14px' } },
      h('div', { class: 'card-head' }, h('h3', null, 'Active assignments'), h('span', { class: 'muted small' }, 'Who holds this role right now')),
      table({
        columns: [
          { label: 'Principal', render: (a) => userLink(a.principalId) },
          { label: 'Type', render: typeBadge },
          { label: 'Start', class: 'nowrap', render: (a) => fmtShort(a.startDateTime, ctx.tz) },
          { label: 'End', class: 'nowrap', render: (a) => endText(a.endDateTime, ctx.tz) },
          { label: '', render: (a) => flagButton(ctx, 'roleAssignment', a.id, `Role assignment: ${role.displayName} for ${name(a.principalId)} (${a.assignmentType === 'Activated' ? 'activated via PIM' : 'assigned'})`) },
          { label: '', class: 'num', render: (a) => button('Remove', { kind: 'danger', size: 'sm', disabled: ro, test: `remove-assignment-${slug(name(a.principalId))}`, onClick: () => removeAssignment(a) }) },
        ],
        rows: ctx.select.assignmentsFor(role.id),
        empty: 'No active assignments.',
      })),
    h('div', { class: 'card' },
      h('div', { class: 'card-head' }, h('h3', null, 'Eligible assignments (PIM)'), h('span', { class: 'muted small' }, 'Who can activate this role on demand')),
      table({
        columns: [
          { label: 'Principal', render: (e) => userLink(e.principalId) },
          { label: 'Start', class: 'nowrap', render: (e) => fmtShort(e.startDateTime, ctx.tz) },
          { label: 'End', class: 'nowrap', render: (e) => (e.endDateTime ? endText(e.endDateTime, ctx.tz) : badge('No end date', 'warn')) },
          { label: '', render: (e) => flagButton(ctx, 'roleEligibility', e.id, `PIM eligibility: ${name(e.principalId)} for ${role.displayName}`) },
          { label: '', class: 'num', render: (e) => button('Remove', { kind: 'danger', size: 'sm', disabled: ro, test: `remove-eligibility-${slug(name(e.principalId))}`, onClick: () => removeEligibility(e) }) },
        ],
        rows: ctx.select.eligibilitiesFor(role.id),
        empty: 'No eligible assignments.',
      })));
}

/** The Roles tab on a user's detail page: their active and eligible roles. */
export function userRoles(ctx, userId) {
  const roleName = (id) => ctx.select.role(id)?.displayName ?? id;
  const link = (a) => h('a', { href: `#/identity/roles/${a.roleDefinitionId}` }, roleName(a.roleDefinitionId));
  return h('div', { class: 'stack' },
    h('div', { class: 'card' },
      h('div', { class: 'card-head' }, h('h3', null, 'Active roles')),
      table({
        columns: [
          { label: 'Role', render: link },
          { label: 'Type', render: typeBadge },
          { label: 'Start', class: 'nowrap', render: (a) => fmtShort(a.startDateTime, ctx.tz) },
          { label: 'End', class: 'nowrap', render: (a) => endText(a.endDateTime, ctx.tz) },
        ],
        rows: ctx.select.assignmentsForPrincipal(userId),
        empty: 'No active directory roles.',
      })),
    h('div', { class: 'card' },
      h('div', { class: 'card-head' }, h('h3', null, 'Eligible roles (PIM)')),
      table({
        columns: [
          { label: 'Role', render: link },
          { label: 'Start', class: 'nowrap', render: (e) => fmtShort(e.startDateTime, ctx.tz) },
          { label: 'End', class: 'nowrap', render: (e) => (e.endDateTime ? endText(e.endDateTime, ctx.tz) : badge('No end date', 'warn')) },
        ],
        rows: ctx.select.eligibilitiesForPrincipal(userId),
        empty: 'No eligible roles.',
      })));
}
