import { h, mount, icon } from '../../ui/dom.js';
import { table, badge, kv, tabs, pageHead, avatar, modal, confirmDialog, button, flagButton } from '../../ui/components.js';
import { fmtDateTime, fmtDate, daysBetween, fmtTime, methodLabel, methodDetail, methodType, tapValidity } from '../../ui/format.js';
import { signInTable, signInDetail, riskBadge } from './signIns.js';
import { deviceTable } from './devices.js';
import { userRoles } from './roles.js';
import { riskStateBadge } from './protection.js';
import { colorFor } from './users.js';

export function renderUserDetail(el, ctx, rest) {
  const [userId, tab = 'overview', subId] = rest;
  const u = ctx.select.user(userId);
  if (!u) {
    mount(el, h('div', { class: 'empty' }, 'User not found.'));
    return;
  }
  ctx.view('user', u.id);
  const base = `#/identity/users/${u.id}`;
  const ro = ctx.readOnly;
  const groups = ctx.select.groupsForUser(u.id);
  const signIns = ctx.select.signInsForUser(u.id);
  const devices = ctx.select.devicesForUser(u.id);
  const risky = ctx.select.riskyUser(u.id);

  const enabledToggle = h('label', { class: 'switch', title: ro ? 'Read-only' : undefined },
    h('input', {
      type: 'checkbox', role: 'switch', checked: u.accountEnabled, disabled: ro, dataset: { test: 'toggle-enabled' },
      'aria-label': 'Account enabled',
      onchange: async (e) => {
        const enabled = e.target.checked;
        e.target.checked = !enabled; // revert until confirmed
        const ok = await confirmDialog({
          title: enabled ? `Enable ${u.displayName}?` : `Disable ${u.displayName}?`,
          message: enabled
            ? 'The user will be able to sign in again. Existing sessions are not affected by this change.'
            : 'The user will be blocked from signing in. Existing access tokens remain valid until they expire unless sessions are revoked.',
          confirmLabel: enabled ? 'Enable account' : 'Disable account',
          danger: !enabled,
          test: 'confirm-enable',
        });
        if (ok) ctx.act('user.setAccountEnabled', { userId: u.id, enabled }, enabled ? 'Account enabled' : 'Account disabled');
      },
    }),
    h('span', null, 'Account enabled'));

  const resetPassword = () => {
    const force = h('input', { type: 'checkbox', checked: true, dataset: { test: 'force-change' } });
    modal({
      title: `Reset password: ${u.displayName}`,
      test: 'reset-password',
      body: h('div', { class: 'stack' },
        h('p', { style: { margin: 0 } }, 'A temporary password will be generated and delivered to the user through the service desk\'s verified call-back process.'),
        h('label', { class: 'check' }, force, 'Require this user to change their password when they next sign in')),
      actions: [
        { label: 'Cancel' },
        { label: 'Reset password', kind: 'primary', test: 'confirm', onClick: () => ctx.act('user.resetPassword', { userId: u.id, forceChangePasswordNextSignIn: force.checked }, 'Password reset') },
      ],
    });
  };

  const revoke = async () => {
    const ok = await confirmDialog({
      title: `Revoke sessions: ${u.displayName}?`,
      message: 'All refresh tokens and browser session cookies issued to this user are invalidated. The user (and anyone holding their tokens) must sign in again.',
      confirmLabel: 'Revoke sessions',
      danger: true,
      test: 'confirm-revoke',
    });
    if (ok) ctx.act('user.revokeSessions', { userId: u.id }, 'Sessions revoked');
  };

  let body;
  if (tab === 'methods') {
    ctx.view('authMethods', u.id);
    body = h('div', { class: 'card' },
      h('div', { class: 'card-head' }, h('h3', null, 'Authentication methods'), h('span', { class: 'muted small' }, 'Usable methods registered for this user')),
      table({
        columns: [
          { label: 'Method', render: (m) => methodLabel(m) },
          { label: 'Detail', render: (m) => methodDetail(m) || '—' },
          { label: 'App version', render: (m) => m.phoneAppVersion ?? '—' },
          {
            label: 'Status', render: (m) => {
              if (methodType(m) !== 'temporaryAccessPassAuthenticationMethod') return '—';
              const v = tapValidity(m, ctx.now());
              return v.state === 'active' ? badge(`Active until ${fmtTime(v.until, ctx.tz)}`, 'warn') : v.state === 'expired' ? badge('Expired', '') : badge('Not yet valid', '');
            },
          },
          { label: 'Added', class: 'nowrap', render: (m) => (m.createdDateTime ? fmtDateTime(m.createdDateTime, ctx.tz) : '—') },
          { label: '', render: (m) => flagButton(ctx, 'authMethod', m.id, `Authentication method: ${methodLabel(m)} ${methodDetail(m) ? `"${methodDetail(m)}" ` : ''}(${u.displayName})`) },
          {
            label: '', class: 'num',
            render: (m) => methodType(m) === 'passwordAuthenticationMethod'
              ? h('span', { class: 'muted small' }, 'Use "Reset password"')
              : button('Delete', {
                kind: 'danger', size: 'sm', disabled: ro, test: `delete-method-${(methodDetail(m) || m.id).replace(/\W+/g, '-').toLowerCase()}`,
                onClick: async () => {
                  const ok = await confirmDialog({
                    title: 'Delete authentication method?',
                    message: `Delete ${methodLabel(m)} "${methodDetail(m)}" from ${u.displayName}? The device will no longer be able to satisfy MFA for this account.`,
                    confirmLabel: 'Delete', danger: true, test: 'confirm-delete-method',
                  });
                  if (ok) ctx.act('authMethod.delete', { userId: u.id, methodId: m.id }, 'Authentication method deleted');
                },
              }),
          },
        ],
        rows: u.authenticationMethods,
        empty: 'No methods registered.',
      }));
  } else if (tab === 'roles') {
    body = userRoles(ctx, u.id);
  } else if (tab === 'devices') {
    body = h('div', { class: 'card' }, deviceTable(ctx, devices, { showOwner: false }));
  } else if (tab === 'groups') {
    body = h('div', { class: 'card' },
      table({
        columns: [
          { label: 'Group', render: (g) => h('a', { href: `#/identity/groups/${g.id}` }, g.displayName) },
          { label: 'Description', render: (g) => g.description ?? '—' },
        ],
        rows: groups,
        empty: 'Not a member of any group.',
        onRowClick: (g) => ctx.nav(`#/identity/groups/${g.id}`),
      }));
  } else if (tab === 'signins') {
    const sel = subId ? ctx.select.signIn(subId) : null;
    if (sel) ctx.view('signIn', sel.id);
    body = h('div', { class: ['split', sel && 'split-open'] },
      h('div', { class: 'card split-main', dataset: { scroll: 'user-si' } }, signInTable(ctx, signIns, subId, (s) => `${base}/signins/${s.id}`, { showUser: false })),
      sel ? signInDetail(ctx, sel, `${base}/signins`) : null);
  } else {
    const manager = u.manager ? ctx.select.user(u.manager) : null;
    const activity = ctx.select.signInActivity(u.id);
    body = h('div', { class: 'card card-pad' },
      kv([
        ['User principal name', u.userPrincipalName],
        ['Object ID', h('span', { class: 'mono' }, u.id)],
        ['User type', u.userType],
        ['Job title', u.jobTitle],
        ['Department', u.department],
        ['Office location', u.officeLocation],
        ['Manager', manager ? h('a', { href: `#/identity/users/${manager.id}` }, manager.displayName) : '—'],
        ['Mobile phone', u.mobilePhone],
        ['Account enabled', u.accountEnabled ? badge('Yes', 'ok') : badge('No', 'bad')],
        u.employeeType ? ['Employee type', u.employeeType] : null,
        u.employeeHireDate ? ['Hire date', fmtDate(u.employeeHireDate, ctx.tz)] : null,
        u.employeeLeaveDateTime ? ['Leave date', h('span', { class: 'row', style: { gap: '6px' } }, fmtDate(u.employeeLeaveDateTime, ctx.tz), (() => {
          const d = daysBetween(u.employeeLeaveDateTime, ctx.now());
          return d >= 0 ? badge(`left ${d} days ago`, u.accountEnabled ? 'bad' : '') : badge(`leaving in ${-d} days`, 'info');
        })())] : null,
        ['Last successful sign-in', fmtDateTime(activity.lastSuccessfulSignInDateTime, ctx.tz)],
        ['Last interactive sign-in', fmtDateTime(activity.lastSignInDateTime, ctx.tz)],
        ['Last non-interactive sign-in', fmtDateTime(activity.lastNonInteractiveSignInDateTime, ctx.tz)],
        ['Created', fmtDateTime(u.createdDateTime, ctx.tz)],
        ['Last password change', fmtDateTime(u.lastPasswordChangeDateTime, ctx.tz)],
        ['Force password change at next sign-in', u.passwordProfile ? (u.passwordProfile.forceChangePasswordNextSignIn ? 'Yes' : 'No') : '—'],
        ['Sign-in sessions valid from', fmtDateTime(u.signInSessionsValidFromDateTime, ctx.tz)],
        ['User risk', risky ? h('span', { class: 'row', style: { gap: '6px' } }, riskBadge(risky.riskLevel), riskStateBadge(risky.riskState), h('a', { href: `#/identity/risky/${u.id}` }, 'Details')) : 'No risk record'],
      ]));
  }

  mount(el,
    pageHead({
      crumbs: [{ label: 'Identity console' }, { label: 'Users', href: '#/identity/users' }],
      title: u.displayName,
    }),
    h('div', { class: 'card user-head' },
      avatar({ displayName: u.displayName, color: colorFor(u.id) }, 'lg'),
      h('div', { class: 'user-head-main' },
        h('div', { class: 'row' }, h('strong', { class: 'user-name' }, u.displayName), u.accountEnabled ? badge('Enabled', 'ok') : badge('Disabled', 'bad')),
        h('div', { class: 'muted' }, u.userPrincipalName),
        h('div', { class: 'muted small' }, [u.jobTitle, u.department].filter(Boolean).join(' · ') || 'Non-personal account')),
      h('div', { class: 'user-actions' },
        flagButton(ctx, 'user', u.id, `User: ${u.displayName}`),
        enabledToggle,
        button('Reset password', { disabled: ro, onClick: resetPassword, test: 'reset-password' }),
        button('Revoke sessions', { kind: 'danger', disabled: ro, onClick: revoke, test: 'revoke-sessions' }))),
    tabs([
      { id: 'overview', label: 'Overview', href: `${base}/overview` },
      { id: 'methods', label: 'Authentication methods', href: `${base}/methods`, count: u.authenticationMethods.length },
      { id: 'groups', label: 'Groups', href: `${base}/groups`, count: groups.length },
      { id: 'signins', label: 'Sign-in logs', href: `${base}/signins`, count: signIns.length },
      { id: 'devices', label: 'Devices', href: `${base}/devices`, count: devices.length },
      { id: 'roles', label: 'Roles', href: `${base}/roles`, count: ctx.select.assignmentsForPrincipal(u.id).length + ctx.select.eligibilitiesForPrincipal(u.id).length },
    ], tab),
    body);
}
