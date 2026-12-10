// Enterprise applications (servicePrincipal) with their delegated permission grants (oAuth2PermissionGrant).
import { h, mount, icon } from '../../ui/dom.js';
import { table, badge, kv, tabs, pageHead, confirmDialog, button, flagButton } from '../../ui/components.js';
import { signInTable, signInDetail } from './signIns.js';
import { appPermissionsCard } from './appRegistrations.js';

// Delegated scopes that expose data or allow acting as the user. Used only to flag risk in the UI.
const HIGH_IMPACT = /^(Mail\.(Read|ReadWrite|Send)|Mail\.Read\.Shared|MailboxSettings\.ReadWrite|Files\.(Read|ReadWrite)\.All|Sites\..*\.All|Contacts\.(Read|ReadWrite)|Calendars\.ReadWrite|Directory\..*|User\.ReadWrite\.All|Notes\..*\.All)$/;
const scopeChip = (scope) =>
  h('span', { class: ['scope', HIGH_IMPACT.test(scope) ? 'scope-high' : scope === 'offline_access' ? 'scope-mid' : ''], title: HIGH_IMPACT.test(scope) ? 'High-impact permission' : scope === 'offline_access' ? 'Long-lived access (refresh tokens)' : undefined }, scope);

const isExternal = (ctx, sp) => sp.appOwnerOrganizationId && sp.appOwnerOrganizationId !== ctx.select.org().tenantId;
const publisherBadge = (sp) => (sp.verifiedPublisher ? badge(`✓ ${sp.verifiedPublisher.displayName}`, 'ok') : badge('Unverified publisher', 'warn'));

export function renderEnterpriseApps(el, ctx, rest) {
  const [spId, tab = 'overview', subId] = rest;
  if (spId) return renderApp(el, ctx, spId, tab, subId);
  const grants = ctx.select.grants();
  const rows = ctx.select.servicePrincipals().sort((a, b) => a.displayName.localeCompare(b.displayName));
  mount(el,
    pageHead({ crumbs: [{ label: 'Identity console' }], title: 'Enterprise applications' }),
    h('div', { class: 'card' },
      table({
        columns: [
          { label: 'Name', render: (sp) => h('a', { href: `#/identity/apps/${sp.id}` }, sp.displayName) },
          { label: 'Application ID', class: 'mono nowrap', render: (sp) => sp.appId },
          { label: 'Publisher', render: (sp) => h('span', { class: 'row', style: { gap: '6px' } }, sp.publisherName ?? '—', publisherBadge(sp)) },
          { label: 'Owner', render: (sp) => (isExternal(ctx, sp) ? badge('External tenant', 'info') : 'This organization') },
          { label: 'Consented by', class: 'num', render: (sp) => describeConsent(grants.filter((g) => g.clientId === sp.id)) },
          { label: 'Sign-in', render: (sp) => (sp.accountEnabled ? badge('Enabled', 'ok') : badge('Disabled', 'bad')) },
        ],
        rows,
        empty: 'No enterprise applications.',
        rowTest: (sp) => `app-row-${slug(sp.displayName)}`,
        onRowClick: (sp) => ctx.nav(`#/identity/apps/${sp.id}`),
      })));
}

export const slug = (s) => s.replace(/\W+/g, '-').replace(/^-|-$/g, '').toLowerCase();

function describeConsent(grants) {
  if (grants.some((g) => g.consentType === 'AllPrincipals')) return badge('All users (admin)', 'bad');
  const n = new Set(grants.map((g) => g.principalId)).size;
  return n ? `${n} user${n === 1 ? '' : 's'}` : '—';
}

function renderApp(el, ctx, spId, tab, subId) {
  const sp = ctx.select.servicePrincipal(spId);
  if (!sp) return mount(el, pageHead({ crumbs: [{ label: 'Identity console' }, { label: 'Enterprise applications', href: '#/identity/apps' }], title: 'Application not found' }), h('div', { class: 'empty' }, 'This application no longer exists in the tenant (it may have been deleted).'));
  ctx.view('servicePrincipal', sp.id);
  const ro = ctx.readOnly;
  const base = `#/identity/apps/${sp.id}`;
  const grants = ctx.select.grantsFor(sp.id);
  const consentedUsers = [...new Set(grants.filter((g) => g.principalId).map((g) => g.principalId))].map((id) => ctx.select.user(id)).filter(Boolean);
  const signIns = ctx.select.signIns().filter((s) => s.appId === sp.appId);
  const org = ctx.select.org();

  const toggle = h('label', { class: 'switch' },
    h('input', {
      type: 'checkbox', role: 'switch', checked: sp.accountEnabled, disabled: ro, dataset: { test: 'toggle-app-enabled' }, 'aria-label': 'Enabled for users to sign in',
      onchange: async (e) => {
        const enabled = e.target.checked;
        e.target.checked = !enabled;
        const ok = await confirmDialog({
          title: enabled ? `Enable ${sp.displayName}?` : `Disable ${sp.displayName}?`,
          message: enabled
            ? 'Users will be able to sign in to this application again, and it can obtain new tokens using the existing consent grants.'
            : 'No user can sign in to this application and it cannot obtain new tokens. Existing consent grants are kept until you revoke them.',
          confirmLabel: enabled ? 'Enable' : 'Disable', danger: !enabled, test: 'confirm-app-enabled',
        });
        if (ok) ctx.act('servicePrincipal.setAccountEnabled', { servicePrincipalId: sp.id, enabled }, enabled ? 'Application enabled' : 'Application disabled');
      },
    }),
    h('span', null, 'Enabled for users to sign in'));

  const grantAdminConsent = async () => {
    const scopes = [...new Set([...(sp.requestedScopes ?? []), ...grants.flatMap((g) => g.scope.split(' '))])];
    const ok = await confirmDialog({
      title: `Grant admin consent for ${org.displayName}?`,
      message: h('div', { class: 'stack' },
        h('p', { style: { margin: 0 } }, `${sp.displayName} will be granted these delegated permissions on behalf of every user in the organization:`),
        h('div', { class: 'scopes' }, scopes.map(scopeChip)),
        sp.verifiedPublisher ? null : h('div', { class: 'callout callout-warn' }, 'The publisher of this application is not verified.')),
      confirmLabel: 'Grant admin consent', danger: true, test: 'confirm-admin-consent',
    });
    if (ok) ctx.act('servicePrincipal.grantAdminConsent', { servicePrincipalId: sp.id }, 'Admin consent granted');
  };

  const deleteApp = async () => {
    const ok = await confirmDialog({
      title: `Delete ${sp.displayName}?`,
      message: 'The enterprise application and all its consent grants will be removed from this tenant. Its sign-in and audit history remain in the logs.',
      confirmLabel: 'Delete application', danger: true, test: 'confirm-delete-app',
    });
    if (ok && ctx.act('servicePrincipal.delete', { servicePrincipalId: sp.id }, 'Application deleted')) ctx.nav('#/identity/apps');
  };

  const revoke = async (g) => {
    const who = g.consentType === 'AllPrincipals' ? 'all users' : ctx.select.nameOf(g.principalId);
    const ok = await confirmDialog({
      title: 'Revoke permission grant?',
      message: `Remove the delegated permissions (${g.scope}) that ${sp.displayName} holds for ${who}. The app can no longer use them to obtain tokens for ${who}.`,
      confirmLabel: 'Revoke', danger: true, test: 'confirm-revoke-grant',
    });
    if (ok) ctx.act('oauth2Grant.delete', { grantId: g.id, clientId: g.clientId, principalId: g.principalId }, 'Permission grant revoked');
  };

  let body;
  if (tab === 'permissions') {
    ctx.view('appPermissions', sp.id);
    const reg = ctx.select.applications().find((a) => a.appId === sp.appId);
    const delegated = h('div', { class: 'card' },
      h('div', { class: 'card-head' }, h('h3', null, 'Delegated permission grants'), h('span', { class: 'muted small' }, 'Permissions this app can use on behalf of signed-in users')),
      table({
        columns: [
          { label: 'Type', render: (g) => (g.consentType === 'AllPrincipals' ? badge('Admin consent', 'bad') : badge('User consent', 'info')) },
          { label: 'Granted for', render: (g) => (g.consentType === 'AllPrincipals' ? 'All users' : h('a', { href: `#/identity/users/${g.principalId}` }, ctx.select.nameOf(g.principalId))) },
          { label: 'Resource', render: (g) => ctx.select.nameOf(g.resourceId) },
          { label: 'Permissions', render: (g) => h('div', { class: 'scopes' }, g.scope.split(' ').map(scopeChip)) },
          { label: '', render: (g) => flagButton(ctx, 'grant', g.id, `Permission grant: ${sp.displayName} for ${g.consentType === 'AllPrincipals' ? 'all users' : ctx.select.nameOf(g.principalId)}`) },
          { label: '', class: 'num', render: (g) => button('Revoke', { kind: 'danger', size: 'sm', disabled: ro, test: `revoke-grant-${slug(ctx.select.nameOf(g.principalId ?? 'all'))}`, onClick: () => revoke(g) }) },
        ],
        rows: grants,
        empty: 'No delegated permission grants.',
      }));
    const appOnly = ctx.select.appRoleAssignmentsFor(sp.id).length || reg;
    body = h('div', { class: 'stack' },
      appOnly ? appPermissionsCard(ctx, sp, { removable: true }) : null,
      delegated,
      reg ? h('p', { class: 'muted small', style: { margin: 0 } }, 'Credentials and owners for this app: ', h('a', { href: `#/identity/appreg/${reg.id}/credentials` }, `App registration: ${reg.displayName}`)) : null);
  } else if (tab === 'users') {
    body = h('div', { class: 'card' },
      table({
        columns: [
          { label: 'User', render: (u) => h('a', { href: `#/identity/users/${u.id}` }, u.displayName) },
          { label: 'User principal name', render: (u) => u.userPrincipalName },
          { label: 'Department', render: (u) => u.department ?? '—' },
        ],
        rows: consentedUsers,
        empty: grants.some((g) => g.consentType === 'AllPrincipals') ? 'Consented for all users by an administrator.' : 'No users have consented to this application.',
        onRowClick: (u) => ctx.nav(`#/identity/users/${u.id}`),
      }));
  } else if (tab === 'signins') {
    const sel = subId ? ctx.select.signIn(subId) : null;
    if (sel) ctx.view('signIn', sel.id);
    body = h('div', { class: ['split', sel && 'split-open'] },
      h('div', { class: 'card split-main', dataset: { scroll: 'app-si' } }, signInTable(ctx, signIns, subId, (s) => `${base}/signins/${s.id}`)),
      sel ? signInDetail(ctx, sel, `${base}/signins`) : null);
  } else {
    body = h('div', { class: 'stack' },
      !sp.verifiedPublisher && isExternal(ctx, sp)
        ? h('div', { class: 'callout callout-warn' }, icon('alert'), ' Unverified publisher, registered in an external tenant.')
        : null,
      h('div', { class: 'card card-pad' },
        kv([
          ['Name', sp.displayName],
          ['Application ID', h('span', { class: 'mono' }, sp.appId)],
          ['Object ID', h('span', { class: 'mono' }, sp.id)],
          ['Publisher', sp.publisherName ?? '—'],
          ['Verified publisher', sp.verifiedPublisher ? sp.verifiedPublisher.displayName : badge('Not verified', 'warn')],
          ['Owner tenant ID', h('span', { class: 'mono' }, sp.appOwnerOrganizationId ?? '—')],
          ['Owner', isExternal(ctx, sp) ? 'External tenant' : org.displayName],
          ['Sign-in audience', sp.signInAudience ?? '—'],
          ['Homepage URL', sp.homepage ? h('span', { class: 'mono' }, sp.homepage) : '—'],
          ['Reply URLs', sp.replyUrls?.length ? h('div', { class: 'stack', style: { gap: '2px' } }, sp.replyUrls.map((u) => h('span', { class: 'mono' }, u))) : '—'],
          ['Assignment required', sp.appRoleAssignmentRequired ? 'Yes' : 'No'],
          ['Requested permissions', sp.requestedScopes?.length ? h('div', { class: 'scopes' }, sp.requestedScopes.map(scopeChip)) : '—'],
        ])));
  }

  mount(el,
    pageHead({ crumbs: [{ label: 'Identity console' }, { label: 'Enterprise applications', href: '#/identity/apps' }], title: sp.displayName }),
    h('div', { class: 'card user-head' },
      h('span', { class: 'app-tile', 'aria-hidden': 'true' }, sp.displayName.split(/\s+/).slice(0, 2).map((w) => w[0]).join('').toUpperCase()),
      h('div', { class: 'user-head-main' },
        h('div', { class: 'row' }, h('strong', { class: 'user-name' }, sp.displayName), sp.accountEnabled ? badge('Enabled', 'ok') : badge('Disabled', 'bad')),
        h('div', { class: 'row', style: { gap: '6px' } }, h('span', { class: 'muted' }, sp.publisherName ?? 'Unknown publisher'), publisherBadge(sp))),
      h('div', { class: 'user-actions' },
        flagButton(ctx, 'servicePrincipal', sp.id, `Enterprise app: ${sp.displayName} (${sp.publisherName ?? 'unknown publisher'})`),
        toggle,
        button(`Grant admin consent`, { disabled: ro, onClick: grantAdminConsent, test: 'grant-admin-consent' }),
        button('Delete', { kind: 'danger', disabled: ro, onClick: deleteApp, test: 'delete-app' }))),
    tabs([
      { id: 'overview', label: 'Overview', href: `${base}/overview` },
      { id: 'permissions', label: 'Permissions', href: `${base}/permissions`, count: grants.length },
      { id: 'users', label: 'Users', href: `${base}/users`, count: consentedUsers.length },
      { id: 'signins', label: 'Sign-in logs', href: `${base}/signins`, count: signIns.length },
    ], tab),
    body);
}
