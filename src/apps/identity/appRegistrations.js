// App registrations (microsoft.graph.application): owners, credentials (certificates and client
// secrets) and the application permissions (appRoleAssignment) granted to the app's service principal.
import { h, mount } from '../../ui/dom.js';
import { table, badge, kv, tabs, pageHead, confirmDialog, button, flagButton } from '../../ui/components.js';
import { fmtDateTime } from '../../ui/format.js';
import { slug } from './enterpriseApps.js';

const expiry = (iso, now) => {
  if (!iso) return badge('Never expires', 'warn');
  const days = Math.round((Date.parse(iso) - Date.parse(now)) / 86400e3);
  return days < 0 ? badge('Expired', 'bad') : days > 365 ? badge(`${Math.round(days / 365 * 10) / 10} years`, 'warn') : badge(`${days} days`, days < 30 ? 'warn' : '');
};
const credentialsOf = (app) => [...app.keyCredentials, ...app.passwordCredentials];
/** Long identifiers (key IDs, thumbprints) wrap instead of widening the table. */
const longId = (v) => h('span', { class: 'mono small', style: { wordBreak: 'break-all' } }, v ?? '—');
/** Start and end of a credential's validity, with how long it has left. */
const validity = (c, ctx, now) => h('div', { class: 'small' },
  h('div', null, fmtDateTime(c.startDateTime, ctx.tz)),
  h('div', null, '→ ', c.endDateTime ? fmtDateTime(c.endDateTime, ctx.tz) : 'no end date'),
  h('div', { style: { marginTop: '3px' } }, expiry(c.endDateTime, now)));

export function renderAppRegistrations(el, ctx, rest) {
  const [appId, tab = 'overview'] = rest;
  if (appId) return renderApp(el, ctx, appId, tab);
  const rows = ctx.select.applications().sort((a, b) => a.displayName.localeCompare(b.displayName));
  mount(el,
    pageHead({ crumbs: [{ label: 'Identity console' }], title: 'App registrations' }),
    h('p', { class: 'muted small', style: { margin: '0 0 12px' } }, 'Applications registered in this organization: who owns them, how they authenticate (certificates and client secrets), and what they are allowed to do without a signed-in user.'),
    h('div', { class: 'card' },
      table({
        columns: [
          { label: 'Name', render: (a) => h('a', { href: `#/identity/appreg/${a.id}` }, a.displayName) },
          { label: 'Application (client) ID', class: 'mono nowrap', render: (a) => a.appId },
          { label: 'Owners', render: (a) => a.owners.map((id) => ctx.select.nameOf(id)).join(', ') || '—' },
          { label: 'Certificates', class: 'num', render: (a) => String(a.keyCredentials.length) },
          { label: 'Client secrets', class: 'num', render: (a) => String(a.passwordCredentials.length) },
          { label: 'Next expiry', render: (a) => {
            const ends = credentialsOf(a).map((c) => c.endDateTime).filter(Boolean).sort();
            return credentialsOf(a).length ? expiry(ends[0] ?? null, ctx.now()) : '—';
          } },
        ],
        rows,
        empty: 'No app registrations.',
        rowTest: (a) => `appreg-row-${slug(a.displayName)}`,
        onRowClick: (a) => ctx.nav(`#/identity/appreg/${a.id}`),
      })));
}

function renderApp(el, ctx, appId, tab) {
  const app = ctx.select.application(appId);
  if (!app) return mount(el, h('div', { class: 'empty' }, 'App registration not found.'));
  ctx.view('application', app.id);
  const ro = ctx.readOnly;
  const base = `#/identity/appreg/${app.id}`;
  const sp = ctx.select.servicePrincipals().find((x) => x.appId === app.appId);
  const now = ctx.now();

  const removeOwner = async (userId) => {
    const name = ctx.select.nameOf(userId);
    if (await confirmDialog({
      title: `Remove ${name} as an owner of ${app.displayName}?`,
      message: 'Owners can change the app, including adding new certificates and client secrets. The change is logged.',
      confirmLabel: 'Remove owner', danger: true, test: 'confirm-remove-owner',
    })) ctx.act('application.removeOwner', { applicationId: app.id, userId }, 'Owner removed');
  };
  const removeCredential = async (cred, kind) => {
    const what = kind === 'secret' ? 'client secret' : 'certificate';
    if (await confirmDialog({
      title: `Remove the ${what} "${cred.displayName ?? cred.keyId}"?`,
      message: `Anything authenticating as ${app.displayName} with this ${what} stops working immediately. This can't be undone; a replacement has to be created and deployed.`,
      confirmLabel: `Remove ${what}`, danger: true, test: `confirm-remove-${kind}`,
    })) ctx.act(kind === 'secret' ? 'application.removePassword' : 'application.removeKey', { applicationId: app.id, keyId: cred.keyId }, `${kind === 'secret' ? 'Client secret' : 'Certificate'} removed`);
  };
  const credFlag = (cred, kind) => flagButton(ctx, 'credential', `${app.id}:${cred.keyId}`, `${kind === 'secret' ? 'Client secret' : 'Certificate'} "${cred.displayName ?? cred.keyId}" on ${app.displayName}`);

  let body;
  if (tab === 'credentials') {
    ctx.view('appCredentials', app.id);
    body = h('div', { class: 'stack' },
      h('div', { class: 'card' },
        h('div', { class: 'card-head' }, h('h3', null, `Certificates (${app.keyCredentials.length})`), h('span', { class: 'muted small' }, 'Public keys the app proves possession of: the stronger option')),
        table({
          columns: [
            { label: 'Description', render: (c) => c.displayName ?? '—' },
            { label: 'Thumbprint', render: (c) => longId(c.customKeyIdentifier) },
            { label: 'Valid', render: (c) => validity(c, ctx, now) },
            { label: 'Certificate ID', render: (c) => longId(c.keyId) },
            { label: '', render: (c) => credFlag(c, 'cert') },
            { label: '', class: 'num', render: (c) => button('Remove', { kind: 'danger', size: 'sm', disabled: ro, test: `remove-cert-${slug(c.displayName ?? c.keyId)}`, onClick: () => removeCredential(c, 'cert') }) },
          ],
          rows: app.keyCredentials,
          empty: 'No certificates.',
        })),
      h('div', { class: 'card' },
        h('div', { class: 'card-head' }, h('h3', null, `Client secrets (${app.passwordCredentials.length})`), h('span', { class: 'muted small' }, 'Shared secrets: anyone holding the value can authenticate as the app')),
        table({
          columns: [
            { label: 'Description', render: (c) => c.displayName ?? '—' },
            { label: 'Value', class: 'mono', render: (c) => `${c.hint ?? ''}${'*'.repeat(12)}` },
            { label: 'Valid', render: (c) => validity(c, ctx, now) },
            { label: 'Secret ID', render: (c) => longId(c.keyId) },
            { label: '', render: (c) => credFlag(c, 'secret') },
            { label: '', class: 'num', render: (c) => button('Remove', { kind: 'danger', size: 'sm', disabled: ro, test: `remove-secret-${slug(c.displayName ?? c.keyId)}`, onClick: () => removeCredential(c, 'secret') }) },
          ],
          rows: app.passwordCredentials,
          empty: 'No client secrets.',
        })),
      h('p', { class: 'muted small', style: { margin: 0 } }, 'A secret\'s value is only shown once, when it is created. Service principal sign-ins record the ID of the credential they used (Secret ID / Certificate ID).'));
  } else if (tab === 'permissions') {
    body = sp
      ? appPermissionsCard(ctx, sp, { removable: true })
      : h('div', { class: 'empty' }, 'This app has no service principal in the tenant, so no permissions are granted.');
  } else {
    body = h('div', { class: 'stack' },
      h('div', { class: 'card card-pad' },
        kv([
          ['Application (client) ID', h('span', { class: 'mono' }, app.appId)],
          ['Object ID', h('span', { class: 'mono' }, app.id)],
          ['Created', fmtDateTime(app.createdDateTime, ctx.tz)],
          ['Description', app.description ?? '—'],
          ['Enterprise application', sp ? h('a', { href: `#/identity/apps/${sp.id}` }, sp.displayName) : 'None'],
          ['Credentials', `${app.keyCredentials.length} certificate(s), ${app.passwordCredentials.length} client secret(s)`],
        ])),
      h('div', { class: 'card' },
        h('div', { class: 'card-head' }, h('h3', null, 'Owners'), h('span', { class: 'muted small' }, 'Owners can manage the app, including its credentials')),
        table({
          columns: [
            { label: 'Name', render: (id) => h('a', { href: `#/identity/users/${id}` }, ctx.select.nameOf(id)) },
            { label: 'User principal name', render: (id) => ctx.select.user(id)?.userPrincipalName ?? '—' },
            { label: 'Job title', render: (id) => ctx.select.user(id)?.jobTitle ?? '—' },
            { label: '', class: 'num', render: (id) => button('Remove', { kind: 'danger', size: 'sm', disabled: ro, test: `remove-owner-${(ctx.select.user(id)?.userPrincipalName ?? id).split('@')[0]}`, onClick: () => removeOwner(id) }) },
          ],
          rows: app.owners,
          empty: 'No owners.',
        })));
  }

  mount(el,
    pageHead({
      crumbs: [{ label: 'Identity console' }, { label: 'App registrations', href: '#/identity/appreg' }],
      title: app.displayName,
      actions: [flagButton(ctx, 'application', app.id, `App registration: ${app.displayName}`)],
    }),
    tabs([
      { id: 'overview', label: 'Overview', href: `${base}/overview` },
      { id: 'credentials', label: 'Certificates & secrets', href: `${base}/credentials`, count: credentialsOf(app).length },
      { id: 'permissions', label: 'API permissions', href: `${base}/permissions`, count: sp ? ctx.select.appRoleAssignmentsFor(sp.id).length : 0 },
    ], tab),
    body);
}

/** Application permissions (app roles) granted to a service principal: usable with no signed-in user. */
export function appPermissionsCard(ctx, sp, { removable = false } = {}) {
  const ro = ctx.readOnly;
  const rows = ctx.select.appRoleAssignmentsFor(sp.id);
  const roleOf = (a) => ctx.select.appRole(a.resourceId, a.appRoleId);
  const remove = async (a) => {
    const role = roleOf(a);
    if (await confirmDialog({
      title: `Remove ${role?.value ?? 'this permission'} from ${sp.displayName}?`,
      message: `${sp.displayName} loses this application permission immediately; anything that relies on it stops working. The change is logged.`,
      confirmLabel: 'Remove permission', danger: true, test: 'confirm-remove-approle',
    })) ctx.act('servicePrincipal.removeAppRoleAssignment', { assignmentId: a.id }, 'Application permission removed');
  };
  return h('div', { class: 'card' },
    h('div', { class: 'card-head' }, h('h3', null, 'Application permissions'), h('span', { class: 'muted small' }, 'What the app can do on its own, without a signed-in user (admin consent)')),
    table({
      columns: [
        { label: 'API', render: (a) => ctx.select.nameOf(a.resourceId) },
        { label: 'Permission', render: (a) => h('span', { class: 'scope scope-high' }, roleOf(a)?.value ?? a.appRoleId) },
        { label: 'Description', render: (a) => h('span', { class: 'small' }, roleOf(a)?.displayName ?? '—') },
        { label: 'Type', render: () => badge('Application', 'warn') },
        { label: 'Granted', class: 'nowrap', render: (a) => fmtDateTime(a.createdDateTime, ctx.tz) },
        { label: '', render: (a) => flagButton(ctx, 'appRoleAssignment', a.id, `Application permission: ${roleOf(a)?.value ?? a.appRoleId} for ${sp.displayName}`) },
        removable ? { label: '', class: 'num', render: (a) => button('Remove', { kind: 'danger', size: 'sm', disabled: ro, test: `remove-approle-${slug(roleOf(a)?.value ?? a.appRoleId)}`, onClick: () => remove(a) }) } : null,
      ].filter(Boolean),
      rows,
      empty: 'No application permissions.',
    }));
}
