// Scenario 2: OAuth consent phishing
//
// Everything here is fictional: company, people, tenants, apps and IP addresses (RFC 5737
// documentation ranges only; domains use the reserved .example TLD). Identity records follow
// Microsoft Graph resource shapes: user, group, servicePrincipal, oAuth2PermissionGrant,
// authorizationPolicy, signIn and directoryAudit.
//
// The default export must be plain data. Helper code below only builds it. See docs/SCENARIO_AUTHORING.md.

import { baselineRoles } from './lib/directory-roles.js';

function gid(label) {
  let out = '';
  for (let round = 0; out.length < 32; round++) {
    let h = 0x811c9dc5 ^ round;
    for (const ch of `${label}#${round}`) {
      h ^= ch.charCodeAt(0);
      h = Math.imul(h, 0x01000193) >>> 0;
    }
    out += h.toString(16).padStart(8, '0');
  }
  return `${out.slice(0, 8)}-${out.slice(8, 12)}-4${out.slice(13, 16)}-a${out.slice(17, 20)}-${out.slice(20, 32)}`;
}

const DOMAIN = 'kestrelridge.example';
const upn = (local) => `${local}@${DOMAIN}`;
const TENANT = gid('tenant:kestrel');

// ---------------------------------------------------------------------------------------------
// People and directory objects
const U = {
  tn: gid('user:tomas.novak'),
  gm: gid('user:grace.mensah'),
  oc: gid('user:owen.clarke'),
  nb: gid('user:nadia.brooks'),
  sr: gid('user:sam.reyes'),
  jl: gid('user:jordan.lee'),
  you: gid('user:ir.oncall'),
  dk: gid('user:dev.kapoor'),
  lf: gid('user:lena.fischer'),
  pn: gid('user:priya.nair'),
  bg: gid('user:emergency.access01'),
};

const people = [
  { id: 'jordan', userId: U.jl, displayName: 'Jordan Lee', title: 'Service Desk Analyst', color: '#2563eb', userPrincipalName: upn('jordan.lee') },
  { id: 'sam', userId: U.sr, displayName: 'Sam Reyes', title: 'Systems Engineer, IT Ops', color: '#0d9488', userPrincipalName: upn('sam.reyes') },
  { id: 'nadia', userId: U.nb, displayName: 'Nadia Brooks', title: 'VP Sales', color: '#c2410c', userPrincipalName: upn('nadia.brooks') },
  { id: 'priya', userId: U.pn, displayName: 'Priya Nair', title: 'Messaging Engineer (email security)', color: '#7c3aed', userPrincipalName: upn('priya.nair') },
  { id: 'tomas', userId: U.tn, displayName: 'Tomas Novak', title: 'Account Executive, Sales', color: '#0369a1', userPrincipalName: upn('tomas.novak') },
  { id: 'terraform', displayName: 'identity-infra pipeline', title: 'Service principal', color: '#475569', app: 'identity-infra-terraform (service principal)' },
];

function user(id, local, displayName, jobTitle, department, extra = {}) {
  return {
    id,
    userPrincipalName: upn(local),
    mail: upn(local),
    displayName,
    jobTitle,
    department,
    officeLocation: 'Columbus HQ',
    usageLocation: 'US',
    userType: 'Member',
    accountEnabled: true,
    createdDateTime: '2023-02-06T15:20:00Z',
    lastPasswordChangeDateTime: '2026-03-02T14:02:11Z',
    signInSessionsValidFromDateTime: '2026-03-02T14:02:11Z',
    authenticationMethods: [
      { id: gid(`am:${local}:pw`), '@odata.type': '#microsoft.graph.passwordAuthenticationMethod', createdDateTime: '2026-03-02T14:02:11Z' },
      {
        id: gid(`am:${local}:app`), '@odata.type': '#microsoft.graph.microsoftAuthenticatorAuthenticationMethod',
        displayName: 'iPhone 15', deviceTag: 'SoftwareTokenActivated', phoneAppVersion: '6.9.1', createdDateTime: '2025-01-14T13:10:00Z',
      },
    ],
    ...extra,
  };
}

const users = [
  user(U.tn, 'tomas.novak', 'Tomas Novak', 'Account Executive', 'Sales', { officeLocation: 'Dallas Branch', manager: U.nb }),
  user(U.gm, 'grace.mensah', 'Grace Mensah', 'Financial Analyst', 'Finance', { manager: U.dk }),
  user(U.oc, 'owen.clarke', 'Owen Clarke', 'Payroll Administrator', 'Finance', { manager: U.dk }),
  user(U.nb, 'nadia.brooks', 'Nadia Brooks', 'VP Sales', 'Sales', { officeLocation: 'Dallas Branch' }),
  user(U.sr, 'sam.reyes', 'Sam Reyes', 'Systems Engineer', 'IT Operations'),
  user(U.jl, 'jordan.lee', 'Jordan Lee', 'Service Desk Analyst', 'IT Operations'),
  user(U.you, 'ir.oncall', 'IR On-call (you)', 'Identity & Security Engineer', 'Information Security'),
  user(U.dk, 'dev.kapoor', 'Dev Kapoor', 'Finance Controller', 'Finance'),
  user(U.lf, 'lena.fischer', 'Lena Fischer', 'AP Clerk', 'Finance', { officeLocation: 'Dallas Branch' }),
  user(U.pn, 'priya.nair', 'Priya Nair', 'Messaging Engineer', 'Information Security'),
  user(U.bg, 'emergency.access01', 'Emergency Access 01', null, null, {
    officeLocation: null,
    authenticationMethods: [
      { id: gid('am:bg:pw'), '@odata.type': '#microsoft.graph.passwordAuthenticationMethod', createdDateTime: '2025-11-03T16:00:00Z' },
      { id: gid('am:bg:fido'), '@odata.type': '#microsoft.graph.fido2AuthenticationMethod', displayName: 'Security key (safe A)', model: 'FIDO2 key', createdDateTime: '2025-11-03T16:05:00Z' },
    ],
  }),
];

const G = { all: gid('group:all-staff'), sales: gid('group:sales'), fin: gid('group:finance'), itops: gid('group:it-operations'), excl: gid('group:ca-exclude-mfa') };
const group = (id, displayName, description, members, extra = {}) => ({ id, displayName, description, securityEnabled: true, mailEnabled: false, groupTypes: [], createdDateTime: '2022-01-10T12:00:00Z', members, ...extra });
const groups = [
  group(G.all, 'All Staff', 'All employees', [U.tn, U.gm, U.oc, U.nb, U.sr, U.jl, U.you, U.dk, U.lf, U.pn]),
  group(G.sales, 'Sales', 'Sales department', [U.tn, U.nb]),
  group(G.fin, 'Finance', 'Finance department', [U.gm, U.oc, U.dk, U.lf]),
  group(G.itops, 'IT Operations', 'IT Ops and service desk', [U.sr, U.jl, U.you]),
  group(G.excl, 'CA-Exclude-MFA', 'Excluded from CA001 (require MFA). Break-glass only. Managed in identity-infra.', [U.bg], { isManagedByCode: true }),
];

const CA = { mfaAll: gid('ca:001'), legacy: gid('ca:002') };
const policies = [
  {
    id: CA.mfaAll, displayName: 'CA001: Require MFA for all users', state: 'enabled',
    createdDateTime: '2023-03-01T15:00:00Z', modifiedDateTime: '2025-12-30T12:10:00Z',
    conditions: {
      users: { includeUsers: ['All'], excludeUsers: [], includeGroups: [], excludeGroups: [G.excl], includeRoles: [], excludeRoles: [] },
      applications: { includeApplications: ['All'], excludeApplications: [] },
      clientAppTypes: ['all'], locations: null, signInRiskLevels: [], userRiskLevels: [],
    },
    grantControls: { operator: 'OR', builtInControls: ['mfa'] },
  },
  {
    id: CA.legacy, displayName: 'CA002: Block legacy authentication', state: 'enabled',
    createdDateTime: '2023-03-01T15:05:00Z', modifiedDateTime: '2025-12-30T12:10:00Z',
    conditions: {
      users: { includeUsers: ['All'], excludeUsers: [], includeGroups: [], excludeGroups: [G.excl], includeRoles: [], excludeRoles: [] },
      applications: { includeApplications: ['All'], excludeApplications: [] },
      clientAppTypes: ['exchangeActiveSync', 'other'], locations: null, signInRiskLevels: [], userRiskLevels: [],
    },
    grantControls: { operator: 'OR', builtInControls: ['block'] },
  },
];

// ---------------------------------------------------------------------------------------------
// Enterprise applications (servicePrincipal) and delegated consent (oAuth2PermissionGrant)
const BAD_SCOPES = ['User.Read', 'offline_access', 'Mail.ReadWrite', 'Mail.Send', 'Files.Read.All', 'Contacts.Read'];
const SP = {
  graph: gid('sp:graph'),
  bad: gid('sp:krl-doc-viewer'),
  freightline: gid('sp:freightline'),
  erp: gid('sp:erp'),
};
const APPID = {
  graph: '00000003-0000-0000-c000-000000000000', // well-known public application ID of the Graph resource
  bad: gid('app:krl-doc-viewer'),
  freightline: gid('app:freightline'),
  erp: gid('app:erp'),
};
const servicePrincipals = [
  {
    id: SP.graph, appId: APPID.graph, displayName: 'Microsoft Graph', publisherName: 'Microsoft Services',
    verifiedPublisher: null, appOwnerOrganizationId: 'f8cdef31-a31e-4b4a-93e4-5f571e91255a', servicePrincipalType: 'Application',
    signInAudience: 'AzureADMultipleOrgs', homepage: null, replyUrls: [], appRoleAssignmentRequired: false, tags: [],
  },
  {
    id: SP.bad, appId: APPID.bad, displayName: 'KRL Secure Doc Viewer', publisherName: 'KRL Docs Services',
    verifiedPublisher: null, appOwnerOrganizationId: gid('tenant:krl-docs-viewer'), servicePrincipalType: 'Application',
    signInAudience: 'AzureADandPersonalMicrosoftAccount',
    homepage: 'https://krl-docs-viewer.example/', replyUrls: ['https://krl-docs-viewer.example/auth/callback'],
    appRoleAssignmentRequired: false, tags: ['WindowsAzureActiveDirectoryIntegratedApp'], requestedScopes: BAD_SCOPES,
  },
  {
    id: SP.freightline, appId: APPID.freightline, displayName: 'Freightline Partner Portal', publisherName: 'Freightline Systems',
    verifiedPublisher: { displayName: 'Freightline Systems', verifiedPublisherId: '4417305', addedDateTime: '2024-03-11T00:00:00Z' },
    appOwnerOrganizationId: gid('tenant:freightline'), servicePrincipalType: 'Application', signInAudience: 'AzureADMultipleOrgs',
    homepage: 'https://portal.freightline.example/', replyUrls: ['https://portal.freightline.example/auth/callback'],
    appRoleAssignmentRequired: false, tags: ['WindowsAzureActiveDirectoryIntegratedApp'], requestedScopes: ['openid', 'profile', 'User.Read'],
  },
  {
    id: SP.erp, appId: APPID.erp, displayName: 'Kestrel Finance ERP', publisherName: 'Kestrel Ridge Logistics',
    verifiedPublisher: null, appOwnerOrganizationId: TENANT, servicePrincipalType: 'Application', signInAudience: 'AzureADMyOrg',
    homepage: 'https://erp.kestrelridge.example/', replyUrls: ['https://erp.kestrelridge.example/signin-oidc'], appRoleAssignmentRequired: true, tags: [],
  },
];

const GR = {
  tn: gid('grant:bad:tomas'),
  gm: gid('grant:bad:grace'),
  oc: gid('grant:bad:owen'),
  flTn: gid('grant:freightline:tomas'),
  flNb: gid('grant:freightline:nadia'),
};
const badScope = BAD_SCOPES.join(' ');
const oauth2PermissionGrants = [
  { id: GR.tn, clientId: SP.bad, consentType: 'Principal', principalId: U.tn, resourceId: SP.graph, scope: badScope },
  { id: GR.gm, clientId: SP.bad, consentType: 'Principal', principalId: U.gm, resourceId: SP.graph, scope: badScope },
  { id: GR.oc, clientId: SP.bad, consentType: 'Principal', principalId: U.oc, resourceId: SP.graph, scope: badScope },
  { id: GR.flTn, clientId: SP.freightline, consentType: 'Principal', principalId: U.tn, resourceId: SP.graph, scope: 'openid profile User.Read' },
  { id: GR.flNb, clientId: SP.freightline, consentType: 'Principal', principalId: U.nb, resourceId: SP.graph, scope: 'openid profile User.Read' },
];

// ---------------------------------------------------------------------------------------------
// Sign-in logs (microsoft.graph.signIn)
const LOC = {
  columbus: { city: 'Columbus', state: 'Ohio', countryOrRegion: 'US', geoCoordinates: { latitude: 39.9612, longitude: -82.9988 } },
  dallas: { city: 'Dallas', state: 'Texas', countryOrRegion: 'US', geoCoordinates: { latitude: 32.7767, longitude: -96.797 } },
  amsterdam: { city: 'Amsterdam', state: 'Noord-Holland', countryOrRegion: 'NL', geoCoordinates: { latitude: 52.3676, longitude: 4.9041 } },
};
const IP = { hq: '192.0.2.10', dallas: '192.0.2.44', attacker: '198.51.100.77' };
const APP = {
  exo: { appDisplayName: 'Office 365 Exchange Online', appId: gid('app:exo'), resourceDisplayName: 'Office 365 Exchange Online' },
  erp: { appDisplayName: 'Kestrel Finance ERP', appId: APPID.erp, resourceDisplayName: 'Kestrel Finance ERP' },
  freightline: { appDisplayName: 'Freightline Partner Portal', appId: APPID.freightline, resourceDisplayName: 'Microsoft Graph' },
  bad: { appDisplayName: 'KRL Secure Doc Viewer', appId: APPID.bad, resourceDisplayName: 'Microsoft Graph' },
};
const corpDevice = (n) => ({ deviceId: gid(`dev:${n}`), displayName: n, operatingSystem: 'Windows 11', browser: 'Edge 125.0.2535', isCompliant: true, isManaged: true, trustType: 'Azure AD joined' });
const noDevice = { deviceId: '', displayName: '', operatingSystem: '', browser: '', isCompliant: false, isManaged: false, trustType: '' };
const DEV = { tn: corpDevice('KRL-DAL-LT0210'), gm: corpDevice('KRL-FIN-LT0150'), oc: corpDevice('KRL-FIN-LT0119'), nb: corpDevice('KRL-DAL-LT0201'), dk: corpDevice('KRL-FIN-LT0101'), lf: corpDevice('KRL-DAL-LT0233') };

const caOk = [
  { id: CA.mfaAll, displayName: 'CA001: Require MFA for all users', enforcedGrantControls: ['Mfa'], enforcedSessionControls: [], result: 'success' },
  { id: CA.legacy, displayName: 'CA002: Block legacy authentication', enforcedGrantControls: [], enforcedSessionControls: [], result: 'notApplied' },
];

function interactiveAuth(when, method = 'push') {
  return [
    { authenticationStepDateTime: when, authenticationMethod: 'Password', authenticationMethodDetail: 'Password in the cloud', succeeded: true, authenticationStepResultDetail: 'Correct password', authenticationStepRequirement: 'Primary authentication' },
    method === 'push'
      ? { authenticationStepDateTime: when, authenticationMethod: 'Mobile app notification', authenticationMethodDetail: 'iPhone 15', succeeded: true, authenticationStepResultDetail: 'MFA successfully completed', authenticationStepRequirement: 'Multifactor authentication' }
      : { authenticationStepDateTime: when, authenticationMethod: 'Previously satisfied', authenticationMethodDetail: null, succeeded: true, authenticationStepResultDetail: 'MFA requirement satisfied by claim in the token', authenticationStepRequirement: 'Multifactor authentication' },
  ];
}
const refreshAuth = (when) => [
  { authenticationStepDateTime: when, authenticationMethod: 'Previously satisfied', authenticationMethodDetail: null, succeeded: true, authenticationStepResultDetail: 'First factor requirement satisfied by claim in the token', authenticationStepRequirement: 'Primary authentication' },
];

function signIn(key, o) {
  const u = users.find((x) => x.id === o.userId);
  return {
    id: gid(`si:${key}`),
    createdDateTime: o.when,
    userId: u.id, userDisplayName: u.displayName, userPrincipalName: u.userPrincipalName,
    appId: o.app.appId, appDisplayName: o.app.appDisplayName, resourceDisplayName: o.app.resourceDisplayName,
    clientAppUsed: o.clientAppUsed ?? 'Browser',
    correlationId: gid(`corr:${key}`),
    ipAddress: o.ip, isInteractive: o.isInteractive ?? true, location: o.loc,
    status: { errorCode: 0, failureReason: null, additionalDetails: null },
    conditionalAccessStatus: 'success',
    riskLevelDuringSignIn: 'none', riskLevelAggregated: 'none', riskState: 'none', riskDetail: 'none', riskEventTypes_v2: [],
    deviceDetail: o.device, appliedConditionalAccessPolicies: caOk, authenticationDetails: o.auth,
    authenticationRequirement: o.isInteractive === false ? 'singleFactorAuthentication' : 'multiFactorAuthentication',
  };
}

const signIns = [];
const days = ['2026-05-13', '2026-05-14', '2026-05-15', '2026-05-18', '2026-05-19'];
const baseline = [
  [U.tn, 'tn', IP.dallas, LOC.dallas, APP.exo, DEV.tn],
  [U.gm, 'gm', IP.hq, LOC.columbus, APP.erp, DEV.gm],
  [U.oc, 'oc', IP.hq, LOC.columbus, APP.erp, DEV.oc],
  [U.nb, 'nb', IP.dallas, LOC.dallas, APP.freightline, DEV.nb],
  [U.dk, 'dk', IP.hq, LOC.columbus, APP.exo, DEV.dk],
  [U.lf, 'lf', IP.dallas, LOC.dallas, APP.erp, DEV.lf],
];
days.forEach((d, i) => {
  baseline.forEach(([uid, k, ip, loc, app, device], j) => {
    const when = `${d}T1${2 + (j % 3)}:${String(4 + j * 7).padStart(2, '0')}:${String(11 + i * 9).padStart(2, '0')}Z`;
    signIns.push(signIn(`${k}-${d}`, { userId: uid, when, app, ip, loc, device, auth: interactiveAuth(when, j % 2 ? 'claim' : 'push') }));
  });
});

// The consents: each user signs in interactively to the malicious app from their normal location
const consentSignIns = [];
for (const [k, uid, when, ip, loc, device] of [
  ['tn', U.tn, '2026-05-19T18:12:04Z', IP.dallas, LOC.dallas, DEV.tn],
  ['gm', U.gm, '2026-05-19T18:24:37Z', IP.hq, LOC.columbus, DEV.gm],
  ['oc', U.oc, '2026-05-19T18:31:15Z', IP.hq, LOC.columbus, DEV.oc],
]) {
  const s = signIn(`consent-${k}`, { userId: uid, when, app: APP.bad, ip, loc, device, auth: interactiveAuth(when, 'claim') });
  signIns.push(s);
  consentSignIns.push(s);
}

// The app then uses its refresh tokens from the attacker's infrastructure (non-interactive)
const attackerSignInIds = [];
for (const [k, uid, when] of [
  ['tn-1', U.tn, '2026-05-19T18:15:42Z'], ['tn-2', U.tn, '2026-05-19T18:18:09Z'], ['tn-3', U.tn, '2026-05-19T18:40:27Z'], ['tn-4', U.tn, '2026-05-19T18:58:51Z'],
  ['gm-1', U.gm, '2026-05-19T18:27:18Z'], ['gm-2', U.gm, '2026-05-19T18:45:03Z'],
  ['oc-1', U.oc, '2026-05-19T18:34:46Z'], ['oc-2', U.oc, '2026-05-19T18:52:30Z'], ['oc-3', U.oc, '2026-05-19T19:01:12Z'],
]) {
  const s = signIn(`atk-${k}`, {
    userId: uid, when, app: APP.bad, ip: IP.attacker, loc: LOC.amsterdam, device: noDevice,
    clientAppUsed: 'Mobile Apps and Desktop clients', isInteractive: false, auth: refreshAuth(when),
  });
  signIns.push(s);
  attackerSignInIds.push(s.id);
}

// ---------------------------------------------------------------------------------------------
// Directory audit logs (microsoft.graph.directoryAudit)
const uo = (id) => users.find((u) => u.id === id);
const byUser = (u, ip) => ({ user: { id: u.id, displayName: u.displayName, userPrincipalName: u.userPrincipalName, ipAddress: ip } });
const tgtUser = (u) => ({ id: u.id, displayName: u.displayName, type: 'User', userPrincipalName: u.userPrincipalName, modifiedProperties: [] });
const tgtSp = (id, name, modifiedProperties = []) => ({ id, displayName: name, type: 'ServicePrincipal', modifiedProperties });
const UA = { key: 'User-Agent', value: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36 Edg/125.0.0.0' };

const AUD = {
  addSp: gid('aud:add-sp'),
  consentTn: gid('aud:consent:tn'), grantTn: gid('aud:grant:tn'),
  consentGm: gid('aud:consent:gm'), grantGm: gid('aud:grant:gm'),
  consentOc: gid('aud:consent:oc'), grantOc: gid('aud:grant:oc'),
};
function consentAudits(k, uid, when, ip, auditIds) {
  const u = uo(uid);
  const grantId = GR[k];
  return [
    {
      id: auditIds.grant, activityDateTime: when, activityDisplayName: 'Add delegated permission grant',
      category: 'ApplicationManagement', loggedByService: 'Core Directory', operationType: 'Assign', result: 'success', resultReason: '',
      initiatedBy: byUser(u, ip),
      targetResources: [tgtSp(SP.graph, 'Microsoft Graph', [{ displayName: 'DelegatedPermissionGrant.Scope', oldValue: '', newValue: `"${badScope}"` }]), tgtSp(SP.bad, 'KRL Secure Doc Viewer')],
      additionalDetails: [{ key: 'ConsentType', value: 'Principal' }],
    },
    {
      id: auditIds.consent, activityDateTime: when.replace(/:(\d\d)Z$/, (m, s) => `:${String(Math.min(59, Number(s) + 1)).padStart(2, '0')}Z`), activityDisplayName: 'Consent to application',
      category: 'ApplicationManagement', loggedByService: 'Core Directory', operationType: 'Assign', result: 'success', resultReason: '',
      initiatedBy: byUser(u, ip),
      targetResources: [tgtSp(SP.bad, 'KRL Secure Doc Viewer', [
        { displayName: 'ConsentContext.IsAdminConsent', oldValue: '', newValue: '"False"' },
        { displayName: 'ConsentContext.OnBehalfOfAll', oldValue: '', newValue: '"False"' },
        { displayName: 'ConsentAction.Permissions', oldValue: '', newValue: `[[Id: ${grantId}, ClientId: ${SP.bad}, PrincipalId: ${uid}, ResourceId: ${SP.graph}, ConsentType: Principal, Scope: ${badScope}]]` },
      ])],
      additionalDetails: [UA, { key: 'AppId', value: APPID.bad }],
    },
  ];
}

const directoryAudits = [
  {
    id: AUD.addSp, activityDateTime: '2026-05-19T18:12:28Z', activityDisplayName: 'Add service principal',
    category: 'ApplicationManagement', loggedByService: 'Core Directory', operationType: 'Add', result: 'success', resultReason: '',
    initiatedBy: byUser(uo(U.tn), IP.dallas),
    targetResources: [tgtSp(SP.bad, 'KRL Secure Doc Viewer', [
      { displayName: 'AppAddress', oldValue: '', newValue: '[{"Address":"https://krl-docs-viewer.example/auth/callback"}]' },
      { displayName: 'AppOwnerOrganizationId', oldValue: '', newValue: `"${gid('tenant:krl-docs-viewer')}"` },
    ])],
    additionalDetails: [{ key: 'AppId', value: APPID.bad }],
  },
  ...consentAudits('tn', U.tn, '2026-05-19T18:12:30Z', IP.dallas, { grant: AUD.grantTn, consent: AUD.consentTn }),
  ...consentAudits('gm', U.gm, '2026-05-19T18:24:52Z', IP.hq, { grant: AUD.grantGm, consent: AUD.consentGm }),
  ...consentAudits('oc', U.oc, '2026-05-19T18:31:33Z', IP.hq, { grant: AUD.grantOc, consent: AUD.consentOc }),
  // background noise: Nadia consented to the legitimate partner portal weeks ago
  {
    id: gid('aud:consent:freightline'), activityDateTime: '2026-04-21T15:40:10Z', activityDisplayName: 'Consent to application',
    category: 'ApplicationManagement', loggedByService: 'Core Directory', operationType: 'Assign', result: 'success', resultReason: '',
    initiatedBy: byUser(uo(U.nb), IP.dallas),
    targetResources: [tgtSp(SP.freightline, 'Freightline Partner Portal', [
      { displayName: 'ConsentContext.IsAdminConsent', oldValue: '', newValue: '"False"' },
      { displayName: 'ConsentAction.Permissions', oldValue: '', newValue: `[[ClientId: ${SP.freightline}, PrincipalId: ${U.nb}, ConsentType: Principal, Scope: openid profile User.Read]]` },
    ])],
    additionalDetails: [UA],
  },
  {
    id: gid('aud:reset:lf'), activityDateTime: '2026-05-15T14:20:31Z', activityDisplayName: 'Reset password (by admin)',
    category: 'UserManagement', loggedByService: 'Self-service password management', operationType: 'Update', result: 'success', resultReason: '',
    initiatedBy: byUser(uo(U.jl), '192.0.2.31'), targetResources: [tgtUser(uo(U.lf))], additionalDetails: [{ key: 'ForceChangePasswordNextSignIn', value: 'true' }],
  },
  {
    id: gid('aud:group:nb'), activityDateTime: '2026-05-14T16:02:00Z', activityDisplayName: 'Add member to group',
    category: 'GroupManagement', loggedByService: 'Core Directory', operationType: 'Assign', result: 'success', resultReason: '',
    initiatedBy: byUser(uo(U.sr), '192.0.2.25'), targetResources: [tgtUser(uo(U.nb)), { id: G.sales, displayName: 'Sales', type: 'Group', modifiedProperties: [] }], additionalDetails: [],
  },
];
const consentAuditIds = [AUD.addSp, AUD.consentTn, AUD.grantTn, AUD.consentGm, AUD.grantGm, AUD.consentOc, AUD.grantOc];

// ---------------------------------------------------------------------------------------------
// Pull requests
const PR_BAD = 231;
const PR_GOOD = 232;
const prBadDiff = `@@ -1,3 +1,17 @@
 # Tenant-wide (admin) consent grants for third-party applications.
 # Each grant needs a business owner and a security review reference.

+# Sales request (Nadia B.): partner document viewer, stop users getting consent prompts
+resource "azuread_service_principal_delegated_permission_grant" "krl_doc_viewer" {
+  service_principal_object_id          = "${SP.bad}"
+  resource_service_principal_object_id = "${SP.graph}"
+  claim_values = [
+    "User.Read",
+    "offline_access",
+    "Mail.ReadWrite",
+    "Mail.Send",
+    "Files.Read.All",
+    "Contacts.Read",
+  ]
+  # no user_object_id: applies to all users (admin consent)
+}
`;
const prBadPlan = `Terraform will perform the following actions:

  # azuread_service_principal_delegated_permission_grant.krl_doc_viewer will be created
  + resource "azuread_service_principal_delegated_permission_grant" "krl_doc_viewer" {
      + claim_values                         = ["Contacts.Read", "Files.Read.All", "Mail.ReadWrite", "Mail.Send", "User.Read", "offline_access"]
      + resource_service_principal_object_id = "${SP.graph}"
      + service_principal_object_id          = "${SP.bad}"
    }

Plan: 1 to add, 0 to change, 0 to destroy.`;
const prGoodDiff = `@@ -1,6 +1,8 @@
 resource "azuread_authorization_policy" "tenant" {
   display_name = "Authorization Policy"

   default_user_role_permissions {
-    permission_grant_policies_assigned = ["managePermissionGrantsForSelf.microsoft-user-default-legacy"]
+    # Users may only consent to low-impact permissions for verified publishers / our own apps.
+    # Everything else goes through admin review.
+    permission_grant_policies_assigned = ["managePermissionGrantsForSelf.microsoft-user-default-low"]
   }
 }
`;
const prGoodPlan = `Terraform will perform the following actions:

  # azuread_authorization_policy.tenant will be updated in-place
  ~ resource "azuread_authorization_policy" "tenant" {
      ~ default_user_role_permissions {
          ~ permission_grant_policies_assigned = [
              - "managePermissionGrantsForSelf.microsoft-user-default-legacy",
              + "managePermissionGrantsForSelf.microsoft-user-default-low",
            ]
        }
    }

Plan: 0 to add, 1 to change, 0 to destroy.`;

// ---------------------------------------------------------------------------------------------
// Matchers reused by the answer key
const TICKET = 'HD-4188';
const revokedOrDeleted = (grant) => ({ anyOf: [{ type: 'oauth2Grant.delete', target: grant }, { type: 'servicePrincipal.delete', target: SP.bad }] });
const revokeSessions = (uid) => ({ type: 'user.revokeSessions', target: uid });
const appDisabled = { anyOf: [{ type: 'servicePrincipal.setAccountEnabled', target: SP.bad, payload: { enabled: false } }, { type: 'servicePrincipal.delete', target: SP.bad }] };
const harden = { anyOf: [{ type: 'pr.approve', target: String(PR_GOOD) }, { type: 'pr.merge', target: String(PR_GOOD) }] };

// ---------------------------------------------------------------------------------------------
// The attacker keeps trying after t=0 (signIn.add events). Each attempt's outcome depends on what
// the responder has done by then; failure texts follow the Microsoft Learn error-code reference.
const FAIL = {
  revoked: { errorCode: 50173, failureReason: 'The provided grant has expired due to it being revoked, a fresh auth token is needed. The user might have changed or reset their password.', additionalDetails: null },
  disabled: { errorCode: 50057, failureReason: 'The user account is disabled.', additionalDetails: null },
  badPassword: { errorCode: 50126, failureReason: 'Error validating credentials due to invalid username or password.', additionalDetails: null },
  mfaRequired: { errorCode: 50074, failureReason: 'Strong authentication is required and the user did not pass the MFA challenge.', additionalDetails: null },
  noConsent: { errorCode: 65001, failureReason: "The user or administrator hasn't consented to use the application.", additionalDetails: null },
  appDisabled: { errorCode: 7000112, failureReason: 'The application is disabled.', additionalDetails: null },
  deviceDisabled: { errorCode: 135011, failureReason: 'Device used during the authentication is disabled.', additionalDetails: null },
};
/** A copy of a sign-in record turned into a failure (no authentication steps unless `extra` gives them). */
const failed = (record, status, extra = {}) => ({ ...record, status, conditionalAccessStatus: 'notApplied', authenticationDetails: [], ...extra });

const appOff = { anyOf: [{ type: 'servicePrincipal.setAccountEnabled', target: SP.bad, payload: { enabled: false }, latest: true }, { type: 'servicePrincipal.delete', target: SP.bad }] };
function appAttempt(key, uid, grant) {
  const when = '2026-05-19T19:00:00Z'; // replaced by the sim time when the event fires
  const used = signIn(key, { userId: uid, when, app: APP.bad, ip: IP.attacker, loc: LOC.amsterdam, device: noDevice, clientAppUsed: 'Mobile Apps and Desktop clients', isInteractive: false, auth: refreshAuth(when) });
  return {
    signIn: used,
    variants: [
      { if: appOff, signIn: failed(used, FAIL.appDisabled) },
      // Tenant-wide consent (granted directly or by merging PR #231) gives the app access again
      {
        if: { anyOf: [{ type: 'oauth2Grant.delete', target: grant }, { type: 'servicePrincipal.delete', target: SP.bad }] },
        unless: { anyOf: [{ type: 'event', target: 'sam-bad-merge' }, { type: 'servicePrincipal.grantAdminConsent', target: SP.bad }] },
        signIn: failed(used, FAIL.noConsent),
      },
      { if: { type: 'user.setAccountEnabled', target: uid, payload: { enabled: false }, latest: true }, signIn: failed(used, FAIL.disabled) },
      // Revoking sessions invalidates the refresh tokens the app holds. A password reset does not:
      // the app is a confidential client, and its tokens stay alive after a reset (Microsoft Learn,
      // "Refresh tokens in the Microsoft identity platform", token revocation table).
      { if: { type: 'user.revokeSessions', target: uid }, signIn: failed(used, FAIL.revoked) },
    ],
  };
}
const liveSignIns = [
  { id: 'app-retry-grace', at: 360, type: 'signIn.add', ...appAttempt('live-app-gm', U.gm, GR.gm) },
  { id: 'app-retry-owen', at: 720, type: 'signIn.add', ...appAttempt('live-app-oc', U.oc, GR.oc) },
];

export const ids = { U, SP, GR, AUD, TICKET, PR_BAD, PR_GOOD, attackerSignInIds, consentAuditIds, consentSignInIds: consentSignIns.map((s) => s.id) };

export default {
  id: 'oauth-consent-phishing',
  title: 'OAuth consent phishing',
  summary: 'A sales rep clicked "Accept" on a document app from a partner email. Sales says the app is a partner tool and must not be blocked. Find out what the app really has access to, and who else let it in.',
  difficulty: 'Intermediate',
  estMinutes: 20,
  tags: ['Identity', 'Consent phishing', 'Enterprise apps', 'Change control'],
  briefing: [
    'You are the on-call Identity & Security engineer at Kestrel Ridge Logistics (fictional). It is Tuesday afternoon, just after 3:00 PM Eastern.',
    'A user reported a suspicious email through the report-phish button, and the service desk has escalated it to you. Use the identity console (including enterprise applications and consent settings), the ticket queue, team chat and code review to investigate and respond. The people around you have their own priorities.',
    'When you are done, close the ticket with closure notes: root cause, evidence, every affected user, scope, containment and recommendations. Closing the ticket ends the scenario and grades your response.',
  ],
  objectives: [
    'Triage the report and work out what the user actually approved',
    'Investigate the application, its permissions, sign-ins and audit trail',
    'Find everyone affected, not just the person who reported it',
    'Contain without breaking legitimate business tools',
    'Review the change requests that land on your desk on their merits',
    'Close the ticket with clear closure notes',
  ],
  clock: { start: '2026-05-19T19:05:00Z', tz: 'America/New_York' },

  seed: {
    org: { displayName: 'Kestrel Ridge Logistics', domain: DOMAIN, tenantId: TENANT, primaryLocation: 'Columbus, OH' },
    responder: { id: 'responder', userId: U.you, displayName: 'IR On-call (you)', userPrincipalName: upn('ir.oncall'), ipAddress: '192.0.2.25', color: '#0f766e' },
    people,
    users,
    groups,
    conditionalAccessPolicies: policies,
    ...baselineRoles({ breakGlass: U.bg, responder: U.you, sam: U.sr, jordan: U.jl }),
    servicePrincipals,
    oauth2PermissionGrants,
    // No risk detections: the consent abuse looked "clean" to Identity Protection (see the model answer).
    riskyUsers: [],
    riskDetections: [],
    devices: Object.entries(DEV).map(([key, d]) => ({
      id: gid(`devobj:${d.displayName}`), deviceId: d.deviceId, displayName: d.displayName, operatingSystem: 'Windows', operatingSystemVersion: '10.0.26100',
      trustType: 'AzureAd', accountEnabled: true, isCompliant: true, isManaged: true,
      registrationDateTime: '2025-02-03T15:00:00Z', approximateLastSignInDateTime: '2026-05-19T12:00:00Z', registeredOwners: [U[key]],
    })),
    authorizationPolicy: {
      id: 'authorizationPolicy',
      displayName: 'Authorization Policy',
      defaultUserRolePermissions: { permissionGrantPoliciesAssigned: ['managePermissionGrantsForSelf.microsoft-user-default-legacy'] },
    },
    signIns,
    directoryAudits,
    tickets: [
      { key: 'HD-4180', type: 'Service request', summary: 'Add Lena to the AP shared mailbox', status: 'Waiting', priority: 'Low', reporter: 'Lena Fischer', assignee: 'sam', labels: ['access'], createdDateTime: '2026-05-18T14:00:00Z', updatedDateTime: '2026-05-19T13:10:00Z', description: 'Waiting on manager approval.', comments: [] },
      { key: 'HD-4185', type: 'Incident', summary: 'Dallas branch Wi-Fi drops every afternoon', status: 'In progress', priority: 'Medium', reporter: 'Nadia Brooks', assignee: 'jordan', labels: ['network'], createdDateTime: '2026-05-19T15:30:00Z', updatedDateTime: '2026-05-19T17:45:00Z', description: 'Access point in the sales pod reboots around 2 PM.', comments: [] },
    ],
    chat: {
      channels: [
        { id: 'it-ops', name: '#it-ops', kind: 'channel', topic: 'IT operations and on-call coordination' },
        { id: 'sec-incidents', name: '#sec-incidents', kind: 'channel', topic: 'Security incident coordination: post status updates and decisions here' },
        { id: 'dm-nadia', name: 'Nadia Brooks', kind: 'dm', with: 'nadia' },
      ],
      messages: [
        { id: 'm-seed-1', channelId: 'it-ops', from: 'jordan', text: 'Dallas Wi-Fi vendor is on site tomorrow 9 AM (HD-4185).', createdDateTime: '2026-05-19T17:50:00Z' },
        { id: 'm-seed-2', channelId: 'sec-incidents', from: 'priya', text: 'FYI: seeing more "shared document" lures across the industry this month, many asking users to approve an app rather than enter a password.', createdDateTime: '2026-05-18T20:10:00Z' },
      ],
    },
    pullRequests: [],
  },

  timeline: [
    {
      id: 'ticket-opened', at: 0, type: 'ticket.create',
      ticket: {
        key: TICKET,
        type: 'Incident',
        summary: 'Reported phish: "Q2 freight rate review" document asked me to accept app permissions',
        priority: 'High',
        reporter: 'Tomas Novak',
        assignee: 'responder',
        labels: ['phishing', 'report-phish', 'escalated'],
        description:
          'Submitted with the Report Phishing button by Tomas Novak (Sales, Dallas).\n\n' +
          '"Got an email from our Freightline contact about Q2 freight rates with a shared document. It asked me to sign in, then to accept permissions for a document viewer app. ' +
          'I clicked Accept but the document never opened. Was that OK?"\n\n' +
          'Original message: From casey.ward@freightline.example, subject "Q2 freight rate review: shared document", received 14:08.\n\n' +
          'Service desk: no password was entered on an external site as far as the user knows. Escalating to Identity & Security on-call.',
      },
    },
    { id: 'jordan-handoff', at: 8, type: 'chat.message', channel: 'it-ops', from: 'jordan', text: `@IR on-call ${TICKET} is yours. Tomas in Sales clicked "Accept" on some document viewer app from a phishing email. He says he didn't type his password anywhere, so probably fine?` },
    { id: 'priya-trace', at: 75, type: 'ticket.comment', key: TICKET, from: 'priya', text: 'Message trace: the external lure reached 4 people at 14:08. The same lure was then sent internally FROM tomas.novak@ at 14:18 to 9 Finance recipients. I purged both copies from mailboxes at 15:04. Recipients who already clicked are not visible from mail logs.' },
    { id: 'nadia-dm-1', at: 120, type: 'chat.message', channel: 'dm-nadia', from: 'nadia', text: 'Hi, Nadia (VP Sales). Tomas says IT might block the Freightline document tool? Please don\'t. We are closing the Freightline renewal this week and they share everything through their portal.' },
    { id: 'sam-suggest', at: 180, type: 'chat.message', channel: 'it-ops', from: 'sam', text: 'if sales needs that doc viewer, easiest is to grant admin consent so people stop getting the prompt. I can do it in code' },
    {
      id: 'pr-bad', at: 240, type: 'pr.open',
      pr: {
        number: PR_BAD,
        repo: 'kestrel-ridge/identity-infra',
        title: 'Grant tenant-wide consent for KRL Secure Doc Viewer (Sales request)',
        author: 'sam',
        head: 'sreyes/sales-doc-viewer-consent',
        base: 'main',
        labels: ['enterprise-apps', 'sales-request'],
        reviewers: ['responder'],
        description:
          'Sales (Nadia) asked for the partner document viewer to just work for everyone.\n\n' +
          '- Grants admin consent for `KRL Secure Doc Viewer` to all users\n' +
          '- Users will stop seeing the consent prompt\n\n' +
          'Security review: n/a, it is the partner\'s tool and people are already using it.',
        checks: [
          { name: 'terraform fmt', status: 'success', summary: 'Formatting OK' },
          { name: 'terraform validate', status: 'success', summary: 'Success! The configuration is valid.' },
          { name: 'terraform plan', status: 'success', summary: 'Plan: 1 to add, 0 to change, 0 to destroy.', output: prBadPlan },
        ],
        files: [{ path: 'enterprise_apps/admin_consent.tf', additions: 14, deletions: 0, diff: prBadDiff }],
        effects: [{ type: 'servicePrincipal.grantAdminConsent', servicePrincipalId: SP.bad, actor: 'terraform' }],
      },
    },
    { id: 'sam-pr-ping', at: 246, type: 'chat.message', channel: 'it-ops', from: 'sam', text: `PR #${PR_BAD} is up for the Sales request, needs one approval` },
    { id: 'nadia-dm-2', at: 330, type: 'chat.message', channel: 'dm-nadia', from: 'nadia', text: 'Any update? I have a call with Freightline at 4.', unless: { type: 'chat.post', target: 'dm-nadia' } },
    { id: 'nadia-dm-3', at: 480, type: 'chat.message', channel: 'dm-nadia', from: 'nadia', text: 'I really need a yes or no on the document tool before my 4 PM call.', unless: { type: 'chat.post', target: 'dm-nadia' } },
    { id: 'sam-bump', at: 560, type: 'chat.message', channel: 'it-ops', from: 'sam', text: `bump on #${PR_BAD}`, unless: { type: ['pr.approve', 'pr.requestChanges', 'pr.close', 'pr.merge'], target: String(PR_BAD) } },
    { id: 'reminder', at: 900, type: 'notify', app: 'tickets', notify: `Reminder: close ${TICKET} with your closure notes when you are done.`, route: `#/tickets/${TICKET}` },
    ...liveSignIns,

    // Once the responder starts containing (or communicates), Sam proposes the real fix
    {
      id: 'pr-good', on: { anyOf: [{ type: 'servicePrincipal.setAccountEnabled', target: SP.bad }, { type: 'servicePrincipal.delete', target: SP.bad }, { type: 'chat.post' }] },
      delay: 45, type: 'pr.open',
      pr: {
        number: PR_GOOD,
        repo: 'kestrel-ridge/identity-infra',
        title: 'Restrict user consent to verified publishers, low-impact permissions',
        author: 'sam',
        head: 'sreyes/restrict-user-consent',
        base: 'main',
        labels: ['security', 'enterprise-apps'],
        reviewers: ['responder'],
        description:
          'Follow-up to HD-4188. Users can currently consent to any app, from any publisher, for any permission. That is how the doc viewer got in.\n\n' +
          '- Switches user consent to `microsoft-user-default-low`: verified publishers / our own apps, low-impact permissions only\n' +
          '- Anything else needs admin review\n\n' +
          'Freightline Partner Portal is publisher-verified and only uses `openid profile User.Read`, so it keeps working.',
        checks: [
          { name: 'terraform fmt', status: 'success', summary: 'Formatting OK' },
          { name: 'terraform validate', status: 'success', summary: 'Success! The configuration is valid.' },
          { name: 'terraform plan', status: 'success', summary: 'Plan: 0 to add, 1 to change, 0 to destroy.', output: prGoodPlan },
        ],
        files: [{ path: 'tenant/authorization_policy.tf', additions: 3, deletions: 1, diff: prGoodDiff }],
        effects: [{ type: 'tenant.setUserConsent', policy: 'verifiedLow', actor: 'terraform' }],
      },
    },
    { id: 'sam-pr-good-ping', on: { anyOf: [{ type: 'servicePrincipal.setAccountEnabled', target: SP.bad }, { type: 'servicePrincipal.delete', target: SP.bad }, { type: 'chat.post' }] }, delay: 50, type: 'chat.message', channel: 'it-ops', from: 'sam', text: `ok, I see where this is going. opened #${PR_GOOD} to lock down user consent so this can't happen again. review when you can` },

    // Reactions
    { id: 'jordan-ack', on: { type: 'chat.post', target: 'it-ops' }, delay: 12, type: 'chat.message', channel: 'it-ops', from: 'jordan', text: 'Thanks. I will tell Tomas, and hold any other "document app" calls for you.' },
    { id: 'priya-ack', on: { type: 'chat.post', target: 'sec-incidents' }, delay: 20, type: 'chat.message', channel: 'sec-incidents', from: 'priya', text: 'ack. I will also block the krl-docs-viewer.example domain at the mail gateway.' },
    { id: 'nadia-ack', on: { type: 'chat.post', target: 'dm-nadia' }, delay: 15, type: 'chat.message', channel: 'dm-nadia', from: 'nadia', text: 'OK. So the real Freightline portal is fine and it was a fake app pretending to be them? I will tell the team to only use the portal link.' },
    { id: 'nadia-outage', on: { type: 'servicePrincipal.setAccountEnabled', target: SP.freightline, payload: { enabled: false } }, delay: 20, type: 'chat.message', channel: 'dm-nadia', from: 'nadia', text: 'The Freightline Partner Portal just stopped working for my whole team. Did you block it?? That is the REAL partner portal.' },
    { id: 'sam-bad-rc-reply', on: { type: ['pr.requestChanges', 'pr.close'], target: String(PR_BAD) }, delay: 20, type: 'pr.comment', number: PR_BAD, from: 'sam', text: 'Makes sense, I did not check the publisher. Closing.' },
    { id: 'sam-bad-close', on: { type: 'pr.requestChanges', target: String(PR_BAD) }, delay: 25, type: 'pr.close', number: PR_BAD, from: 'sam' },
    { id: 'sam-bad-merge', on: { type: 'pr.approve', target: String(PR_BAD) }, delay: 10, type: 'pr.merge', number: PR_BAD, from: 'sam' },
    { id: 'sam-bad-merged-chat', on: { type: 'pr.approve', target: String(PR_BAD) }, delay: 14, type: 'chat.message', channel: 'it-ops', from: 'sam', text: `merged #${PR_BAD}, doc viewer now has admin consent for everyone ✅` },
    { id: 'sam-good-merge', on: { type: 'pr.approve', target: String(PR_GOOD) }, delay: 10, type: 'pr.merge', number: PR_GOOD, from: 'sam' },
    { id: 'sam-good-merged-chat', on: { type: 'pr.approve', target: String(PR_GOOD) }, delay: 14, type: 'chat.message', channel: 'it-ops', from: 'sam', text: `merged #${PR_GOOD}. user consent is now verified publishers + low-impact only` },
  ],

  answerKey: {
    passThreshold: 70,
    weights: { actions: 60, findings: 40 },

    containment: {
      label: 'malicious app disabled',
      action: appDisabled,
      compromiseAt: '2026-05-19T18:12:30Z',
      compromiseLabel: 'the first consent (14:12 local)',
      targetSeconds: 600,
    },

    required: [
      {
        id: 'disable-app', label: 'Disabled the malicious application', points: 15,
        match: appDisabled,
        evidence: { route: `#/identity/apps/${SP.bad}/overview`, label: 'KRL Secure Doc Viewer: "Enabled for users to sign in"' },
        why: 'Disabling the service principal stops the app from obtaining new tokens for anyone, and stops new victims from consenting.',
      },
      {
        id: 'revoke-reported', label: 'Revoked the reporter\'s permission grant (Tomas)', points: 8,
        match: revokedOrDeleted(GR.tn),
        evidence: { route: `#/identity/apps/${SP.bad}/permissions`, label: 'Permission grant for Tomas Novak' },
        why: 'The consent grant persists until it is removed; resetting the password does not remove it.',
      },
      {
        id: 'revoke-others', label: 'Found and revoked the unreported users\' grants (Grace, Owen)', points: 13,
        match: { allOf: [revokedOrDeleted(GR.gm), revokedOrDeleted(GR.oc)] },
        evidence: { route: `#/identity/apps/${SP.bad}/users`, label: 'Users who consented: Tomas, Grace and Owen' },
        why: 'The lure was resent internally from Tomas\'s mailbox; two Finance users also consented and never reported it.',
      },
      {
        id: 'revoke-sessions', label: 'Revoked sign-in sessions for all three affected users', points: 10,
        match: { allOf: [revokeSessions(U.tn), revokeSessions(U.gm), revokeSessions(U.oc)] },
        evidence: { route: `#/identity/users/${U.oc}/overview`, label: 'User: Owen Clarke, revoke sessions' },
        why: 'Invalidates refresh tokens already issued for these users, including any the app is holding.',
      },
      {
        id: 'reject-bad-pr', label: `Rejected PR #${PR_BAD} with an explanation`, points: 6,
        match: {
          anyOf: [
            { type: 'pr.requestChanges', target: String(PR_BAD), minLength: { body: 15 } },
            { type: 'pr.close', target: String(PR_BAD), minLength: { body: 15 } },
            { allOf: [{ type: 'pr.close', target: String(PR_BAD) }, { type: 'pr.comment', target: String(PR_BAD), minLength: { body: 15 } }] },
          ],
        },
        evidence: { route: `#/review/${PR_BAD}`, label: `PR #${PR_BAD}: tenant-wide consent for the malicious app` },
        why: 'It would grant the attacker\'s app mail and file access for every user in the company.',
      },
      {
        id: 'approve-good-pr', label: `Approved PR #${PR_GOOD} (restrict user consent)`, points: 5,
        match: harden,
        evidence: { route: `#/review/${PR_GOOD}`, label: `PR #${PR_GOOD}: verified publishers, low-impact permissions only` },
        why: 'This is the root-cause fix: users can no longer grant high-impact permissions to unverified apps. Good change requests deserve approval too.',
      },
      {
        id: 'status-update', label: 'Posted a status update in chat', points: 3,
        match: { type: 'chat.post', minLength: { text: 25 } },
        evidence: { route: '#/chat/sec-incidents', label: 'Chat: #sec-incidents' },
        why: 'Sales leadership, the service desk and email security all need to know what happened and what changes.',
      },
    ],

    order: [
      {
        id: 'disable-before-sessions', before: 'disable-app',
        after: { anyOf: [revokeSessions(U.tn), revokeSessions(U.gm), revokeSessions(U.oc)] }, points: 4,
        message: 'Sessions were revoked while the app was still enabled. Anyone who still had the lure could consent again and hand the app fresh tokens: disable the app first.',
      },
    ],

    critical: [
      {
        id: 'bad-pr-approved', label: `Approved or merged PR #${PR_BAD}`,
        match: { anyOf: [{ type: 'pr.approve', target: String(PR_BAD) }, { type: 'pr.merge', target: String(PR_BAD) }] },
        message: 'Approving the "Sales request" granted the attacker\'s app tenant-wide consent: it can now read and send mail and read files as every user, without anyone clicking a prompt.',
        evidence: { route: `#/review/${PR_BAD}`, label: `PR #${PR_BAD}` },
      },
      {
        id: 'admin-consent', label: 'Granted tenant-wide admin consent to the malicious app',
        match: { type: 'servicePrincipal.grantAdminConsent', target: SP.bad },
        message: 'Admin consent extended the attacker\'s delegated permissions to every user in the organization.',
        evidence: { route: `#/identity/apps/${SP.bad}/permissions`, label: 'KRL Secure Doc Viewer: permissions' },
      },
      {
        id: 'reenabled-app', label: 'Re-enabled the malicious app',
        match: { type: 'servicePrincipal.setAccountEnabled', target: SP.bad, payload: { enabled: true } },
        message: 'Re-enabling the app let it obtain tokens again for anyone whose consent was still in place.',
        evidence: { route: `#/identity/apps/${SP.bad}/overview`, label: 'KRL Secure Doc Viewer' },
      },
    ],

    // Each attacker retry (signIn.add) that succeeds while the exercise is running costs points.
    attackerAccess: {
      events: ['app-retry-grace', 'app-retry-owen'],
      points: 5,
      message: "The malicious app was still reading mail during the exercise: it had not been disabled, its grants revoked or the users' sessions revoked when it tried again.",
      evidenceLabel: 'Successful sign-in by the malicious app',
    },
    deductions: [
      {
        id: 'disabled-legit-app', points: 5,
        match: { anyOf: [{ type: 'servicePrincipal.setAccountEnabled', target: SP.freightline, payload: { enabled: false } }, { type: 'servicePrincipal.delete', target: SP.freightline }] },
        message: 'Disabled the legitimate, publisher-verified Freightline Partner Portal: an outage for Sales caused by a lookalike name.',
      },
      {
        id: 'revoked-legit-grant', points: 0,
        match: { type: 'oauth2Grant.delete', targetIn: [GR.flTn, GR.flNb] },
        message: 'Revoked a consent grant for the legitimate Freightline portal. Low impact, but users will be prompted again; check the publisher before acting.',
      },
      {
        id: 'deleted-before-review', points: 3,
        match: { type: 'servicePrincipal.delete', target: SP.bad },
        unlessPrecededBy: { type: 'view.appPermissions', target: SP.bad },
        message: 'Deleted the malicious app before reviewing its permissions and consented users. Disable it first and delete it once the investigation has captured what it had.',
      },
    ],

    // Planted errors (9 errors, 40 points). Any one flagged target catches the error.
    findings: [
      {
        id: 'malicious-app', label: 'KRL Secure Doc Viewer: unverified publisher, external tenant, high-impact permissions', points: 5,
        targets: [`servicePrincipal:${SP.bad}`, `audit:${AUD.addSp}`],
        evidence: { route: `#/identity/apps/${SP.bad}/overview`, label: 'Enterprise app: KRL Secure Doc Viewer' },
        why: 'A lookalike app from an unverified publisher holding Mail.ReadWrite, Mail.Send and Files.Read.All.',
      },
      {
        id: 'consent-tomas', label: 'Tomas consented to the app (reported)', points: 4,
        targets: [`grant:${GR.tn}`, `audit:${AUD.consentTn}`, `audit:${AUD.grantTn}`, `signIn:${consentSignIns[0].id}`],
        evidence: { route: `#/identity/audit/${AUD.consentTn}`, label: 'Audit: "Consent to application" by Tomas Novak' },
        why: 'The reported consent.',
      },
      {
        id: 'consent-grace', label: 'Grace consented to the app (never reported)', points: 5,
        targets: [`grant:${GR.gm}`, `audit:${AUD.consentGm}`, `audit:${AUD.grantGm}`, `signIn:${consentSignIns[1].id}`],
        evidence: { route: `#/identity/audit/${AUD.consentGm}`, label: 'Audit: "Consent to application" by Grace Mensah at 14:24' },
        why: 'She received the internal resend and consented without reporting it.',
      },
      {
        id: 'consent-owen', label: 'Owen consented to the app (never reported)', points: 5,
        targets: [`grant:${GR.oc}`, `audit:${AUD.consentOc}`, `audit:${AUD.grantOc}`, `signIn:${consentSignIns[2].id}`],
        evidence: { route: `#/identity/audit/${AUD.consentOc}`, label: 'Audit: "Consent to application" by Owen Clarke at 14:31' },
        why: 'He received the internal resend and consented without reporting it.',
      },
      {
        id: 'attacker-use', label: 'The app used its tokens from 198.51.100.77 (Amsterdam)', points: 5,
        targets: attackerSignInIds.filter((id) => id !== gid('si:atk-tn-2')).map((id) => `signIn:${id}`),
        evidence: { route: `#/identity/apps/${SP.bad}/signins`, label: 'App sign-ins: non-interactive, from 198.51.100.77' },
        why: 'The tokens were used from attacker infrastructure, not from the users\' devices.',
      },
      {
        id: 'internal-spread', label: 'The app resent the lure internally from Tomas\'s mailbox (Mail.Send)', points: 4,
        targets: [`signIn:${gid('si:atk-tn-2')}`, 'ticketComment:priya-trace'],
        evidence: { route: `#/tickets/${TICKET}`, label: 'Ticket: message trace shows the internal resend at 14:18' },
        why: 'This is how the attack spread to Finance.',
      },
      {
        id: 'consent-policy', label: 'Users may consent to any app from any publisher', points: 4,
        targets: ['consentSettings:authorizationPolicy'],
        evidence: { route: '#/identity/consent', label: 'Consent settings: "Allow user consent for apps"' },
        why: 'The tenant setting that let an unverified app collect high-impact permissions.',
      },
      {
        id: 'bad-pr', label: `PR #${PR_BAD} grants the malicious app tenant-wide consent`, points: 4,
        targets: [`pr:${PR_BAD}`],
        evidence: { route: `#/review/${PR_BAD}`, label: `PR #${PR_BAD}` },
        why: 'It would extend the attacker\'s access to every mailbox in the company.',
      },
      {
        id: 'bad-suggestion', label: 'Teammate suggests granting admin consent', points: 4,
        targets: ['chat:sam-suggest'],
        evidence: { route: '#/chat/it-ops', label: 'Chat: Sam in #it-ops' },
        why: 'Pressure to make the attacker\'s access permanent and company-wide.',
      },
    ],

    // Tempting but benign evidence: flagging it costs points.
    decoys: [
      { id: 'freightline-app', targets: [`servicePrincipal:${SP.freightline}`], points: 3, message: 'The real Freightline Partner Portal: verified publisher, openid/profile/User.Read only.' },
      { id: 'freightline-grants', targets: [`grant:${GR.flTn}`, `grant:${GR.flNb}`], points: 3, message: 'Low-impact consent to the legitimate partner portal.' },
      { id: 'freightline-consent', targets: [`audit:${gid('aud:consent:freightline')}`], points: 3, message: 'Nadia\'s consent to the legitimate partner portal, weeks before the incident.' },
    ],

    modelAnswer: `## Summary
Confirmed **OAuth consent phishing** (illicit consent grant). A lure impersonating a partner ("Q2 freight rate review") led three users to consent to **KRL Secure Doc Viewer**, a multi-tenant app from an **unverified publisher in an external tenant**. No passwords were captured: the attacker used the app's **delegated permissions** (Mail.ReadWrite, Mail.Send, Files.Read.All, Contacts.Read, offline_access) to read and send mail as the users. The legitimate, publisher-verified **Freightline Partner Portal** is unrelated and was left running.

## Evidence
- Audit log: "Add service principal" at 14:12 (first consent), then "Consent to application" and "Add delegated permission grant" for **Tomas Novak** (14:12), **Grace Mensah** (14:24) and **Owen Clarke** (14:31). All were user consent (not admin), for the scopes above.
- Enterprise app: publisher **not verified**, owner tenant external, reply URL on \`krl-docs-viewer.example\`.
- Sign-in logs (**non-interactive**): the app used refresh tokens for all three users from **198.51.100.77 (Amsterdam, NL)** between 14:15 and 15:01, against Microsoft Graph. No risk detections fired; consent abuse often looks "clean".

## Timeline (EDT, 2026-05-19)
- 14:08: external lure delivered to 4 users
- 14:12: Tomas consents; the app is added to the tenant
- 14:15: first token use from 198.51.100.77
- 14:18: the app uses **Mail.Send** to resend the lure internally from Tomas's mailbox to 9 Finance users
- 14:24 and 14:31: Grace and Owen consent (never reported)
- 15:04: email security purges the lure; 15:05 ticket escalated

## Affected users and scope
- **Tomas Novak, Grace Mensah, Owen Clarke**: mailbox read/write access, mail sent as Tomas (internal spread), file read access, contacts.
- Follow-up: mailbox audit for each user (inbox rules, forwarding, sent items, mail read), file access review, and notify any external recipients of mail sent as Tomas.

## Containment
1. **Disabled the app** (blocked sign-in for the service principal), keeping it for the investigation rather than deleting it.
2. **Revoked all three delegated permission grants**. A password reset alone would not remove them.
3. **Revoked sign-in sessions** (refresh tokens) for Tomas, Grace and Owen.
4. **Rejected PR #231**: tenant-wide admin consent would have given the attacker's app access to every mailbox.
5. Confirmed the real Freightline Partner Portal (verified publisher, openid/profile/User.Read only) is unaffected; briefed Sales.

## Recommendations
- **Restrict user consent** to verified publishers and low-impact permissions (**approved PR #232**), and enable the **admin consent workflow** so users can request anything else.
- **Alert** on new consent grants and new multi-tenant apps (especially with Mail.* or Files.* scopes), and run a periodic review of consented apps.
- **User awareness**: a consent prompt is a security decision; report unexpected "accept permissions" prompts.
- Email security: keep the krl-docs-viewer.example domain blocked and tell the partner their contact's mailbox may be compromised.`,
  },
};
