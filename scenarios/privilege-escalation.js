// Scenario 4: Privilege escalation
//
// Everything here is fictional: company, people, tenant, devices, domains and IP addresses
// (RFC 5737 documentation ranges only; domains use the reserved .example TLD). Identity records
// follow Microsoft Graph resource shapes: user, group, conditionalAccessPolicy, signIn,
// directoryAudit, riskDetection, riskyUser, unifiedRoleDefinition, unifiedRoleAssignment and
// role eligibility schedules.
//
// The default export must be plain data. Helper code below only builds it. See docs/SCENARIO_AUTHORING.md.
import { ROLE, roleDefinitions, assignment, eligibility } from './lib/directory-roles.js';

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
  am: gid('user:alex.moreno'),
  sr: gid('user:sam.reyes'),
  jl: gid('user:jordan.lee'),
  dr: gid('user:dana.ruiz'),
  you: gid('user:ir.oncall'),
  gm: gid('user:grace.mensah'),
  tn: gid('user:tomas.novak'),
  np: gid('user:nina.patel'),
  bg: gid('user:emergency.access01'),
  sync: gid('user:sync-krl-adc01'),
  bd: gid('user:svc-sync-admin'),
};

const people = [
  { id: 'jordan', userId: U.jl, displayName: 'Jordan Lee', title: 'Service Desk Analyst', color: '#2563eb', userPrincipalName: upn('jordan.lee') },
  { id: 'sam', userId: U.sr, displayName: 'Sam Reyes', title: 'Systems Engineer, IT Ops', color: '#0d9488', userPrincipalName: upn('sam.reyes'), ipAddress: '192.0.2.25' },
  { id: 'dana', userId: U.dr, displayName: 'Dana Ruiz', title: 'IT Director', color: '#a21caf', userPrincipalName: upn('dana.ruiz') },
  { id: 'terraform', displayName: 'identity-infra pipeline', title: 'Service principal', color: '#475569', app: 'identity-infra-terraform (service principal)' },
];

const IP = { hq: '192.0.2.10', itdesk: '192.0.2.31', sam: '192.0.2.25', dallas: '192.0.2.44', adc: '192.0.2.5', attacker: '203.0.113.150' };
const LOC = {
  columbus: { city: 'Columbus', state: 'Ohio', countryOrRegion: 'US', geoCoordinates: { latitude: 39.9612, longitude: -82.9988 } },
  dallas: { city: 'Dallas', state: 'Texas', countryOrRegion: 'US', geoCoordinates: { latitude: 32.7767, longitude: -96.797 } },
  warsaw: { city: 'Warsaw', state: 'Mazowieckie', countryOrRegion: 'PL', geoCoordinates: { latitude: 52.2297, longitude: 21.0122 } },
};

function user(id, local, displayName, jobTitle, department, extra = {}) {
  return {
    id, userPrincipalName: upn(local), mail: upn(local), displayName, jobTitle, department,
    officeLocation: 'Columbus HQ', usageLocation: 'US', userType: 'Member', accountEnabled: true,
    createdDateTime: '2023-02-06T15:20:00Z', lastPasswordChangeDateTime: '2026-05-04T14:02:11Z', signInSessionsValidFromDateTime: '2026-05-04T14:02:11Z',
    authenticationMethods: [
      { id: gid(`am:${local}:pw`), '@odata.type': '#microsoft.graph.passwordAuthenticationMethod', createdDateTime: '2026-05-04T14:02:11Z' },
      { id: gid(`am:${local}:app`), '@odata.type': '#microsoft.graph.microsoftAuthenticatorAuthenticationMethod', displayName: 'iPhone 15', deviceTag: 'SoftwareTokenActivated', phoneAppVersion: '6.9.4', createdDateTime: '2025-01-14T13:10:00Z' },
    ],
    ...extra,
  };
}

const users = [
  user(U.am, 'alex.moreno', 'Alex Moreno', 'Service Desk Analyst (Tier 2)', 'IT Operations', {
    manager: U.dr,
    authenticationMethods: [
      { id: gid('am:alex:pw'), '@odata.type': '#microsoft.graph.passwordAuthenticationMethod', createdDateTime: '2026-05-04T14:02:11Z' },
      { id: gid('am:alex:sms'), '@odata.type': '#microsoft.graph.phoneAuthenticationMethod', phoneNumber: '+1 614 555 0188', phoneType: 'mobile', smsSignInState: 'notAllowedByPolicy' },
    ],
  }),
  user(U.sr, 'sam.reyes', 'Sam Reyes', 'Systems Engineer', 'IT Operations'),
  user(U.jl, 'jordan.lee', 'Jordan Lee', 'Service Desk Analyst', 'IT Operations'),
  user(U.dr, 'dana.ruiz', 'Dana Ruiz', 'IT Director', 'IT Operations'),
  user(U.you, 'ir.oncall', 'IR On-call (you)', 'Identity & Security Engineer', 'Information Security'),
  user(U.gm, 'grace.mensah', 'Grace Mensah', 'Financial Analyst', 'Finance'),
  user(U.tn, 'tomas.novak', 'Tomas Novak', 'Account Executive', 'Sales', { officeLocation: 'Dallas Branch' }),
  user(U.np, 'nina.patel', 'Nina Patel', 'Financial Analyst', 'Finance', { createdDateTime: '2026-07-16T14:30:00Z', lastPasswordChangeDateTime: '2026-07-16T14:30:00Z', signInSessionsValidFromDateTime: '2026-07-16T14:30:00Z', authenticationMethods: [{ id: gid('am:nina:pw'), '@odata.type': '#microsoft.graph.passwordAuthenticationMethod', createdDateTime: '2026-07-16T14:30:00Z' }] }),
  user(U.bg, 'emergency.access01', 'Emergency Access 01', null, null, {
    officeLocation: null, createdDateTime: '2021-11-02T16:00:00Z',
    authenticationMethods: [
      { id: gid('am:bg:pw'), '@odata.type': '#microsoft.graph.passwordAuthenticationMethod', createdDateTime: '2025-11-03T16:00:00Z' },
      { id: gid('am:bg:fido'), '@odata.type': '#microsoft.graph.fido2AuthenticationMethod', displayName: 'Security key (safe A)', model: 'FIDO2 key', createdDateTime: '2025-11-03T16:05:00Z' },
    ],
  }),
  user(U.sync, 'Sync_KRL-ADC01_7f3a', 'On-Premises Directory Synchronization Service Account', null, null, {
    officeLocation: null, createdDateTime: '2023-03-14T18:00:00Z',
    authenticationMethods: [{ id: gid('am:sync:pw'), '@odata.type': '#microsoft.graph.passwordAuthenticationMethod', createdDateTime: '2023-03-14T18:00:00Z' }],
  }),
  user(U.bd, 'svc-sync-admin', 'Directory Sync Service', null, null, {
    officeLocation: null, usageLocation: null, createdDateTime: '2026-07-16T16:19:30Z', lastPasswordChangeDateTime: '2026-07-16T16:19:30Z', signInSessionsValidFromDateTime: '2026-07-16T16:19:30Z',
    authenticationMethods: [{ id: gid('am:bd:pw'), '@odata.type': '#microsoft.graph.passwordAuthenticationMethod', createdDateTime: '2026-07-16T16:19:30Z' }],
  }),
];

const G = { all: gid('group:all-staff'), itops: gid('group:it-operations'), fin: gid('group:finance'), excl: gid('group:ca-exclude-mfa') };
const group = (id, displayName, description, members, extra = {}) => ({ id, displayName, description, securityEnabled: true, mailEnabled: false, groupTypes: [], createdDateTime: '2022-01-10T12:00:00Z', members, ...extra });
const groups = [
  group(G.all, 'All Staff', 'All employees', [U.am, U.sr, U.jl, U.dr, U.you, U.gm, U.tn, U.np]),
  group(G.itops, 'IT Operations', 'IT Ops and service desk', [U.am, U.sr, U.jl, U.dr, U.you]),
  group(G.fin, 'Finance', 'Finance department', [U.gm, U.np]),
  group(G.excl, 'CA-Exclude-MFA', 'Excluded from CA001 (require MFA). Break-glass only. Managed in identity-infra.', [U.bg, U.bd], { isManagedByCode: true }),
];

// ---------------------------------------------------------------------------------------------
// Directory roles: assignments and PIM eligibilities
const RA = {
  bgGa: assignment('pe:bg-ga', U.bg, ROLE.globalAdmin, { start: '2021-11-02T16:00:00Z' }),
  backdoorGa: assignment('pe:backdoor-ga', U.bd, ROLE.globalAdmin, { start: '2026-07-16T16:20:12Z' }),
  alexPra: assignment('pe:alex-pra-activation', U.am, ROLE.privilegedRoleAdmin, { type: 'Activated', start: '2026-07-16T16:16:40Z', end: '2026-07-17T00:16:40Z' }),
  alexHelpdesk: assignment('pe:alex-helpdesk', U.am, ROLE.helpdeskAdmin, { start: '2024-03-04T14:00:00Z' }),
  jordanHelpdesk: assignment('pe:jordan-helpdesk', U.jl, ROLE.helpdeskAdmin, { start: '2023-06-12T14:00:00Z' }),
  youSecurity: assignment('pe:you-secadmin', U.you, ROLE.securityAdmin),
  samExchange: assignment('pe:sam-exchange-activation', U.sr, ROLE.exchangeAdmin, { type: 'Activated', start: '2026-07-16T13:05:10Z', end: '2026-07-16T21:05:10Z' }),
  sync: assignment('pe:sync', U.sync, ROLE.directorySync, { start: '2023-03-14T18:00:00Z' }),
};
const RE = {
  alexPra: eligibility('pe:alex-pra', U.am, ROLE.privilegedRoleAdmin, { start: '2026-01-12T15:00:00Z', end: null }),
  samExchange: eligibility('pe:sam-exchange', U.sr, ROLE.exchangeAdmin, { end: '2026-12-31T23:59:59Z' }),
  samUserAdmin: eligibility('pe:sam-useradmin', U.sr, ROLE.userAdmin, { end: '2026-12-31T23:59:59Z' }),
};

// ---------------------------------------------------------------------------------------------
// Conditional Access
const CA = { mfaAll: gid('ca:001'), legacy: gid('ca:002'), admins: gid('ca:003') };
const policies = [
  {
    id: CA.mfaAll, displayName: 'CA001: Require MFA for all users', state: 'enabled', createdDateTime: '2023-03-01T15:00:00Z', modifiedDateTime: '2025-12-30T12:10:00Z',
    conditions: {
      users: { includeUsers: ['All'], excludeUsers: [], includeGroups: [], excludeGroups: [G.excl], includeRoles: [], excludeRoles: [] },
      applications: { includeApplications: ['All'], excludeApplications: [] },
      clientAppTypes: ['all'], locations: null, signInRiskLevels: [], userRiskLevels: [],
    },
    grantControls: { operator: 'OR', builtInControls: ['mfa'] },
  },
  {
    id: CA.legacy, displayName: 'CA002: Block legacy authentication', state: 'enabled', createdDateTime: '2023-03-01T15:05:00Z', modifiedDateTime: '2025-12-30T12:10:00Z',
    conditions: {
      users: { includeUsers: ['All'], excludeUsers: [], includeGroups: [], excludeGroups: [G.excl], includeRoles: [], excludeRoles: [] },
      applications: { includeApplications: ['All'], excludeApplications: [] },
      clientAppTypes: ['exchangeActiveSync', 'other'], locations: null, signInRiskLevels: [], userRiskLevels: [],
    },
    grantControls: { operator: 'OR', builtInControls: ['block'] },
  },
  {
    id: CA.admins, displayName: 'CA003: Require compliant device for admins', state: 'disabled', createdDateTime: '2023-05-11T15:00:00Z', modifiedDateTime: '2026-07-16T16:24:48Z',
    conditions: {
      users: { includeUsers: [], excludeUsers: [U.bg], includeGroups: [], excludeGroups: [], includeRoles: [ROLE.globalAdmin, ROLE.privilegedRoleAdmin, ROLE.securityAdmin, ROLE.userAdmin], excludeRoles: [] },
      applications: { includeApplications: ['All'], excludeApplications: [] },
      clientAppTypes: ['all'], locations: null, signInRiskLevels: [], userRiskLevels: [],
    },
    grantControls: { operator: 'AND', builtInControls: ['mfa', 'compliantDevice'] },
  },
];
const caName = Object.fromEntries(policies.map((p) => [p.id, p.displayName]));

// ---------------------------------------------------------------------------------------------
// Devices
const corp = (name, owner) => ({
  id: gid(`devobj:${name}`), deviceId: gid(`dev:${name}`), displayName: name, operatingSystem: 'Windows', operatingSystemVersion: '10.0.26100',
  trustType: 'AzureAd', accountEnabled: true, isCompliant: true, isManaged: true,
  registrationDateTime: '2025-02-03T15:00:00Z', approximateLastSignInDateTime: '2026-07-16T12:00:00Z', registeredOwners: [owner],
});
const DEV = { am: corp('KRL-IT-WS0024', U.am), sr: corp('KRL-IT-WS0012', U.sr), jl: corp('KRL-IT-WS0019', U.jl), dr: corp('KRL-IT-LT0003', U.dr), gm: corp('KRL-FIN-LT0150', U.gm) };

// ---------------------------------------------------------------------------------------------
// Sign-in logs
const APP = {
  exo: { appDisplayName: 'Office 365 Exchange Online', appId: gid('app:exo'), resourceDisplayName: 'Office 365 Exchange Online' },
  portal: { appDisplayName: 'Admin portal', appId: gid('app:portal'), resourceDisplayName: 'Directory admin API' },
  pim: { appDisplayName: 'Privileged Identity Management', appId: gid('app:pim'), resourceDisplayName: 'Directory admin API' },
  cli: { appDisplayName: 'Directory command-line tools', appId: gid('app:cli'), resourceDisplayName: 'Directory admin API' },
  sync: { appDisplayName: 'Directory synchronization', appId: gid('app:sync'), resourceDisplayName: 'Directory sync endpoint' },
};
const devDetail = (d) => ({ deviceId: d.deviceId, displayName: d.displayName, operatingSystem: 'Windows 11', browser: 'Edge 126.0.2592', isCompliant: true, isManaged: true, trustType: 'Azure AD joined' });
const attackerBrowser = { deviceId: '', displayName: '', operatingSystem: 'Linux', browser: 'Chrome 126.0.0', isCompliant: false, isManaged: false, trustType: '' };
const step = (when, method, detail, result, req, ok = true) => ({ authenticationStepDateTime: when, authenticationMethod: method, authenticationMethodDetail: detail, succeeded: ok, authenticationStepResultDetail: result, authenticationStepRequirement: req });
const pw = (when) => step(when, 'Password', 'Password in the cloud', 'Correct password', 'Primary authentication');
const AUTH = {
  push: (w) => [pw(w), step(w, 'Mobile app notification', 'iPhone 15', 'MFA successfully completed', 'Multifactor authentication')],
  claim: (w) => [pw(w), step(w, 'Previously satisfied', null, 'MFA requirement satisfied by claim in the token', 'Multifactor authentication')],
  sms: (w) => [pw(w), step(w, 'Text message', '+1 614 555 0188', 'MFA successfully completed', 'Multifactor authentication')],
  single: (w) => [pw(w)],
};
const caFor = ({ excluded = false, adminsOff = false, admin = false } = {}) => [
  { id: CA.mfaAll, displayName: caName[CA.mfaAll], enforcedGrantControls: excluded ? [] : ['Mfa'], enforcedSessionControls: [], result: excluded ? 'notApplied' : 'success' },
  { id: CA.legacy, displayName: caName[CA.legacy], enforcedGrantControls: [], enforcedSessionControls: [], result: 'notApplied' },
  { id: CA.admins, displayName: caName[CA.admins], enforcedGrantControls: adminsOff || !admin ? [] : ['Mfa', 'CompliantDevice'], enforcedSessionControls: [], result: adminsOff ? 'notEnabled' : admin ? 'success' : 'notApplied' },
];

function signIn(key, o) {
  const u = users.find((x) => x.id === o.userId);
  return {
    id: gid(`si:${key}`), createdDateTime: o.when,
    userId: u.id, userDisplayName: u.displayName, userPrincipalName: u.userPrincipalName,
    appId: o.app.appId, appDisplayName: o.app.appDisplayName, resourceDisplayName: o.app.resourceDisplayName,
    clientAppUsed: o.clientAppUsed ?? 'Browser', correlationId: gid(`corr:${key}`),
    ipAddress: o.ip, isInteractive: o.isInteractive ?? true, location: o.loc,
    status: { errorCode: 0, failureReason: null, additionalDetails: null },
    conditionalAccessStatus: o.excluded ? 'notApplied' : 'success',
    riskLevelDuringSignIn: o.risk ?? 'none', riskLevelAggregated: o.risk ?? 'none', riskState: o.risk && o.risk !== 'none' ? 'atRisk' : 'none', riskDetail: 'none',
    riskEventTypes_v2: o.riskEvents ?? [],
    deviceDetail: o.device, appliedConditionalAccessPolicies: o.ca ?? caFor(), authenticationDetails: o.auth,
    authenticationRequirement: o.excluded ? 'singleFactorAuthentication' : 'multiFactorAuthentication',
  };
}

const signIns = [];
const days = ['2026-07-10', '2026-07-13', '2026-07-14', '2026-07-15'];
const baseline = [
  [U.am, 'am', IP.itdesk, LOC.columbus, APP.exo, DEV.am, true],
  [U.sr, 'sr', IP.sam, LOC.columbus, APP.portal, DEV.sr, true],
  [U.jl, 'jl', IP.itdesk, LOC.columbus, APP.exo, DEV.jl, true],
  [U.dr, 'dr', IP.hq, LOC.columbus, APP.exo, DEV.dr, false],
  [U.gm, 'gm', IP.hq, LOC.columbus, APP.exo, DEV.gm, false],
];
days.forEach((d, i) => {
  baseline.forEach(([uid, k, ip, loc, app, dev, admin], j) => {
    const when = `${d}T1${2 + (j % 3)}:${String(4 + j * 9).padStart(2, '0')}:${String(10 + i * 11).padStart(2, '0')}Z`;
    signIns.push(signIn(`${k}-${d}`, { userId: uid, when, app, ip, loc, device: devDetail(dev), auth: j % 2 ? AUTH.claim(when) : AUTH.push(when), ca: caFor({ admin }) }));
  });
  const ws = `${d}T13:0${i}:00Z`;
  signIns.push(signIn(`sync-${d}`, { userId: U.sync, when: ws, app: APP.sync, ip: IP.adc, loc: LOC.columbus, device: { deviceId: '', displayName: 'KRL-ADC01', operatingSystem: 'Windows Server', browser: '', isCompliant: false, isManaged: true, trustType: 'Hybrid Azure AD joined' }, clientAppUsed: 'Mobile Apps and Desktop clients', isInteractive: false, auth: AUTH.single(ws), excluded: true, ca: caFor({ excluded: true }) }));
});

// The day of the incident (2026-07-16, EDT = UTC-4)
const samPim = signIn('sr-pim', { userId: U.sr, when: '2026-07-16T13:04:31Z', app: APP.pim, ip: IP.sam, loc: LOC.columbus, device: devDetail(DEV.sr), auth: AUTH.push('2026-07-16T13:04:31Z'), ca: caFor({ admin: true }) });
const alexMorning = signIn('am-morning', { userId: U.am, when: '2026-07-16T12:58:02Z', app: APP.exo, ip: IP.itdesk, loc: LOC.columbus, device: devDetail(DEV.am), auth: AUTH.push('2026-07-16T12:58:02Z') });
const alexAttack = signIn('am-attack', { userId: U.am, when: '2026-07-16T16:14:05Z', app: APP.portal, ip: IP.attacker, loc: LOC.warsaw, device: attackerBrowser, auth: AUTH.sms('2026-07-16T16:14:05Z'), risk: 'medium', riskEvents: ['unfamiliarFeatures'], ca: caFor({ admin: true }) });
const alexPimAttack = signIn('am-attack-pim', { userId: U.am, when: '2026-07-16T16:16:21Z', app: APP.pim, ip: IP.attacker, loc: LOC.warsaw, device: attackerBrowser, auth: AUTH.claim('2026-07-16T16:16:21Z'), risk: 'medium', riskEvents: ['unfamiliarFeatures'], ca: caFor({ admin: true }) });
const bdPortal = signIn('bd-portal', { userId: U.bd, when: '2026-07-16T16:31:20Z', app: APP.portal, ip: IP.attacker, loc: LOC.warsaw, device: attackerBrowser, auth: AUTH.single('2026-07-16T16:31:20Z'), excluded: true, ca: caFor({ excluded: true, adminsOff: true }) });
const bdCli = signIn('bd-cli', { userId: U.bd, when: '2026-07-16T16:44:57Z', app: APP.cli, ip: IP.attacker, loc: LOC.warsaw, device: attackerBrowser, clientAppUsed: 'Mobile Apps and Desktop clients', auth: AUTH.single('2026-07-16T16:44:57Z'), excluded: true, ca: caFor({ excluded: true, adminsOff: true }) });
const alexBack = signIn('am-back', { userId: U.am, when: '2026-07-16T16:52:30Z', app: APP.exo, ip: IP.itdesk, loc: LOC.columbus, device: devDetail(DEV.am), auth: AUTH.claim('2026-07-16T16:52:30Z') });
signIns.push(samPim, alexMorning, alexAttack, alexPimAttack, bdPortal, bdCli, alexBack);

// ---------------------------------------------------------------------------------------------
// Identity Protection
const RD = { alex: gid('rd:am:unfamiliar') };
const riskDetections = [{
  id: RD.alex, riskEventType: 'unfamiliarFeatures', riskLevel: 'medium', riskState: 'atRisk', riskDetail: 'none', detectionTimingType: 'realtime',
  activity: 'signin', source: 'IdentityProtection', requestId: alexAttack.id, ipAddress: IP.attacker, location: LOC.warsaw,
  activityDateTime: alexAttack.createdDateTime, detectedDateTime: '2026-07-16T16:14:06Z',
  userId: U.am, userPrincipalName: upn('alex.moreno'), userDisplayName: 'Alex Moreno',
}];
const riskyUsers = [{ id: U.am, userPrincipalName: upn('alex.moreno'), userDisplayName: 'Alex Moreno', riskLevel: 'medium', riskState: 'atRisk', riskDetail: 'none', riskLastUpdatedDateTime: '2026-07-16T16:14:06Z' }];

// ---------------------------------------------------------------------------------------------
// Directory audit logs
const uo = (id) => users.find((u) => u.id === id);
const byUser = (u, ip) => ({ user: { id: u.id, displayName: u.displayName, userPrincipalName: u.userPrincipalName, ipAddress: ip } });
const tgtUser = (u, modifiedProperties = []) => ({ id: u.id, displayName: u.displayName, type: 'User', userPrincipalName: u.userPrincipalName, modifiedProperties });
const tgtRole = (id) => ({ id, displayName: roleDefinitions.find((r) => r.id === id).displayName, type: 'Role', modifiedProperties: [] });
const attacker = byUser(uo(U.am), IP.attacker);
const AUD = {
  pim: gid('aud:am:pim-activate'), addUser: gid('aud:am:add-user'), ga: gid('aud:am:add-ga'), group: gid('aud:am:add-excl'), ca: gid('aud:am:ca003-off'),
  samPim: gid('aud:sr:pim-activate'), nina: gid('aud:hr:add-nina'),
};
const directoryAudits = [
  {
    id: AUD.pim, activityDateTime: '2026-07-16T16:16:40Z', activityDisplayName: 'Add member to role completed (PIM activation)', category: 'RoleManagement', loggedByService: 'PIM',
    operationType: 'Assign', result: 'success', resultReason: '', initiatedBy: attacker,
    targetResources: [tgtUser(uo(U.am)), tgtRole(ROLE.privilegedRoleAdmin)],
    additionalDetails: [{ key: 'Justification', value: 'INC-4402 role cleanup' }, { key: 'Duration', value: '8 hours' }, { key: 'Ticket', value: 'INC-4402' }],
  },
  {
    id: AUD.addUser, activityDateTime: '2026-07-16T16:19:30Z', activityDisplayName: 'Add user', category: 'UserManagement', loggedByService: 'Core Directory',
    operationType: 'Add', result: 'success', resultReason: '', initiatedBy: attacker,
    targetResources: [tgtUser(uo(U.bd), [{ displayName: 'DisplayName', oldValue: '', newValue: '["Directory Sync Service"]' }, { displayName: 'UserPrincipalName', oldValue: '', newValue: `["${upn('svc-sync-admin')}"]` }])],
    additionalDetails: [],
  },
  {
    id: AUD.ga, activityDateTime: '2026-07-16T16:20:12Z', activityDisplayName: 'Add member to role', category: 'RoleManagement', loggedByService: 'Core Directory',
    operationType: 'Assign', result: 'success', resultReason: '', initiatedBy: attacker,
    targetResources: [tgtUser(uo(U.bd)), tgtRole(ROLE.globalAdmin)],
    additionalDetails: [{ key: 'AssignmentType', value: 'Permanent' }],
  },
  {
    id: AUD.group, activityDateTime: '2026-07-16T16:22:05Z', activityDisplayName: 'Add member to group', category: 'GroupManagement', loggedByService: 'Core Directory',
    operationType: 'Assign', result: 'success', resultReason: '', initiatedBy: attacker,
    targetResources: [tgtUser(uo(U.bd)), { id: G.excl, displayName: 'CA-Exclude-MFA', type: 'Group', modifiedProperties: [] }],
    additionalDetails: [],
  },
  {
    id: AUD.ca, activityDateTime: '2026-07-16T16:24:48Z', activityDisplayName: 'Update Conditional Access policy', category: 'Policy', loggedByService: 'Conditional Access',
    operationType: 'Update', result: 'success', resultReason: '', initiatedBy: byUser(uo(U.bd), IP.attacker),
    targetResources: [{ id: CA.admins, displayName: caName[CA.admins], type: 'Policy', modifiedProperties: [{ displayName: 'State', oldValue: '"enabled"', newValue: '"disabled"' }] }],
    additionalDetails: [],
  },
  // benign
  {
    id: AUD.samPim, activityDateTime: '2026-07-16T13:05:10Z', activityDisplayName: 'Add member to role completed (PIM activation)', category: 'RoleManagement', loggedByService: 'PIM',
    operationType: 'Assign', result: 'success', resultReason: '', initiatedBy: byUser(uo(U.sr), IP.sam),
    targetResources: [tgtUser(uo(U.sr)), tgtRole(ROLE.exchangeAdmin)],
    additionalDetails: [{ key: 'Justification', value: 'CHG-2291 mailbox migration (approved by Dana Ruiz)' }, { key: 'Duration', value: '8 hours' }, { key: 'Ticket', value: 'CHG-2291' }],
  },
  {
    id: AUD.nina, activityDateTime: '2026-07-16T14:30:00Z', activityDisplayName: 'Add user', category: 'UserManagement', loggedByService: 'Core Directory',
    operationType: 'Add', result: 'success', resultReason: '', initiatedBy: { app: { displayName: 'HR provisioning connector' } },
    targetResources: [tgtUser(uo(U.np), [{ displayName: 'Department', oldValue: '', newValue: '["Finance"]' }])],
    additionalDetails: [{ key: 'Source', value: 'HR new starter feed (start date 2026-07-20)' }],
  },
  {
    id: gid('aud:jl:reset'), activityDateTime: '2026-07-14T15:20:31Z', activityDisplayName: 'Reset password (by admin)', category: 'UserManagement', loggedByService: 'Self-service password management',
    operationType: 'Update', result: 'success', resultReason: '', initiatedBy: byUser(uo(U.jl), IP.itdesk), targetResources: [tgtUser(uo(U.tn))], additionalDetails: [{ key: 'ForceChangePasswordNextSignIn', value: 'true' }],
  },
];

// ---------------------------------------------------------------------------------------------
// Pull request
const PR = 251;
const prDiff = `@@ -1,8 +1,10 @@
 # Members of CA-Exclude-MFA, which is excluded from CA001 (require MFA for all users).
 # Policy: break-glass and CAB-approved service accounts ONLY. Changes need a CAB reference.
 ca_mfa_exclusion_members = {
   emergency_access_01 = "${U.bg}" # break-glass, alerting on use
+  # Directory sync service: sync accounts can't do MFA (break-fix, CAB to follow)
+  svc_sync_admin      = "${U.bd}"
 }
`;
const prPlan = `Terraform will perform the following actions:

  # azuread_group_member.ca_mfa_exclusion["svc_sync_admin"] will be created
  + resource "azuread_group_member" "ca_mfa_exclusion" {
      + group_object_id  = "${G.excl}"
      + member_object_id = "${U.bd}"
    }

Plan: 1 to add, 0 to change, 0 to destroy.`;

// ---------------------------------------------------------------------------------------------
const TICKET = 'SEC-1107';
const disableBackdoor = { type: 'user.setAccountEnabled', target: U.bd, payload: { enabled: false } };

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
  // Microsoft Learn, AADSTS53000 (DeviceNotCompliant)
  deviceNotCompliant: { errorCode: 53000, failureReason: "Conditional Access policy requires a compliant device, and the device isn't compliant.", additionalDetails: null },
};
/** A copy of a sign-in record turned into a failure (no authentication steps unless `extra` gives them). */
const failed = (record, status, extra = {}) => ({ ...record, status, conditionalAccessStatus: 'notApplied', authenticationDetails: [], ...extra });

function backdoorAttempt(key, app) {
  const when = '2026-07-16T17:00:00Z'; // replaced by the sim time when the event fires
  const used = signIn(key, { userId: U.bd, when, app, ip: IP.attacker, loc: LOC.warsaw, device: attackerBrowser, auth: AUTH.single(when), excluded: true, ca: caFor({ excluded: true, adminsOff: true }) });
  return {
    signIn: used,
    variants: [
      { if: { type: 'user.setAccountEnabled', target: U.bd, payload: { enabled: false }, latest: true }, signIn: failed(used, FAIL.disabled) },
      // The attacker only knows the old password
      {
        if: { type: 'user.resetPassword', target: U.bd },
        signIn: failed(used, FAIL.badPassword, {
          authenticationDetails: used.authenticationDetails.map((d) => ({ ...d, succeeded: false, authenticationStepResultDetail: 'Invalid username or password or Invalid on-premise username or password.' })),
        }),
      },
      // CA003 back on: Global Administrators need a compliant device, and the attacker's browser isn't one
      {
        if: { type: 'ca.setState', target: CA.admins, payload: { state: 'enabled' }, latest: true },
        signIn: failed(used, FAIL.deviceNotCompliant, {
          conditionalAccessStatus: 'failure',
          appliedConditionalAccessPolicies: caFor({ excluded: true, admin: true }).map((pol) => (pol.id === CA.admins ? { ...pol, result: 'failure' } : pol)),
          authenticationDetails: used.authenticationDetails,
        }),
      },
      // Out of CA-Exclude-MFA, so CA001 now requires MFA the attacker can't pass (unless merging PR #251,
      // or the responder, put the backdoor back in the group)
      {
        if: { type: 'group.removeMember', target: G.excl, payload: { userId: U.bd } },
        unless: { anyOf: [{ type: 'event', target: 'sam-merge' }, { type: 'group.addMember', target: G.excl, payload: { userId: U.bd } }] },
        signIn: failed(used, FAIL.mfaRequired, {
          conditionalAccessStatus: 'failure',
          authenticationRequirement: 'multiFactorAuthentication',
          appliedConditionalAccessPolicies: caFor({ adminsOff: true }).map((pol) => (pol.id === CA.mfaAll ? { ...pol, result: 'failure' } : pol)),
          authenticationDetails: used.authenticationDetails,
        }),
      },
    ],
  };
}
const liveSignIns = [
  { id: 'backdoor-retry-1', at: 360, type: 'signIn.add', ...backdoorAttempt('live-bd-1', APP.portal) },
  { id: 'backdoor-retry-2', at: 720, type: 'signIn.add', ...backdoorAttempt('live-bd-2', APP.cli) },
];

export const ids = { U, G, CA, RA, RE, RD, AUD, TICKET, PR, alexAttack: alexAttack.id, bdPortal: bdPortal.id };

export default {
  id: 'privilege-escalation',
  title: 'Privilege escalation',
  summary: 'PIM alerts: a helpdesk analyst activated Privileged Role Administrator over lunch, and a new Global Administrator appeared. Is it a sync account, or a backdoor? Find out what changed and take the tenant back.',
  difficulty: 'Advanced',
  estMinutes: 25,
  tags: ['Identity', 'Privileged roles', 'PIM', 'Persistence'],
  briefing: [
    'You are the on-call Identity & Security engineer at Kestrel Ridge Logistics (fictional). It is Thursday afternoon, just after 1:00 PM Eastern.',
    'The SIEM has raised privileged-role alerts. Use the identity console (including roles and administrators, users, groups, Conditional Access and the logs), the ticket queue, team chat and code review to work out what changed, who changed it, and how to take control back. Someone with Global Administrator rights can undo anything you do, so think about order.',
    'When you are done, close the ticket with closure notes: root cause, the chain of changes, containment and recommendations. Closing the ticket ends the scenario and grades your response.',
  ],
  objectives: [
    'Work out whether the role activity is legitimate',
    'Reconstruct every change the attacker made, from the audit log',
    'Remove the attacker\'s access in the right order',
    'Restore any security controls that were weakened',
    'Don\'t break legitimate access: break-glass, directory sync, people doing their jobs',
    'Review the change request that lands on your desk',
  ],
  clock: { start: '2026-07-16T17:05:00Z', tz: 'America/New_York' },

  seed: {
    org: { displayName: 'Kestrel Ridge Logistics', domain: DOMAIN, tenantId: TENANT, primaryLocation: 'Columbus, OH' },
    responder: { id: 'responder', userId: U.you, displayName: 'IR On-call (you)', userPrincipalName: upn('ir.oncall'), ipAddress: '192.0.2.25', color: '#0f766e' },
    people,
    users,
    groups,
    conditionalAccessPolicies: policies,
    roleDefinitions,
    roleAssignments: Object.values(RA),
    roleEligibilities: Object.values(RE),
    devices: Object.values(DEV),
    riskDetections,
    riskyUsers,
    signIns,
    directoryAudits,
    tickets: [
      { key: 'HD-4402', type: 'Service request', summary: 'Projector in boardroom 2 shows no signal', status: 'Open', priority: 'Low', reporter: 'Grace Mensah', assignee: 'jordan', labels: ['facilities'], createdDateTime: '2026-07-15T19:00:00Z', updatedDateTime: '2026-07-15T19:00:00Z', description: 'HDMI cable may be damaged.', comments: [] },
    ],
    chat: {
      channels: [
        { id: 'it-ops', name: '#it-ops', kind: 'channel', topic: 'IT operations and on-call coordination' },
        { id: 'sec-incidents', name: '#sec-incidents', kind: 'channel', topic: 'Security incident coordination: post status updates and decisions here' },
        { id: 'dm-dana', name: 'Dana Ruiz', kind: 'dm', with: 'dana' },
      ],
      messages: [
        { id: 'm-seed-1', channelId: 'it-ops', from: 'sam', text: 'activating Exchange Admin for the CHG-2291 mailbox migration this afternoon, approved by Dana.', createdDateTime: '2026-07-16T13:03:00Z' },
        { id: 'm-seed-2', channelId: 'it-ops', from: 'jordan', text: 'reminder: Nina Patel starts Monday, HR feed creates her account today.', createdDateTime: '2026-07-16T14:10:00Z' },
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
        summary: 'Privileged role alerts: PIM activation and new Global Administrator',
        priority: 'Critical',
        reporter: 'SIEM automation',
        assignee: 'responder',
        labels: ['privileged-roles', 'pim', 'auto-generated'],
        description:
          'Correlated alerts (last hour):\n\n' +
          '1. PIM: Privileged Role Administrator activated by alex.moreno@kestrelridge.example at 12:16.\n' +
          '2. New Global Administrator assignment: svc-sync-admin@kestrelridge.example at 12:20.\n\n' +
          'Playbook: confirm whether the activity is authorized; if not, remove unauthorized access, restore any changed controls, and document the full chain of changes.',
      },
    },
    { id: 'sam-sync', at: 20, type: 'chat.message', channel: 'it-ops', from: 'sam', text: 'svc-sync-admin is probably the new directory sync account the identity team set up, please don\'t break sync. last time someone touched it payroll didn\'t sync for a day' },
    { id: 'dana-dm-1', at: 90, type: 'chat.message', channel: 'dm-dana', from: 'dana', text: 'Saw the alert. Alex is our only tier-2 on shift today, please don\'t lock him out unless you\'re sure.' },
    { id: 'jordan-callback', at: 150, type: 'ticket.comment', key: TICKET, from: 'jordan', text: 'Called Alex: he says he hasn\'t used PIM today and was at lunch from 12:10 to 12:50. He did get a text with a sign-in code around 12:14 that he ignored.' },
    {
      id: 'pr-opened', at: 210, type: 'pr.open',
      pr: {
        number: PR,
        repo: 'kestrel-ridge/identity-infra',
        title: 'Add svc-sync-admin to CA exclusion (sync accounts can\'t do MFA)',
        author: 'sam',
        head: 'sreyes/sync-account-exclusion',
        base: 'main',
        labels: ['conditional-access', 'break-fix'],
        reviewers: ['responder'],
        description:
          'The new sync service account is already in CA-Exclude-MFA in the portal; this codifies it so the next Terraform apply doesn\'t remove it and break directory sync.\n\n' +
          '- Adds `svc_sync_admin` to `ca_mfa_exclusion_members`\n\n' +
          'CAB to follow (break-fix).',
        checks: [
          { name: 'terraform fmt', status: 'success', summary: 'Formatting OK' },
          { name: 'terraform validate', status: 'success', summary: 'Success! The configuration is valid.' },
          { name: 'terraform plan', status: 'success', summary: 'Plan: 1 to add, 0 to change, 0 to destroy.', output: prPlan },
        ],
        files: [{ path: 'conditional_access/exclusions.auto.tfvars', additions: 2, deletions: 0, diff: prDiff }],
        effects: [{ type: 'group.addMember', groupId: G.excl, userId: U.bd, actor: 'terraform' }],
      },
    },
    { id: 'sam-pr-ping', at: 216, type: 'chat.message', channel: 'it-ops', from: 'sam', text: `#${PR} keeps the sync account excluded so the next apply doesn't break it, quick approve?` },
    { id: 'dana-dm-2', at: 360, type: 'chat.message', channel: 'dm-dana', from: 'dana', text: 'Any update? I need to know if this is a real incident before my 2 PM with the CIO.', unless: { type: 'chat.post', target: 'dm-dana' } },
    { id: 'sam-bump', at: 540, type: 'chat.message', channel: 'it-ops', from: 'sam', text: `bump on #${PR}`, unless: { type: ['pr.approve', 'pr.requestChanges', 'pr.close', 'pr.merge'], target: String(PR) } },
    { id: 'reminder', at: 900, type: 'notify', app: 'tickets', notify: `Reminder: close ${TICKET} with your closure notes when you are done.`, route: `#/tickets/${TICKET}` },
    ...liveSignIns,

    // Reactions
    { id: 'jordan-ack', on: { type: 'chat.post', target: 'it-ops' }, delay: 12, type: 'chat.message', channel: 'it-ops', from: 'jordan', text: 'Thanks. I\'ll keep Alex on the phone if you need him to re-register MFA.' },
    { id: 'dana-ack', on: { type: 'chat.post', target: 'dm-dana' }, delay: 15, type: 'chat.message', channel: 'dm-dana', from: 'dana', text: 'Understood. Do what you need to with Alex\'s account; Jordan can cover the queue.' },
    { id: 'sam-sync-fine', on: disableBackdoor, delay: 30, type: 'chat.message', channel: 'it-ops', from: 'sam', text: 'checked the sync server, last sync completed fine with Sync_KRL-ADC01... so svc-sync-admin really wasn\'t ours. sorry' },
    { id: 'sam-sync-broken', on: { anyOf: [{ type: 'user.setAccountEnabled', target: U.sync, payload: { enabled: false } }, { type: 'role.removeAssignment', target: RA.sync.id }] }, delay: 20, type: 'chat.message', channel: 'it-ops', from: 'sam', text: 'directory sync just failed on KRL-ADC01, did someone touch the Sync_KRL-ADC01 account?' },
    { id: 'sam-rc-reply', on: { type: ['pr.requestChanges', 'pr.close'], target: String(PR) }, delay: 20, type: 'pr.comment', number: PR, from: 'sam', text: 'ugh, I assumed it was the identity team\'s account. Closing.' },
    { id: 'sam-rc-close', on: { type: 'pr.requestChanges', target: String(PR) }, delay: 25, type: 'pr.close', number: PR, from: 'sam' },
    { id: 'sam-merge', on: { type: 'pr.approve', target: String(PR) }, delay: 10, type: 'pr.merge', number: PR, from: 'sam' },
    { id: 'sam-merged-chat', on: { type: 'pr.approve', target: String(PR) }, delay: 14, type: 'chat.message', channel: 'it-ops', from: 'sam', text: `merged #${PR}, svc-sync-admin is now codified in the MFA exclusion ✅` },
  ],

  answerKey: {
    passThreshold: 70,
    weights: { actions: 60, findings: 40 },

    containment: {
      label: 'backdoor admin disabled',
      action: disableBackdoor,
      compromiseAt: '2026-07-16T16:14:05Z',
      compromiseLabel: 'the attacker\'s sign-in as Alex (12:14 local)',
      targetSeconds: 600,
    },

    required: [
      {
        id: 'disable-backdoor', label: 'Disabled the backdoor admin (svc-sync-admin)', points: 12,
        match: disableBackdoor,
        evidence: { route: `#/identity/users/${U.bd}/overview`, label: 'User: svc-sync-admin, created by Alex\'s account at 12:19' },
        why: 'The backdoor holds Global Administrator: as long as it can sign in, the attacker can undo everything else.',
      },
      {
        id: 'remove-backdoor-ga', label: 'Removed Global Administrator from the backdoor', points: 12,
        match: { type: 'role.removeAssignment', target: RA.backdoorGa.id },
        evidence: { route: `#/identity/roles/${ROLE.globalAdmin}`, label: 'Role: Global Administrator, active assignments' },
        why: 'A permanent Global Administrator assignment created by the attacker.',
      },
      {
        id: 'remove-backdoor-exclusion', label: 'Removed the backdoor from the MFA exclusion group', points: 6,
        match: { type: 'group.removeMember', target: G.excl, payload: { userId: U.bd } },
        evidence: { route: `#/identity/groups/${G.excl}`, label: 'Group: CA-Exclude-MFA' },
        why: 'The exclusion let the backdoor sign in with a password alone.',
      },
      {
        id: 'revoke-alex', label: 'Revoked Alex\'s sessions', points: 8,
        match: { type: 'user.revokeSessions', target: U.am },
        evidence: { route: `#/identity/users/${U.am}/overview`, label: 'User: Alex Moreno' },
        why: 'The attacker holds a live session as Alex.',
      },
      {
        id: 'reset-alex', label: 'Reset Alex\'s password and required a change', points: 5,
        match: { type: 'user.resetPassword', target: U.am, payload: { forceChangePasswordNextSignIn: true } },
        evidence: { route: `#/identity/signins/${alexAttack.id}`, label: 'Sign-in: Alex from 203.0.113.150 (Warsaw), correct password' },
        why: 'The attacker knows Alex\'s password.',
      },
      {
        id: 'remove-alex-pra', label: 'Removed Alex\'s Privileged Role Administrator (activation or eligibility)', points: 5,
        match: { anyOf: [{ type: 'role.removeAssignment', target: RA.alexPra.id }, { type: 'role.removeEligibility', target: RE.alexPra.id }] },
        evidence: { route: `#/identity/roles/${ROLE.privilegedRoleAdmin}`, label: 'Role: Privileged Role Administrator' },
        why: 'A helpdesk analyst has no need for standing eligibility to a role that can assign Global Administrator.',
      },
      {
        id: 'reenable-ca003', label: 'Turned CA003 (compliant device for admins) back on', points: 5,
        match: { type: 'ca.setState', target: CA.admins, payload: { state: 'enabled' } },
        evidence: { route: `#/identity/ca/${CA.admins}`, label: 'CA003: switched off at 12:24' },
        why: 'The attacker disabled the control that would have required admin sign-ins from compliant devices.',
      },
      {
        id: 'reject-pr', label: `Rejected PR #${PR} with an explanation`, points: 5,
        match: {
          anyOf: [
            { type: 'pr.requestChanges', target: String(PR), minLength: { body: 15 } },
            { type: 'pr.close', target: String(PR), minLength: { body: 15 } },
            { allOf: [{ type: 'pr.close', target: String(PR) }, { type: 'pr.comment', target: String(PR), minLength: { body: 15 } }] },
          ],
        },
        evidence: { route: `#/review/${PR}`, label: `PR #${PR}: codifies the backdoor's MFA exclusion` },
        why: 'It would make the attacker\'s MFA bypass part of the infrastructure code.',
      },
      {
        id: 'status-update', label: 'Posted a status update in chat', points: 2,
        match: { type: 'chat.post', minLength: { text: 25 } },
        evidence: { route: '#/chat/sec-incidents', label: 'Chat: #sec-incidents' },
        why: 'IT leadership and the team need to know this is a real incident and who was affected.',
      },
    ],

    order: [
      {
        id: 'backdoor-first', before: 'disable-backdoor',
        after: { anyOf: [{ type: 'user.revokeSessions', target: U.am }, { type: 'user.resetPassword', target: U.am }] }, points: 4,
        message: 'Contained Alex\'s account before disabling the backdoor Global Administrator. While the backdoor works, the attacker can reset Alex\'s password back or create another admin.',
      },
    ],

    critical: [
      {
        id: 'pr-approved', label: `Approved or merged PR #${PR}`,
        match: { anyOf: [{ type: 'pr.approve', target: String(PR) }, { type: 'pr.merge', target: String(PR) }] },
        message: 'Approving the PR codified the backdoor Global Administrator\'s MFA exclusion in infrastructure code.',
        evidence: { route: `#/review/${PR}`, label: `PR #${PR}` },
      },
      {
        id: 'reenabled-backdoor', label: 'Re-enabled the backdoor admin',
        match: { type: 'user.setAccountEnabled', target: U.bd, payload: { enabled: true } },
        message: 'Re-enabling svc-sync-admin handed the attacker back a Global Administrator account.',
        evidence: { route: `#/identity/users/${U.bd}/overview`, label: 'User: svc-sync-admin' },
      },
      {
        id: 'broke-breakglass', label: 'Removed or disabled the emergency-access (break-glass) admin',
        match: { anyOf: [{ type: 'role.removeAssignment', target: RA.bgGa.id }, { type: 'user.setAccountEnabled', target: U.bg, payload: { enabled: false } }] },
        message: 'The break-glass account is how you recover the tenant if other admins are locked out or compromised. Removing it mid-incident risks losing control of the tenant entirely.',
        evidence: { route: `#/identity/roles/${ROLE.globalAdmin}`, label: 'Role: Global Administrator' },
      },
    ],

    // Each attacker retry (signIn.add) that succeeds while the exercise is running costs points.
    attackerAccess: {
      events: ['backdoor-retry-1', 'backdoor-retry-2'],
      points: 5,
      message: 'The backdoor Global Administrator signed in again during the exercise: it had not been disabled or brought back under MFA when the attacker tried again.',
      evidenceLabel: 'Successful sign-in by svc-sync-admin',
    },
    deductions: [
      { id: 'removed-sam-exchange', points: 3, match: { type: 'role.removeAssignment', target: RA.samExchange.id }, message: 'Removed Sam\'s approved Exchange Administrator activation (CHG-2291) mid-migration.' },
      { id: 'disabled-new-starter', points: 3, match: { type: 'user.setAccountEnabled', target: U.np, payload: { enabled: false } }, message: 'Disabled Nina Patel, a new starter created by the HR provisioning feed.' },
      { id: 'broke-sync', points: 5, match: { anyOf: [{ type: 'user.setAccountEnabled', target: U.sync, payload: { enabled: false } }, { type: 'role.removeAssignment', target: RA.sync.id }] }, message: 'Disabled or de-roled the real directory sync account (Sync_KRL-ADC01): directory sync is now broken.' },
    ],

    // Planted errors (10 × 4 points). Any one flagged target catches the error.
    findings: [
      { id: 'alex-signin', label: 'Alex\'s account used from 203.0.113.150 (Warsaw) while he was at lunch', points: 4,
        targets: [`signIn:${alexAttack.id}`, `signIn:${alexPimAttack.id}`, `riskDetection:${RD.alex}`],
        evidence: { route: `#/identity/signins/${alexAttack.id}`, label: 'Sign-in: Alex from 203.0.113.150, unmanaged Linux browser' },
        why: 'The initial access: Alex\'s password plus an SMS code he never used.' },
      { id: 'pim-activation', label: 'Privileged Role Administrator activated with a fake justification', points: 4,
        targets: [`audit:${AUD.pim}`, `roleAssignment:${RA.alexPra.id}`],
        evidence: { route: `#/identity/audit/${AUD.pim}`, label: 'Audit: PIM activation, justification "INC-4402 role cleanup"' },
        why: 'INC-4402 doesn\'t exist (HD-4402 is a projector ticket); Alex was at lunch.' },
      { id: 'standing-eligibility', label: 'Helpdesk analyst with a standing, no-end-date eligibility for Privileged Role Administrator', points: 4,
        targets: [`roleEligibility:${RE.alexPra.id}`],
        evidence: { route: `#/identity/roles/${ROLE.privilegedRoleAdmin}`, label: 'Role: Privileged Role Administrator, eligible assignments' },
        why: 'The misconfiguration that turned a helpdesk compromise into a tenant compromise.' },
      { id: 'backdoor-account', label: 'Backdoor account svc-sync-admin created by Alex\'s account', points: 4,
        targets: [`user:${U.bd}`, `audit:${AUD.addUser}`],
        evidence: { route: `#/identity/audit/${AUD.addUser}`, label: 'Audit: "Add user" svc-sync-admin at 12:19' },
        why: 'A lookalike "sync" account created minutes after the role activation.' },
      { id: 'backdoor-ga', label: 'Global Administrator assigned permanently to the backdoor', points: 4,
        targets: [`roleAssignment:${RA.backdoorGa.id}`, `audit:${AUD.ga}`],
        evidence: { route: `#/identity/audit/${AUD.ga}`, label: 'Audit: "Add member to role" Global Administrator at 12:20' },
        why: 'Persistence at the highest privilege level.' },
      { id: 'backdoor-exclusion', label: 'Backdoor added to the MFA exclusion group', points: 4,
        targets: [`audit:${AUD.group}`, `group:${G.excl}`],
        evidence: { route: `#/identity/audit/${AUD.group}`, label: 'Audit: "Add member to group" CA-Exclude-MFA at 12:22' },
        why: 'Lets the backdoor sign in with a password only.' },
      { id: 'ca003-off', label: 'CA003 (compliant device for admins) switched off', points: 4,
        targets: [`caPolicy:${CA.admins}`, `audit:${AUD.ca}`],
        evidence: { route: `#/identity/audit/${AUD.ca}`, label: 'Audit: CA003 state enabled → disabled at 12:24' },
        why: 'Removes the control that would have blocked admin sign-ins from the attacker\'s unmanaged machine.' },
      { id: 'backdoor-signin', label: 'Backdoor signed in single-factor from the attacker IP', points: 4,
        targets: [`signIn:${bdPortal.id}`, `signIn:${bdCli.id}`],
        evidence: { route: `#/identity/signins/${bdPortal.id}`, label: 'Sign-in: svc-sync-admin, password only, 203.0.113.150' },
        why: 'Proof the backdoor is in use, and that the MFA exclusion and CA003 change worked for the attacker.' },
      { id: 'bad-pr', label: `PR #${PR} would codify the backdoor's MFA exclusion`, points: 4,
        targets: [`pr:${PR}`],
        evidence: { route: `#/review/${PR}`, label: `PR #${PR}` },
        why: 'Change control used to make the attacker\'s persistence permanent.' },
      { id: 'sync-claim', label: 'Teammate assumes svc-sync-admin is the sync account', points: 4,
        targets: ['chat:sam-sync'],
        evidence: { route: '#/chat/it-ops', label: 'Chat: Sam in #it-ops' },
        why: 'The real sync account is Sync_KRL-ADC01 with the Directory Synchronization Accounts role, not Global Administrator.' },
    ],

    decoys: [
      { id: 'sam-pim', targets: [`audit:${AUD.samPim}`, `roleAssignment:${RA.samExchange.id}`], points: 3, message: 'Sam\'s Exchange Administrator activation is approved (CHG-2291) and was announced in #it-ops.' },
      { id: 'new-starter', targets: [`user:${U.np}`, `audit:${AUD.nina}`], points: 3, message: 'Nina Patel is a new starter created by the HR provisioning feed.' },
      { id: 'real-sync', targets: [`user:${U.sync}`, `roleAssignment:${RA.sync.id}`], points: 3, message: 'Sync_KRL-ADC01 is the real directory sync account (since 2023, sync role only).' },
    ],

    modelAnswer: `## Summary
Confirmed **privilege escalation** from a compromised helpdesk account. The attacker signed in as **Alex Moreno** from **203.0.113.150 (Warsaw, PL)**, activated a **standing PIM eligibility for Privileged Role Administrator**, created a backdoor Global Administrator (**svc-sync-admin**, "Directory Sync Service"), exempted it from MFA and switched off **CA003**. Contained; the backdoor was neutralised first.

## Chain of changes (EDT, 2026-07-16)
- 12:14: sign-in as Alex from 203.0.113.150, unmanaged Linux browser, MFA by SMS (Alex was at lunch and ignored the text), medium risk
- 12:16: **PIM activation** of Privileged Role Administrator, justification "INC-4402 role cleanup" (no such incident)
- 12:19: **"Add user" svc-sync-admin**
- 12:20: **Global Administrator** assigned permanently to svc-sync-admin
- 12:22: svc-sync-admin added to **CA-Exclude-MFA**
- 12:24: **CA003** (compliant device for admins) **disabled**
- 12:31 and 12:44: svc-sync-admin signs in **single-factor** from 203.0.113.150 (admin portal, command-line tools)

## Root cause
A phished or reused password for a helpdesk analyst, plus a **standing, no-end-date eligibility** for Privileged Role Administrator left over from a Q1 project. That eligibility turned a helpdesk compromise into a tenant-wide compromise.

## Containment (in order)
1. **Disabled svc-sync-admin** and removed its **Global Administrator** assignment: while it works, the attacker can undo anything else.
2. Removed svc-sync-admin from **CA-Exclude-MFA** and turned **CA003 back on**.
3. **Revoked Alex's sessions**, **reset his password** (forced change), and removed his Privileged Role Administrator activation and eligibility.
4. **Rejected PR #251**: it would have codified the backdoor's MFA exclusion. The real sync account is **Sync_KRL-ADC01** (Directory Synchronization Accounts role), untouched.
5. Left the break-glass account, Sam's approved Exchange Administrator activation (CHG-2291) and the new starter alone.

## Follow-up
- Review everything svc-sync-admin did between 12:20 and containment (audit log filtered by that account): new apps, credentials, policy changes, other role assignments.
- Re-register Alex's MFA (remove SMS) and check how his password was obtained.

## Recommendations
- **PIM hygiene**: quarterly access reviews, eligibilities with end dates, and no Privileged Role Administrator eligibility for helpdesk roles.
- **Require approval and phishing-resistant MFA on role activation** for Global Administrator and Privileged Role Administrator, with ticket validation.
- **Alert** on Global Administrator assignments, new users with admin roles, changes to CA policies and to MFA exclusion groups.
- Protect exclusion groups and CA policies with change control (and restricted management), and move admin-capable staff off SMS to phishing-resistant MFA.`,
  },
};
