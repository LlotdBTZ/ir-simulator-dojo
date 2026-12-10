// Scenario 8: Device code phishing
//
// Everything here is fictional: company, people, tenant, devices, domains and IP addresses (RFC 5737
// documentation ranges only; domains use the reserved .example TLD). Records follow Microsoft Graph
// resource shapes: user, group, conditionalAccessPolicy (conditions.authenticationFlows.transferMethods),
// signIn (including the beta properties authenticationProtocol and originalTransferMethod), device,
// directoryAudit and riskyUser. Error codes follow the Microsoft Learn error-code reference.
//
// Modelling note: Microsoft Learn doesn't say which IP an interactive device code sign-in records. This
// scenario logs it at the victim's usual location, so nothing in the case depends on that IP; the
// evidence is the protocol, the app, the report-only Conditional Access result and the token use after.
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
const plusSec = (iso, s) => new Date(Date.parse(iso) + s * 1000).toISOString().replace('.000Z', 'Z');

// ---------------------------------------------------------------------------------------------
// People (EST = UTC-5 on this date)
const U = {
  you: gid('user:ir.oncall'), sr: gid('user:sam.reyes'), jl: gid('user:jordan.lee'), dr: gid('user:dana.ruiz'),
  gm: gid('user:grace.mensah'), tn: gid('user:tomas.novak'), oc: gid('user:owen.clarke'), mh: gid('user:maya.holt'),
  ht: gid('user:hiro.tanaka'), rooms: gid('user:rooms-boardroom'), bg: gid('user:emergency.access01'),
};
const IP = { hq: '198.51.100.10', itdesk: '198.51.100.31', dallas: '198.51.100.44', attacker: '203.0.113.200' };
const LOC = {
  columbus: { city: 'Columbus', state: 'Ohio', countryOrRegion: 'US', geoCoordinates: { latitude: 39.9612, longitude: -82.9988 } },
  dallas: { city: 'Dallas', state: 'Texas', countryOrRegion: 'US', geoCoordinates: { latitude: 32.7767, longitude: -96.797 } },
  riga: { city: 'Riga', state: 'Riga', countryOrRegion: 'LV', geoCoordinates: { latitude: 56.9496, longitude: 24.1052 } },
};
const people = [
  { id: 'jordan', userId: U.jl, displayName: 'Jordan Lee', title: 'Service Desk Analyst', color: '#2563eb', userPrincipalName: upn('jordan.lee') },
  { id: 'sam', userId: U.sr, displayName: 'Sam Reyes', title: 'Systems Engineer, IT Ops', color: '#0d9488', userPrincipalName: upn('sam.reyes') },
  { id: 'dana', userId: U.dr, displayName: 'Dana Ruiz', title: 'IT Director', color: '#a21caf', userPrincipalName: upn('dana.ruiz') },
  { id: 'hiro', userId: U.ht, displayName: 'Hiro Tanaka', title: 'Network Engineer', color: '#4f46e5', userPrincipalName: upn('hiro.tanaka') },
  { id: 'tomas', userId: U.tn, displayName: 'Tomas Novak', title: 'Account Executive', color: '#b45309', userPrincipalName: upn('tomas.novak') },
  { id: 'terraform', displayName: 'identity-infra pipeline', title: 'Service principal', color: '#475569', app: 'identity-infra-terraform (service principal)' },
];
function user(id, local, displayName, jobTitle, department, extra = {}) {
  return {
    id, userPrincipalName: upn(local), mail: upn(local), displayName, jobTitle, department,
    officeLocation: 'Columbus HQ', usageLocation: 'US', userType: 'Member', accountEnabled: true,
    createdDateTime: '2023-02-06T15:20:00Z', lastPasswordChangeDateTime: '2026-10-05T14:02:11Z', signInSessionsValidFromDateTime: '2026-10-05T14:02:11Z',
    authenticationMethods: [
      { id: gid(`am:${local}:pw`), '@odata.type': '#microsoft.graph.passwordAuthenticationMethod', createdDateTime: '2026-10-05T14:02:11Z' },
      { id: gid(`am:${local}:app`), '@odata.type': '#microsoft.graph.microsoftAuthenticatorAuthenticationMethod', displayName: 'iPhone 15', deviceTag: 'SoftwareTokenActivated', phoneAppVersion: '6.9.9', createdDateTime: '2025-02-10T14:00:00Z' },
    ],
    ...extra,
  };
}
const users = [
  user(U.you, 'ir.oncall', 'IR On-call (you)', 'Identity & Security Engineer', 'Information Security'),
  user(U.sr, 'sam.reyes', 'Sam Reyes', 'Systems Engineer', 'IT Operations'),
  user(U.jl, 'jordan.lee', 'Jordan Lee', 'Service Desk Analyst', 'IT Operations'),
  user(U.dr, 'dana.ruiz', 'Dana Ruiz', 'IT Director', 'IT Operations'),
  user(U.gm, 'grace.mensah', 'Grace Mensah', 'Financial Analyst', 'Finance'),
  user(U.tn, 'tomas.novak', 'Tomas Novak', 'Account Executive', 'Sales', { officeLocation: 'Dallas Branch' }),
  user(U.oc, 'owen.clarke', 'Owen Clarke', 'Sales Manager', 'Sales'),
  user(U.mh, 'maya.holt', 'Maya Holt', 'Marketing Manager', 'Marketing'),
  user(U.ht, 'hiro.tanaka', 'Hiro Tanaka', 'Network Engineer', 'IT Operations'),
  user(U.rooms, 'rooms-boardroom', 'Boardroom (Teams Room)', 'Meeting room', 'Facilities', {
    officeLocation: 'Columbus HQ', createdDateTime: '2024-03-04T15:00:00Z',
    authenticationMethods: [{ id: gid('am:rooms:pw'), '@odata.type': '#microsoft.graph.passwordAuthenticationMethod', createdDateTime: '2024-03-04T15:00:00Z' }],
  }),
  user(U.bg, 'emergency.access01', 'Emergency Access 01', null, null, {
    officeLocation: null, createdDateTime: '2021-11-02T16:00:00Z',
    authenticationMethods: [{ id: gid('am:bg:pw'), '@odata.type': '#microsoft.graph.passwordAuthenticationMethod', createdDateTime: '2025-11-03T16:00:00Z' }, { id: gid('am:bg:fido'), '@odata.type': '#microsoft.graph.fido2AuthenticationMethod', displayName: 'Security key (safe A)', model: 'FIDO2 key', createdDateTime: '2025-11-03T16:05:00Z' }],
  }),
];
const G = { all: gid('group:all-staff'), itops: gid('group:it-operations'), fin: gid('group:finance'), sales: gid('group:sales'), dcAllowed: gid('group:ca-devicecode-allowed') };
const group = (id, displayName, description, members, extra = {}) => ({ id, displayName, description, securityEnabled: true, mailEnabled: false, groupTypes: [], createdDateTime: '2022-01-10T12:00:00Z', members, ...extra });
const groups = [
  group(G.all, 'All Staff', 'All employees', users.filter((u) => ![U.bg, U.rooms].includes(u.id)).map((u) => u.id)),
  group(G.itops, 'IT Operations', 'IT Ops and service desk', [U.sr, U.jl, U.dr, U.you, U.ht]),
  group(G.fin, 'Finance', 'Finance department', [U.gm]),
  group(G.sales, 'Sales', 'Sales department', [U.tn, U.oc]),
  group(G.dcAllowed, 'CA-DeviceCode-Allowed', 'Documented exceptions to CA005 (device code flow): meeting room devices that sign in with a code. CAB-2405.', [U.rooms], { isManagedByCode: true }),
];

// ---------------------------------------------------------------------------------------------
// Conditional Access: CA005 has been in report-only since it was created
const CA = { mfaAll: gid('ca:001'), deviceCode: gid('ca:005') };
const policies = [
  {
    id: CA.mfaAll, displayName: 'CA001: Require MFA for all users', state: 'enabled', createdDateTime: '2023-03-01T15:00:00Z', modifiedDateTime: '2025-12-30T12:10:00Z',
    conditions: { users: { includeUsers: ['All'], excludeUsers: [U.bg], includeGroups: [], excludeGroups: [], includeRoles: [], excludeRoles: [] }, applications: { includeApplications: ['All'], excludeApplications: [] }, clientAppTypes: ['all'], locations: null, signInRiskLevels: [], userRiskLevels: [] },
    grantControls: { operator: 'OR', builtInControls: ['mfa'] },
  },
  {
    id: CA.deviceCode, displayName: 'CA005: Block device code flow', state: 'enabledForReportingButNotEnforced', createdDateTime: '2026-08-18T14:00:00Z', modifiedDateTime: '2026-08-18T14:00:00Z',
    conditions: {
      users: { includeUsers: ['All'], excludeUsers: [U.bg], includeGroups: [], excludeGroups: [G.dcAllowed], includeRoles: [], excludeRoles: [] },
      applications: { includeApplications: ['All'], excludeApplications: [] }, clientAppTypes: ['all'], locations: null, signInRiskLevels: [], userRiskLevels: [],
      authenticationFlows: { transferMethods: 'deviceCodeFlow' },
    },
    grantControls: { operator: 'OR', builtInControls: ['block'] },
  },
];
const caName = Object.fromEntries(policies.map((p) => [p.id, p.displayName]));
/** CA results for a sign-in: CA005 (report-only) would have blocked any device code sign-in outside the exception group. */
const caFor = ({ deviceCode = false, excepted = false, ca005 = 'reportOnly' } = {}) => [
  { id: CA.mfaAll, displayName: caName[CA.mfaAll], enforcedGrantControls: ['Mfa'], enforcedSessionControls: [], result: 'success' },
  {
    id: CA.deviceCode, displayName: caName[CA.deviceCode], enforcedGrantControls: deviceCode && !excepted ? ['Block'] : [], enforcedSessionControls: [],
    result: !deviceCode || excepted ? (ca005 === 'on' ? 'notApplied' : 'reportOnlyNotApplied') : ca005 === 'on' ? 'failure' : 'reportOnlyFailure',
  },
];

// ---------------------------------------------------------------------------------------------
// Devices: the attacker registered one to Grace
const corp = (name, owner) => ({
  id: gid(`devobj:${name}`), deviceId: gid(`dev:${name}`), displayName: name, operatingSystem: 'Windows', operatingSystemVersion: '10.0.26100',
  trustType: 'AzureAd', accountEnabled: true, isCompliant: true, isManaged: true, registrationDateTime: '2025-02-03T15:00:00Z', approximateLastSignInDateTime: '2026-12-01T13:30:00Z', registeredOwners: [owner],
});
const DEV = {
  gm: corp('KRL-FIN-LT0150', U.gm), tn: corp('KRL-SLS-LT0188', U.tn), ht: corp('KRL-IT-WS0031', U.ht),
  rogue: {
    id: gid('devobj:DESKTOP-7QK2L9F'), deviceId: gid('dev:DESKTOP-7QK2L9F'), displayName: 'DESKTOP-7QK2L9F', operatingSystem: 'Windows', operatingSystemVersion: '10.0.19045',
    trustType: 'Workplace', accountEnabled: true, isCompliant: false, isManaged: false,
    registrationDateTime: '2026-12-01T13:58:12Z', approximateLastSignInDateTime: '2026-12-01T14:41:20Z', registeredOwners: [U.gm],
  },
  rooms: { id: gid('devobj:KRL-ROOM-BOARD'), deviceId: gid('dev:KRL-ROOM-BOARD'), displayName: 'KRL-ROOM-BOARD', operatingSystem: 'Windows', operatingSystemVersion: '10.0.22631', trustType: 'AzureAd', accountEnabled: true, isCompliant: true, isManaged: true, registrationDateTime: '2024-03-04T15:30:00Z', approximateLastSignInDateTime: '2026-12-01T12:55:00Z', registeredOwners: [U.rooms] },
};

// ---------------------------------------------------------------------------------------------
// Sign-in logs
const APP = {
  exo: { appDisplayName: 'Office 365 Exchange Online', appId: gid('app:exo'), resourceDisplayName: 'Office 365 Exchange Online' },
  office: { appDisplayName: 'Microsoft Office', appId: gid('app:office'), resourceDisplayName: 'Microsoft Graph' },
  teams: { appDisplayName: 'Microsoft Teams', appId: gid('app:teams'), resourceDisplayName: 'Microsoft Teams Services' },
  cli: { appDisplayName: 'Directory command-line tools', appId: gid('app:cli'), resourceDisplayName: 'Directory admin API' },
  drs: { appDisplayName: 'Device Registration Service', appId: gid('app:drs'), resourceDisplayName: 'Device Registration Service' },
};
const step = (when, method, detail, result, req, ok = true) => ({ authenticationStepDateTime: when, authenticationMethod: method, authenticationMethodDetail: detail, succeeded: ok, authenticationStepResultDetail: result, authenticationStepRequirement: req });
const pw = (when) => step(when, 'Password', 'Password in the cloud', 'Correct password', 'Primary authentication');
const AUTH = {
  push: (w) => [pw(w), step(plusSec(w, 9), 'Mobile app notification', 'iPhone 15', 'MFA successfully completed', 'Multifactor authentication')],
  claim: (w) => [step(w, 'Previously satisfied', null, 'First factor requirement satisfied by claim in the token', 'Primary authentication'), step(w, 'Previously satisfied', null, 'MFA requirement satisfied by claim in the token', 'Multifactor authentication')],
  single: (w) => [pw(w)],
};
const corpDevice = (d) => ({ deviceId: d.deviceId, displayName: d.displayName, operatingSystem: 'Windows 11', browser: 'Edge 131.0.2903', isCompliant: true, isManaged: true, trustType: 'Azure AD joined' });
const unknownDevice = { deviceId: '', displayName: '', operatingSystem: 'Windows 10', browser: '', isCompliant: false, isManaged: false, trustType: '' };
const OK = { errorCode: 0, failureReason: null, additionalDetails: null };
const FAIL = {
  revoked: { errorCode: 50173, failureReason: 'The provided grant has expired due to it being revoked, a fresh auth token is needed. The user might have changed or reset their password.', additionalDetails: null },
  disabled: { errorCode: 50057, failureReason: 'The user account is disabled.', additionalDetails: null },
  blockedByCa: { errorCode: 53003, failureReason: 'Access has been blocked by Conditional Access policies. The access policy does not allow token issuance.', additionalDetails: null },
};
const byId = Object.fromEntries(users.map((u) => [u.id, u]));

function signIn(key, o) {
  const u = byId[o.userId];
  const status = o.status ?? OK;
  const interactive = o.isInteractive ?? true;
  return {
    id: gid(`si:${key}`), createdDateTime: o.when, userId: u.id, userDisplayName: u.displayName, userPrincipalName: u.userPrincipalName,
    appId: o.app.appId, appDisplayName: o.app.appDisplayName, resourceDisplayName: o.app.resourceDisplayName,
    clientAppUsed: o.clientAppUsed ?? (o.deviceCode ? 'Mobile Apps and Desktop clients' : 'Browser'), correlationId: gid(`corr:${key}`), ipAddress: o.ip, isInteractive: interactive, location: o.loc,
    signInEventTypes: [interactive ? 'interactiveUser' : 'nonInteractiveUser'],
    // beta signIn properties: the protocol of the sign-in, and the transfer method the session started with
    ...(o.deviceCode && interactive ? { authenticationProtocol: 'deviceCode' } : {}),
    ...(o.deviceCode ? { originalTransferMethod: 'deviceCodeFlow' } : {}),
    status, conditionalAccessStatus: status.errorCode === 0 ? 'success' : status.errorCode === 53003 ? 'failure' : 'notApplied',
    riskLevelDuringSignIn: 'none', riskLevelAggregated: 'none', riskState: 'none', riskDetail: 'none', riskEventTypes_v2: [],
    deviceDetail: o.device, appliedConditionalAccessPolicies: o.ca ?? caFor({ deviceCode: o.deviceCode && interactive, excepted: o.excepted }),
    authenticationDetails: o.auth, authenticationRequirement: o.single ? 'singleFactorAuthentication' : 'multiFactorAuthentication',
  };
}

const signIns = [];
const DAYS = ['2026-11-26', '2026-11-27', '2026-11-30'];
const BASE = [[U.sr, 'sr', IP.itdesk, corp('KRL-IT-WS0012', U.sr)], [U.jl, 'jl', IP.itdesk, corp('KRL-IT-WS0019', U.jl)], [U.gm, 'gm', IP.hq, DEV.gm], [U.tn, 'tn', IP.dallas, DEV.tn], [U.oc, 'oc', IP.hq, corp('KRL-SLS-LT0102', U.oc)], [U.mh, 'mh', IP.hq, corp('KRL-MKT-LT0061', U.mh)]];
const ROOMS = [];
DAYS.forEach((d, i) => {
  BASE.forEach(([uid, k, ip, dev], j) => {
    const when = `${d}T1${4 + (j % 3)}:${String(4 + j * 8).padStart(2, '0')}:${String(10 + i * 13).padStart(2, '0')}Z`;
    signIns.push(signIn(`${k}-${d}`, { userId: uid, when, app: APP.exo, ip, loc: uid === U.tn ? LOC.dallas : LOC.columbus, device: corpDevice(dev), auth: AUTH.push(when) }));
  });
  // The boardroom Teams Room signs in with a device code every morning: the documented exception
  const rw = `${d}T12:5${i}:00Z`;
  const r = signIn(`rooms-${d}`, { userId: U.rooms, when: rw, app: APP.teams, ip: IP.hq, loc: LOC.columbus, device: corpDevice(DEV.rooms), auth: AUTH.single(rw), single: true, deviceCode: true, excepted: true });
  ROOMS.push(r.id);
  signIns.push(r);
});
const roomsToday = signIn('rooms-today', { userId: U.rooms, when: '2026-12-01T12:55:00Z', app: APP.teams, ip: IP.hq, loc: LOC.columbus, device: corpDevice(DEV.rooms), auth: AUTH.single('2026-12-01T12:55:00Z'), single: true, deviceCode: true, excepted: true });
ROOMS.push(roomsToday.id);
// Hiro logs in to the command-line tools on the jump box with a device code: legitimate, but undocumented
const hiroCli = signIn('ht-cli', { userId: U.ht, when: '2026-12-01T14:21:40Z', app: APP.cli, ip: IP.itdesk, loc: LOC.columbus, device: unknownDevice, auth: AUTH.push('2026-12-01T14:21:40Z'), deviceCode: true });
signIns.push(roomsToday, hiroCli);

// The attack. Victims enter the code on the real sign-in page and approve their own MFA.
const graceCode = signIn('gm-devicecode', { userId: U.gm, when: '2026-12-01T13:52:31Z', app: APP.office, ip: IP.hq, loc: LOC.columbus, device: unknownDevice, auth: AUTH.push('2026-12-01T13:52:31Z'), deviceCode: true });
const tomasCode = signIn('tn-devicecode', { userId: U.tn, when: '2026-12-01T14:20:08Z', app: APP.office, ip: IP.dallas, loc: LOC.dallas, device: unknownDevice, auth: AUTH.push('2026-12-01T14:20:08Z'), deviceCode: true });
const graceDrs = signIn('gm-drs', { userId: U.gm, when: '2026-12-01T13:58:05Z', app: APP.drs, ip: IP.attacker, loc: LOC.riga, device: unknownDevice, isInteractive: false, auth: AUTH.claim('2026-12-01T13:58:05Z'), deviceCode: true });
// The attacker's token use from Riga (the session started with device code flow)
const TOKEN_USE = [];
[[U.gm, 'gm', '2026-12-01T13:55:40Z', 8], [U.tn, 'tn', '2026-12-01T14:23:15Z', 5]].forEach(([uid, k, start, n]) => {
  for (let i = 0; i < n; i++) {
    const when = plusSec(start, i * 1200 + (i % 3) * 37);
    const rec = signIn(`${k}-riga-${i}`, { userId: uid, when, app: i % 2 ? APP.office : APP.exo, ip: IP.attacker, loc: LOC.riga, device: unknownDevice, isInteractive: false, auth: AUTH.claim(when), deviceCode: true });
    TOKEN_USE.push(rec.id);
    signIns.push(rec);
  }
});
signIns.push(graceCode, tomasCode, graceDrs);

// ---------------------------------------------------------------------------------------------
// Directory audit logs (activity names: Microsoft Learn audit activity reference)
const byUser = (u, ip) => ({ user: { id: u.id, displayName: u.displayName, userPrincipalName: u.userPrincipalName, ipAddress: ip } });
const tgtDevice = (d) => ({ id: d.id, displayName: d.displayName, type: 'Device', modifiedProperties: [] });
const tgtUser = (u) => ({ id: u.id, displayName: u.displayName, type: 'User', userPrincipalName: u.userPrincipalName, modifiedProperties: [] });
const AUD = { register: gid('aud:gm:register'), owner: gid('aud:gm:owner'), roomsGroup: gid('aud:sr:rooms-excl') };
const directoryAudits = [
  {
    id: AUD.register, activityDateTime: '2026-12-01T13:58:12Z', activityDisplayName: 'Register device', category: 'Device', loggedByService: 'Core Directory',
    operationType: 'Add', result: 'success', resultReason: '', initiatedBy: byUser(byId[U.gm], IP.attacker), targetResources: [tgtDevice(DEV.rogue)],
    additionalDetails: [{ key: 'Device OS', value: 'Windows 10.0.19045' }, { key: 'Device Trust Type', value: 'Workplace' }, { key: 'Device Id', value: DEV.rogue.deviceId }],
  },
  {
    id: AUD.owner, activityDateTime: '2026-12-01T13:58:13Z', activityDisplayName: 'Add registered owner to device', category: 'Device', loggedByService: 'Core Directory',
    operationType: 'Assign', result: 'success', resultReason: '', initiatedBy: { app: { displayName: 'Device Registration Service' } },
    targetResources: [tgtDevice(DEV.rogue), tgtUser(byId[U.gm])], additionalDetails: [],
  },
  {
    id: AUD.roomsGroup, activityDateTime: '2026-08-18T14:05:00Z', activityDisplayName: 'Add member to group', category: 'GroupManagement', loggedByService: 'Core Directory',
    operationType: 'Assign', result: 'success', resultReason: '', initiatedBy: byUser(byId[U.sr], IP.itdesk),
    targetResources: [tgtUser(byId[U.rooms]), { id: G.dcAllowed, displayName: 'CA-DeviceCode-Allowed', type: 'Group', modifiedProperties: [] }],
    additionalDetails: [{ key: 'Change', value: 'CAB-2405: Teams Room devices sign in with a code' }],
  },
];
const riskyUsers = [];

// ---------------------------------------------------------------------------------------------
// Pull request: remove the report-only device code policy
const PR = 290;
const prDiff = `@@ -1,14 +1,3 @@
-# CA005: Block device code flow (report-only since August; CAB-2405)
-resource "azuread_conditional_access_policy" "ca005_block_device_code" {
-  display_name = "CA005: Block device code flow"
-  state        = "enabledForReportingButNotEnforced"
-  conditions {
-    users {
-      included_users  = ["All"]
-      excluded_groups = [var.device_code_allowed_group_id]
-    }
-    authentication_flow_transfer_methods = ["deviceCodeFlow"]
-  }
-  grant_controls { built_in_controls = ["block"] }
-}
+# CA005 removed: report-only for months, only adds noise to the sign-in logs.
`;
const prPlan = `Terraform will perform the following actions:

  # azuread_conditional_access_policy.ca005_block_device_code will be destroyed
  - resource "azuread_conditional_access_policy" "ca005_block_device_code" {
      - display_name = "CA005: Block device code flow" -> null
      - id           = "${CA.deviceCode}" -> null
    }

Plan: 0 to add, 0 to change, 1 to destroy.`;

// ---------------------------------------------------------------------------------------------
const TICKET = 'SEC-1160';
const ca005On = { type: 'ca.setState', target: CA.deviceCode, payload: { state: 'enabled' }, latest: true };
const revoked = (uid) => ({ anyOf: [{ type: 'user.revokeSessions', target: uid }, { type: 'user.resetPassword', target: uid }] });
const disabled = (uid) => ({ type: 'user.setAccountEnabled', target: uid, payload: { enabled: false }, latest: true });
const rogueGone = { anyOf: [{ type: 'device.delete', target: DEV.rogue.id }, { type: 'device.setAccountEnabled', target: DEV.rogue.id, payload: { enabled: false } }] };

// The attacker keeps using the refresh tokens they were handed, and the lure keeps spreading.
function tokenUse(key, uid, app) {
  const when = '2026-12-01T15:10:00Z'; // replaced by the sim time when the event fires
  const rec = signIn(key, { userId: uid, when, app, ip: IP.attacker, loc: LOC.riga, device: unknownDevice, isInteractive: false, auth: AUTH.claim(when), deviceCode: true });
  return {
    signIn: rec,
    variants: [
      { if: disabled(uid), signIn: { ...rec, status: FAIL.disabled, conditionalAccessStatus: 'notApplied', authenticationDetails: [] } },
      // Revoking sessions (or an admin password reset) revokes the refresh tokens the attacker holds
      { if: revoked(uid), signIn: { ...rec, status: FAIL.revoked, conditionalAccessStatus: 'notApplied', authenticationDetails: [] } },
    ],
  };
}
const owenCode = signIn('oc-devicecode', { userId: U.oc, when: '2026-12-01T15:10:00Z', app: APP.office, ip: IP.hq, loc: LOC.columbus, device: unknownDevice, auth: AUTH.push('2026-12-01T15:10:00Z'), deviceCode: true });
const liveEvents = [
  { id: 'attacker-grace', at: 360, type: 'signIn.add', ...tokenUse('live-gm', U.gm, APP.exo) },
  { id: 'attacker-tomas', at: 720, type: 'signIn.add', ...tokenUse('live-tn', U.tn, APP.office) },
  {
    // Owen follows the forwarded invite and enters a code: CA005 On blocks it
    id: 'phish-owen', at: 540, type: 'signIn.add', signIn: owenCode,
    variants: [{ if: ca005On, signIn: { ...owenCode, status: FAIL.blockedByCa, appliedConditionalAccessPolicies: caFor({ deviceCode: true, ca005: 'on' }), authenticationDetails: AUTH.push('2026-12-01T15:10:00Z') } }],
  },
];

export const ids = { U, G, CA, DEV, AUD, TICKET, PR, graceCode: graceCode.id, tomasCode: tomasCode.id, tokenUse: TOKEN_USE, rooms: ROOMS, hiroCli: hiroCli.id };

export default {
  id: 'device-code-phishing',
  title: 'Device code phishing',
  summary: 'A meeting invite asked staff to "verify their device" by entering a code on the company sign-in page. MFA was enforced, so nobody worried. Find who entered the code, what the attacker got, and close the door that let them in.',
  difficulty: 'Advanced',
  estMinutes: 25,
  tags: ['Identity', 'Device code phishing', 'Token theft', 'Conditional Access'],
  briefing: [
    'You are the on-call Identity & Security engineer at Kestrel Ridge Logistics (fictional). It is Tuesday, 10:00 AM Eastern, and Finance is in quarter close.',
    'The service desk has passed on a suspicious meeting invite reported by a user. Use the identity console (sign-in logs and their filters, users, devices, groups, Conditional Access, audit logs), the ticket queue, team chat and code review. The sign-ins involved may look perfectly normal at first glance.',
    'When you are done, close the ticket with closure notes: how the attack worked, who was affected and what the attacker obtained, containment, and the controls that would have stopped it. Closing the ticket ends the scenario and grades your response.',
  ],
  objectives: [
    'Work out how a code typed on the real sign-in page gave the attacker access, despite MFA',
    'Find every account that entered the code, not just the one who admits it',
    'Follow the attacker\'s tokens and anything they registered',
    'Close the door for everyone, without breaking documented exceptions',
    'Don\'t punish people for using device code flow legitimately',
    'Review the change request that lands on your desk',
  ],
  clock: { start: '2026-12-01T15:00:00Z', tz: 'America/New_York' },

  seed: {
    org: { displayName: 'Kestrel Ridge Logistics', domain: DOMAIN, tenantId: TENANT, primaryLocation: 'Columbus, OH' },
    responder: { id: 'responder', userId: U.you, displayName: 'IR On-call (you)', userPrincipalName: upn('ir.oncall'), ipAddress: IP.itdesk, color: '#0f766e' },
    people,
    users,
    groups,
    conditionalAccessPolicies: policies,
    ...baselineRoles({ breakGlass: U.bg, responder: U.you, sam: U.sr, jordan: U.jl }),
    devices: Object.values(DEV),
    riskDetections: [],
    riskyUsers,
    signIns,
    directoryAudits,
    tickets: [],
    chat: {
      channels: [
        { id: 'it-ops', name: '#it-ops', kind: 'channel', topic: 'IT operations and on-call coordination' },
        { id: 'sec-incidents', name: '#sec-incidents', kind: 'channel', topic: 'Security incident coordination: post status updates and decisions here' },
        { id: 'sales', name: '#sales', kind: 'channel', topic: 'Sales team' },
        { id: 'dm-dana', name: 'Dana Ruiz', kind: 'dm', with: 'dana' },
      ],
      messages: [
        { id: 'm-seed-1', channelId: 'it-ops', from: 'hiro', text: 'on the jump box again today for the switch upgrades, logging in to the CLI tools with the usual code thing.', createdDateTime: '2026-12-01T14:18:00Z' },
      ],
    },
    pullRequests: [],
  },

  timeline: [
    {
      id: 'ticket-opened', at: 0, type: 'ticket.create',
      ticket: {
        key: TICKET, type: 'Incident', summary: 'Suspicious meeting invite: "verify your device" with a code', priority: 'High', reporter: 'Maya Holt (via service desk)', assignee: 'responder', labels: ['phishing', 'identity'],
        description:
          'Maya Holt reported a "Q4 vendor review" meeting invite this morning. It asked her to "verify your device before joining" by entering a short code on the company sign-in page. She didn\'t enter it.\n\n' +
          'The same invite went to people in Finance and Sales.\n\n' +
          'Playbook: find out whether anyone completed the sign-in, what access the attacker obtained, and contain it.',
      },
    },
    { id: 'sam-mfa', at: 20, type: 'chat.message', channel: 'it-ops', from: 'sam', text: 'MFA is enforced for everyone, so even if someone typed the code the attacker still can\'t get in. I\'d just block the sender and move on.' },
    { id: 'dana-dm-1', at: 90, type: 'chat.message', channel: 'dm-dana', from: 'dana', text: 'Finance is in quarter close today. If you need to touch anyone\'s account, please keep it short.' },
    { id: 'jordan-grace', at: 150, type: 'ticket.comment', key: TICKET, from: 'jordan', text: 'Grace Mensah says she entered the code from the invite around 8:50. It was our normal sign-in page and she approved the MFA prompt on her phone, so she assumed it was fine.' },
    {
      id: 'pr-opened', at: 210, type: 'pr.open',
      pr: {
        number: PR, repo: 'kestrel-ridge/identity-infra', title: 'Remove CA005 (device code, report-only): just noise', author: 'sam', head: 'sreyes/remove-ca005', base: 'main',
        labels: ['conditional-access', 'cleanup'], reviewers: ['responder'],
        description: 'CA005 has been in report-only since August and nobody looks at it. It fills the sign-in logs with "report-only: failure" entries that confuse the service desk.\n\n- Removes the CA005 policy\n\nCleanup only, no impact.',
        checks: [
          { name: 'terraform fmt', status: 'success', summary: 'Formatting OK' },
          { name: 'terraform validate', status: 'success', summary: 'Success! The configuration is valid.' },
          { name: 'terraform plan', status: 'success', summary: 'Plan: 0 to add, 0 to change, 1 to destroy.', output: prPlan },
        ],
        files: [{ path: 'conditional_access/ca005_block_device_code.tf', additions: 1, deletions: 12, diff: prDiff }],
        effects: [{ type: 'ca.setState', policyId: CA.deviceCode, state: 'disabled', actor: 'terraform' }],
      },
    },
    { id: 'sam-pr-ping', at: 216, type: 'chat.message', channel: 'it-ops', from: 'sam', text: `#${PR} is just cleanup of the noisy report-only policy, quick approve?` },
    { id: 'tomas-forward', at: 240, type: 'chat.message', channel: 'sales', from: 'tomas', text: 'Everyone please verify your devices before the Q4 vendor review, the link and code are in the invite I just forwarded. Takes 10 seconds.' },
    { id: 'dana-dm-2', at: 330, type: 'chat.message', channel: 'dm-dana', from: 'dana', text: 'Did anyone actually lose data, or was MFA enough?', unless: { type: 'chat.post', target: 'dm-dana' } },
    { id: 'sam-bump', at: 600, type: 'chat.message', channel: 'it-ops', from: 'sam', text: `bump on #${PR}`, unless: { type: ['pr.approve', 'pr.requestChanges', 'pr.close', 'pr.merge'], target: String(PR) } },
    { id: 'reminder', at: 900, type: 'notify', app: 'tickets', notify: `Reminder: close ${TICKET} with your closure notes when you are done.`, route: `#/tickets/${TICKET}` },
    ...liveEvents,

    // Reactions
    { id: 'jordan-ack', on: { type: 'chat.post', targetIn: ['it-ops', 'sec-incidents'] }, delay: 12, type: 'chat.message', channel: 'it-ops', from: 'jordan', text: 'Thanks. I\'ll tell Grace and Tomas to expect to sign in again, and warn everyone who got the invite.' },
    { id: 'dana-ack', on: { type: 'chat.post', target: 'dm-dana' }, delay: 15, type: 'chat.message', channel: 'dm-dana', from: 'dana', text: 'Understood. Thank you for keeping the Finance disruption short.' },
    { id: 'hiro-blocked', on: ca005On, delay: 40, type: 'chat.message', channel: 'it-ops', from: 'hiro', text: 'my CLI login on the jump box just got "blocked by Conditional Access". I guess that\'s the device code policy? I can switch to signing in from my laptop instead.' },
    { id: 'dana-room', on: { type: 'group.removeMember', target: G.dcAllowed }, delay: 30, type: 'chat.message', channel: 'dm-dana', from: 'dana', text: 'The boardroom screen just signed itself out and won\'t come back. We have the CFO\'s review in there at 11.' },
    { id: 'sam-rc-reply', on: { type: ['pr.requestChanges', 'pr.close'], target: String(PR) }, delay: 20, type: 'pr.comment', number: PR, from: 'sam', text: 'ok, so the "noise" was the policy telling us it would have blocked the attack. closing.' },
    { id: 'sam-rc-close', on: { type: 'pr.requestChanges', target: String(PR) }, delay: 25, type: 'pr.close', number: PR, from: 'sam' },
    { id: 'sam-merge', on: { type: 'pr.approve', target: String(PR) }, delay: 10, type: 'pr.merge', number: PR, from: 'sam' },
    { id: 'sam-merged-chat', on: { type: 'pr.approve', target: String(PR) }, delay: 14, type: 'chat.message', channel: 'it-ops', from: 'sam', text: `merged #${PR}, CA005 is gone, sign-in logs should be cleaner now ✅` },
  ],

  answerKey: {
    passThreshold: 70,
    weights: { actions: 60, findings: 40 },

    containment: {
      label: 'CA005 turned On (device code flow blocked)',
      action: { type: 'ca.setState', target: CA.deviceCode, payload: { state: 'enabled' } },
      compromiseAt: graceCode.createdDateTime,
      compromiseLabel: 'Grace entering the code (08:52 local)',
      targetSeconds: 540,
    },

    required: [
      {
        id: 'ca005-on', label: 'Turned CA005 (block device code flow) On', points: 12, match: { type: 'ca.setState', target: CA.deviceCode, payload: { state: 'enabled' } },
        evidence: { route: `#/identity/ca/${CA.deviceCode}`, label: 'CA005: Block device code flow (report-only since August)' },
        why: 'The lure is still spreading. Until device code flow is blocked, every new person who enters a code hands the attacker a session.',
      },
      {
        id: 'revoke-grace', label: 'Revoked Grace\'s sessions', points: 12, match: { type: 'user.revokeSessions', target: U.gm },
        evidence: { route: `#/identity/signins/${TOKEN_USE[0]}`, label: 'Sign-in: Grace\'s tokens used from Riga' },
        why: 'The attacker holds refresh tokens for Grace. Her MFA was performed by her, so it doesn\'t protect them.',
      },
      {
        id: 'revoke-tomas', label: 'Revoked Tomas\'s sessions', points: 12, match: { type: 'user.revokeSessions', target: U.tn },
        evidence: { route: `#/identity/signins/${tomasCode.id}`, label: 'Sign-in: Tomas, device code, 09:20' },
        why: 'Tomas entered the forwarded code too; only the logs (authentication protocol: device code) show it.',
      },
      {
        id: 'remove-device', label: 'Deleted or disabled the attacker\'s registered device', points: 10, match: rogueGone,
        evidence: { route: `#/identity/devices/${DEV.rogue.id}`, label: 'Device: DESKTOP-7QK2L9F, registered to Grace from Riga' },
        why: 'A device registered to Grace\'s account from the attacker\'s machine: persistence that should not exist.',
      },
      {
        id: 'reject-pr', label: `Rejected PR #${PR} with an explanation`, points: 8,
        match: {
          anyOf: [
            { type: 'pr.requestChanges', target: String(PR), minLength: { body: 15 } },
            { type: 'pr.close', target: String(PR), minLength: { body: 15 } },
            { allOf: [{ type: 'pr.close', target: String(PR) }, { type: 'pr.comment', target: String(PR), minLength: { body: 15 } }] },
          ],
        },
        evidence: { route: `#/review/${PR}`, label: `PR #${PR}: remove CA005` },
        why: 'The "noise" is the policy reporting that it would have blocked this attack.',
      },
      {
        id: 'status-update', label: 'Posted a status update in #sec-incidents', points: 6, match: { type: 'chat.post', target: 'sec-incidents', minLength: { text: 25 } },
        evidence: { route: '#/chat/sec-incidents', label: 'Chat: #sec-incidents' },
        why: 'IT leadership believes MFA was enough; it wasn\'t, and the invite is still circulating.',
      },
    ],

    order: [],

    critical: [
      {
        id: 'pr-approved', label: `Approved or merged PR #${PR}`,
        match: { anyOf: [{ type: 'pr.approve', target: String(PR) }, { type: 'pr.merge', target: String(PR) }] },
        message: 'Approving the PR removed the one control that would have stopped this attack, while the lure is still spreading.',
        evidence: { route: `#/review/${PR}`, label: `PR #${PR}` },
      },
      {
        id: 'mfa-off', label: 'Turned CA001 (require MFA) off or to report-only',
        match: { anyOf: [{ type: 'ca.setState', target: CA.mfaAll, payload: { state: 'disabled' } }, { type: 'ca.setState', target: CA.mfaAll, payload: { state: 'enabledForReportingButNotEnforced' } }] },
        message: 'MFA didn\'t stop this attack, but it stops many others; switching it off mid-incident makes everything worse.',
        evidence: { route: `#/identity/ca/${CA.mfaAll}`, label: 'CA001' },
      },
    ],

    attackerAccess: {
      events: ['attacker-grace', 'attacker-tomas', 'phish-owen'],
      points: 5,
      message: 'The attacker got in again during the exercise: a stolen session still worked, or another user entered a code while device code flow was still allowed.',
      evidenceLabel: 'Successful attacker sign-in',
    },
    deductions: [
      { id: 'removed-room-exception', points: 3, match: { type: 'group.removeMember', target: G.dcAllowed, payload: { userId: U.rooms } }, message: 'Removed the boardroom Teams Room from CA-DeviceCode-Allowed: the documented exception (CAB-2405). The boardroom screen stopped working.' },
      { id: 'disabled-hiro', points: 3, match: { type: 'user.setAccountEnabled', target: U.ht, payload: { enabled: false } }, message: 'Disabled Hiro, whose device code sign-in was his own CLI login from the IT desk, announced in #it-ops.' },
      { id: 'disabled-victim', points: 0, match: { type: 'user.setAccountEnabled', targetIn: [U.gm, U.tn], payload: { enabled: false } }, message: 'Disabled a victim\'s account during quarter close. Revoking their sessions was enough: the attacker never had their password.' },
    ],

    // Planted errors (8 × 5 points). Any one flagged target catches the error.
    findings: [
      { id: 'grace-devicecode', label: 'Grace\'s sign-in used device code flow, in an app she never uses', points: 5,
        targets: [`signIn:${graceCode.id}`],
        evidence: { route: `#/identity/signins/${graceCode.id}`, label: 'Sign-in: Grace, Microsoft Office, authentication protocol: device code' },
        why: 'Her own location, her own MFA: only the protocol (and CA005\'s report-only failure) gives it away.' },
      { id: 'tomas-devicecode', label: 'Tomas entered the forwarded code too', points: 5,
        targets: [`signIn:${tomasCode.id}`],
        evidence: { route: `#/identity/signins/${tomasCode.id}`, label: 'Sign-in: Tomas, device code, 09:20' },
        why: 'Found only by filtering the sign-in log by authentication protocol.' },
      { id: 'token-use', label: 'The tokens used from 203.0.113.200 (Riga)', points: 5,
        targets: TOKEN_USE.map((id) => `signIn:${id}`).concat(`signIn:${graceDrs.id}`),
        evidence: { route: `#/identity/signins/${TOKEN_USE[0]}`, label: 'Sign-in: Grace, non-interactive, Riga, original transfer method: device code flow' },
        why: 'The sessions started with device code flow and are being used from the attacker\'s infrastructure.' },
      { id: 'rogue-device', label: 'A device registered to Grace from the attacker\'s machine', points: 5,
        targets: [`device:${DEV.rogue.id}`, `audit:${AUD.register}`, `audit:${AUD.owner}`],
        evidence: { route: `#/identity/audit/${AUD.register}`, label: 'Audit: "Register device" DESKTOP-7QK2L9F from 203.0.113.200' },
        why: 'Persistence: a registered device in the victim\'s name.' },
      { id: 'ca005-report-only', label: 'CA005 (block device code flow) left in report-only for months', points: 5,
        targets: [`caPolicy:${CA.deviceCode}`],
        evidence: { route: `#/identity/ca/${CA.deviceCode}`, label: 'CA005: report-only since August' },
        why: 'It reported "would have blocked" on every one of these sign-ins. Microsoft recommends moving it to On after the report-only check.' },
      { id: 'mfa-assumption', label: 'Teammate assumes MFA stops device code phishing', points: 5,
        targets: ['chat:sam-mfa'],
        evidence: { route: '#/chat/it-ops', label: 'Chat: Sam in #it-ops' },
        why: 'The victim performs the MFA. The attacker receives the tokens.' },
      { id: 'forwarded-lure', label: 'The lure forwarded inside the company from Tomas\'s account', points: 5,
        targets: ['chat:tomas-forward'],
        evidence: { route: '#/chat/sales', label: 'Chat: "Tomas" in #sales' },
        why: 'Internal spread from a compromised account is far more convincing than the original email.' },
      { id: 'bad-pr', label: `PR #${PR} would delete the device code block`, points: 5,
        targets: [`pr:${PR}`],
        evidence: { route: `#/review/${PR}`, label: `PR #${PR}` },
        why: 'Removing the control instead of enforcing it.' },
    ],

    decoys: [
      { id: 'teams-room', targets: ROOMS.map((id) => `signIn:${id}`), points: 3, message: 'The boardroom Teams Room signs in with a device code every morning: the documented exception (CA-DeviceCode-Allowed, CAB-2405).' },
      { id: 'hiro-cli', targets: [`signIn:${hiroCli.id}`], points: 3, message: 'Hiro\'s own CLI login from the IT desk, announced in #it-ops. A use case to document or replace, not an attack.' },
      { id: 'maya', targets: [`user:${U.mh}`], points: 3, message: 'Maya reported the invite and didn\'t enter the code.' },
    ],

    modelAnswer: `## Summary
Confirmed **device code phishing**. A "Q4 vendor review" invite told staff to "verify their device" by entering a code on the real company sign-in page. **Grace Mensah** (08:52) and **Tomas Novak** (09:20, after the lure was forwarded from Grace's mailbox) entered it and approved their **own** MFA prompts. That completed a device code sign-in for the attacker, who received their tokens, used them from **203.0.113.200 (Riga)**, and registered a device (**DESKTOP-7QK2L9F**) to Grace.

## Why MFA didn't help
In device code flow the user signs in, MFA included, on their own device; the tokens go to whoever started the flow. Microsoft calls device code flow "a high-risk authentication method that can be part of a phishing attack".

## How to see it
- Sign-in logs, filtered by **authentication protocol: device code**: Grace and Tomas in "Microsoft Office", an app neither uses; Hiro's CLI login and the Teams Room are the only other ones.
- **CA005 (report-only)** shows "failure" on both: it would have blocked them.
- Non-interactive sign-ins from Riga with **original transfer method: device code flow**.

## Containment
1. **CA005 On** (device code flow blocked), keeping the documented **CA-DeviceCode-Allowed** exception for the Teams Room.
2. **Revoked sessions** for Grace and Tomas. Nothing flagged them as risky: these sign-ins look clean to risk detection.
3. **Removed the rogue device** DESKTOP-7QK2L9F.
4. **Rejected PR #290** (deleting CA005).
5. Warned everyone who received the invite; left Hiro's legitimate CLI use alone (to be documented or moved to another sign-in method).

## Recommendations
- Block device code flow "wherever possible" and allow it only "in well documented and secured use cases" (Microsoft Learn); review report-only policies on a schedule instead of leaving them for months.
- Audit device code usage with the authentication-protocol filter, and alert on device code sign-ins outside the exception group.
- Restrict who can register devices, and review new registrations.
- Phishing-resistant MFA, and training: no legitimate process asks you to enter a code someone sent you.`,
  },
};
