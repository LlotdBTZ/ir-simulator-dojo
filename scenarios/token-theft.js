// Scenario 3: Token theft / impossible travel
//
// Everything here is fictional: company, people, tenant, devices, domains and IP addresses
// (RFC 5737 documentation ranges only; domains use the reserved .example TLD). Identity records
// follow Microsoft Graph resource shapes: user, signIn, directoryAudit, riskDetection, riskyUser, device.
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
  rt: gid('user:rina.takahashi'),
  dk: gid('user:dev.kapoor'),
  mh: gid('user:maya.holt'),
  sr: gid('user:sam.reyes'),
  jl: gid('user:jordan.lee'),
  you: gid('user:ir.oncall'),
  tn: gid('user:tomas.novak'),
  gm: gid('user:grace.mensah'),
  lf: gid('user:lena.fischer'),
  bg: gid('user:emergency.access01'),
};

const people = [
  { id: 'jordan', userId: U.jl, displayName: 'Jordan Lee', title: 'Service Desk Analyst', color: '#2563eb', userPrincipalName: upn('jordan.lee') },
  { id: 'sam', userId: U.sr, displayName: 'Sam Reyes', title: 'Systems Engineer, IT Ops', color: '#0d9488', userPrincipalName: upn('sam.reyes') },
  { id: 'dev', userId: U.dk, displayName: 'Dev Kapoor', title: 'Finance Controller (traveling)', color: '#9333ea', userPrincipalName: upn('dev.kapoor') },
  { id: 'maya', userId: U.mh, displayName: 'Maya Holt', title: 'HR Director', color: '#be185d', userPrincipalName: upn('maya.holt') },
  { id: 'siem', displayName: 'SIEM automation', title: 'Alert pipeline', color: '#475569' },
];

function user(id, local, displayName, jobTitle, department, extra = {}) {
  return {
    id, userPrincipalName: upn(local), mail: upn(local), displayName, jobTitle, department,
    officeLocation: 'Columbus HQ', usageLocation: 'US', userType: 'Member', accountEnabled: true,
    createdDateTime: '2023-02-06T15:20:00Z', lastPasswordChangeDateTime: '2026-03-30T14:02:11Z', signInSessionsValidFromDateTime: '2026-03-30T14:02:11Z',
    authenticationMethods: [
      { id: gid(`am:${local}:pw`), '@odata.type': '#microsoft.graph.passwordAuthenticationMethod', createdDateTime: '2026-03-30T14:02:11Z' },
      { id: gid(`am:${local}:app`), '@odata.type': '#microsoft.graph.microsoftAuthenticatorAuthenticationMethod', displayName: 'iPhone 15', deviceTag: 'SoftwareTokenActivated', phoneAppVersion: '6.9.3', createdDateTime: '2025-01-14T13:10:00Z' },
    ],
    ...extra,
  };
}

const users = [
  user(U.rt, 'rina.takahashi', 'Rina Takahashi', 'HR Business Partner', 'People', { manager: U.mh }),
  user(U.dk, 'dev.kapoor', 'Dev Kapoor', 'Finance Controller', 'Finance'),
  user(U.mh, 'maya.holt', 'Maya Holt', 'HR Director', 'People'),
  user(U.sr, 'sam.reyes', 'Sam Reyes', 'Systems Engineer', 'IT Operations'),
  user(U.jl, 'jordan.lee', 'Jordan Lee', 'Service Desk Analyst', 'IT Operations'),
  user(U.you, 'ir.oncall', 'IR On-call (you)', 'Identity & Security Engineer', 'Information Security'),
  user(U.tn, 'tomas.novak', 'Tomas Novak', 'Account Executive', 'Sales', { officeLocation: 'Dallas Branch' }),
  user(U.gm, 'grace.mensah', 'Grace Mensah', 'Financial Analyst', 'Finance'),
  user(U.lf, 'lena.fischer', 'Lena Fischer', 'AP Clerk', 'Finance', { officeLocation: 'Dallas Branch' }),
  user(U.bg, 'emergency.access01', 'Emergency Access 01', null, null, {
    officeLocation: null,
    authenticationMethods: [
      { id: gid('am:bg:pw'), '@odata.type': '#microsoft.graph.passwordAuthenticationMethod', createdDateTime: '2025-11-03T16:00:00Z' },
      { id: gid('am:bg:fido'), '@odata.type': '#microsoft.graph.fido2AuthenticationMethod', displayName: 'Security key (safe A)', model: 'FIDO2 key', createdDateTime: '2025-11-03T16:05:00Z' },
    ],
  }),
];

const G = { all: gid('group:all-staff'), people: gid('group:people'), fin: gid('group:finance'), itops: gid('group:it-operations'), excl: gid('group:ca-exclude-mfa') };
const group = (id, displayName, description, members, extra = {}) => ({ id, displayName, description, securityEnabled: true, mailEnabled: false, groupTypes: [], createdDateTime: '2022-01-10T12:00:00Z', members, ...extra });
const groups = [
  group(G.all, 'All Staff', 'All employees', [U.rt, U.dk, U.mh, U.sr, U.jl, U.you, U.tn, U.gm, U.lf]),
  group(G.people, 'People (HR)', 'HR team; access to the HR portal and HR SharePoint site', [U.rt, U.mh]),
  group(G.fin, 'Finance', 'Finance department', [U.dk, U.gm, U.lf]),
  group(G.itops, 'IT Operations', 'IT Ops and service desk', [U.sr, U.jl, U.you]),
  group(G.excl, 'CA-Exclude-MFA', 'Excluded from CA001 (require MFA). Break-glass only. Managed in identity-infra.', [U.bg], { isManagedByCode: true }),
];

const CA = { mfaAll: gid('ca:001'), legacy: gid('ca:002') };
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
];
const caOk = [
  { id: CA.mfaAll, displayName: 'CA001: Require MFA for all users', enforcedGrantControls: ['Mfa'], enforcedSessionControls: [], result: 'success' },
  { id: CA.legacy, displayName: 'CA002: Block legacy authentication', enforcedGrantControls: [], enforcedSessionControls: [], result: 'notApplied' },
];

// ---------------------------------------------------------------------------------------------
// Devices (microsoft.graph.device)
const corp = (name, owner) => ({
  id: gid(`devobj:${name}`), deviceId: gid(`dev:${name}`), displayName: name, operatingSystem: 'Windows', operatingSystemVersion: '10.0.26100',
  trustType: 'AzureAd', accountEnabled: true, isCompliant: true, isManaged: true,
  registrationDateTime: '2025-02-03T15:00:00Z', approximateLastSignInDateTime: '2026-06-09T12:55:00Z', registeredOwners: [owner],
});
const DEVICES = {
  rt: corp('KRL-PPL-LT0077', U.rt),
  dk: corp('KRL-FIN-LT0101', U.dk),
  mh: corp('KRL-PPL-LT0071', U.mh),
  sr: corp('KRL-IT-WS0012', U.sr),
  jl: corp('KRL-IT-WS0019', U.jl),
  gm: corp('KRL-FIN-LT0150', U.gm),
  rogue: {
    id: gid('devobj:DESKTOP-7Q2K9'), deviceId: gid('dev:DESKTOP-7Q2K9'), displayName: 'DESKTOP-7Q2K9', operatingSystem: 'Windows', operatingSystemVersion: '10.0.19045',
    trustType: 'Workplace', accountEnabled: true, isCompliant: false, isManaged: false,
    registrationDateTime: '2026-06-09T13:31:22Z', approximateLastSignInDateTime: '2026-06-09T13:52:40Z', registeredOwners: [U.rt],
  },
};

// ---------------------------------------------------------------------------------------------
// Sign-in logs (microsoft.graph.signIn)
const LOC = {
  columbus: { city: 'Columbus', state: 'Ohio', countryOrRegion: 'US', geoCoordinates: { latitude: 39.9612, longitude: -82.9988 } },
  dallas: { city: 'Dallas', state: 'Texas', countryOrRegion: 'US', geoCoordinates: { latitude: 32.7767, longitude: -96.797 } },
  london: { city: 'London', state: 'England', countryOrRegion: 'GB', geoCoordinates: { latitude: 51.5072, longitude: -0.1276 } },
  frankfurt: { city: 'Frankfurt am Main', state: 'Hesse', countryOrRegion: 'DE', geoCoordinates: { latitude: 50.1109, longitude: 8.6821 } },
  johannesburg: { city: 'Johannesburg', state: 'Gauteng', countryOrRegion: 'ZA', geoCoordinates: { latitude: -26.2041, longitude: 28.0473 } },
};
const IP = { hq: '192.0.2.10', vpn: '192.0.2.20', dallas: '192.0.2.44', hotel: '192.0.2.150', proxy: '198.51.100.140', replay: '203.0.113.88' };
const APP = {
  exo: { appDisplayName: 'Office 365 Exchange Online', appId: gid('app:exo'), resourceDisplayName: 'Office 365 Exchange Online' },
  spo: { appDisplayName: 'Office 365 SharePoint Online', appId: gid('app:spo'), resourceDisplayName: 'Office 365 SharePoint Online' },
  hr: { appDisplayName: 'Kestrel HR Portal', appId: gid('app:hr'), resourceDisplayName: 'Kestrel HR Portal' },
  drs: { appDisplayName: 'Device Registration Service', appId: gid('app:drs'), resourceDisplayName: 'Device Registration Service' },
};
const devDetail = (d) => ({ deviceId: d.deviceId, displayName: d.displayName, operatingSystem: d.trustType === 'Workplace' ? 'Windows 10' : 'Windows 11', browser: d.trustType === 'Workplace' ? 'Chrome 125.0.0' : 'Edge 125.0.2535', isCompliant: d.isCompliant, isManaged: d.isManaged, trustType: d.trustType === 'Workplace' ? 'Azure AD registered' : 'Azure AD joined' });
const proxyBrowser = { deviceId: '', displayName: '', operatingSystem: 'Linux', browser: 'Chrome 125.0.0 (headless)', isCompliant: false, isManaged: false, trustType: '' };
const attackerBrowser = { deviceId: '', displayName: '', operatingSystem: 'Windows 10', browser: 'Chrome 125.0.0', isCompliant: false, isManaged: false, trustType: '' };

const step = (when, method, detail, result, req) => ({ authenticationStepDateTime: when, authenticationMethod: method, authenticationMethodDetail: detail, succeeded: true, authenticationStepResultDetail: result, authenticationStepRequirement: req });
const pushAuth = (when) => [step(when, 'Password', 'Password in the cloud', 'Correct password', 'Primary authentication'), step(when, 'Mobile app notification', 'iPhone 15', 'MFA successfully completed', 'Multifactor authentication')];
const claimAuth = (when) => [step(when, 'Previously satisfied', null, 'First factor requirement satisfied by claim in the token', 'Primary authentication'), step(when, 'Previously satisfied', null, 'MFA requirement satisfied by claim in the token', 'Multifactor authentication')];

function signIn(key, o) {
  const u = users.find((x) => x.id === o.userId);
  return {
    id: gid(`si:${key}`), createdDateTime: o.when,
    userId: u.id, userDisplayName: u.displayName, userPrincipalName: u.userPrincipalName,
    appId: o.app.appId, appDisplayName: o.app.appDisplayName, resourceDisplayName: o.app.resourceDisplayName,
    clientAppUsed: o.clientAppUsed ?? 'Browser', correlationId: gid(`corr:${key}`),
    ipAddress: o.ip, isInteractive: o.isInteractive ?? true, location: o.loc,
    status: { errorCode: 0, failureReason: null, additionalDetails: null },
    conditionalAccessStatus: 'success',
    riskLevelDuringSignIn: o.risk ?? 'none', riskLevelAggregated: o.risk ?? 'none', riskState: o.risk && o.risk !== 'none' ? 'atRisk' : 'none', riskDetail: 'none',
    riskEventTypes_v2: o.riskEvents ?? [],
    deviceDetail: o.device, appliedConditionalAccessPolicies: caOk, authenticationDetails: o.auth,
    authenticationRequirement: 'multiFactorAuthentication',
  };
}

const signIns = [];
const days = ['2026-06-03', '2026-06-04', '2026-06-05', '2026-06-08'];
const baseline = [
  [U.rt, 'rt', IP.hq, LOC.columbus, APP.hr, DEVICES.rt],
  [U.dk, 'dk', IP.hq, LOC.columbus, APP.exo, DEVICES.dk],
  [U.mh, 'mh', IP.hq, LOC.columbus, APP.spo, DEVICES.mh],
  [U.gm, 'gm', IP.hq, LOC.columbus, APP.exo, DEVICES.gm],
  [U.jl, 'jl', IP.hq, LOC.columbus, APP.exo, DEVICES.jl],
];
days.forEach((d, i) => {
  baseline.forEach(([uid, k, ip, loc, app, dev], j) => {
    const when = `${d}T1${2 + (j % 3)}:${String(3 + j * 8).padStart(2, '0')}:${String(14 + i * 9).padStart(2, '0')}Z`;
    signIns.push(signIn(`${k}-${d}`, { userId: uid, when, app, ip, loc, device: devDetail(dev), auth: j % 2 ? claimAuth(when) : pushAuth(when) }));
  });
});

// Dev Kapoor in London (benign): hotel Wi-Fi, then the corporate VPN egress in Columbus
const devHotel = signIn('dk-hotel', { userId: U.dk, when: '2026-06-09T12:40:18Z', app: APP.exo, ip: IP.hotel, loc: LOC.london, device: devDetail(DEVICES.dk), auth: pushAuth('2026-06-09T12:40:18Z') });
const devVpn = signIn('dk-vpn', { userId: U.dk, when: '2026-06-09T13:05:51Z', app: APP.exo, ip: IP.vpn, loc: LOC.columbus, device: devDetail(DEVICES.dk), auth: claimAuth('2026-06-09T13:05:51Z'), risk: 'low', riskEvents: ['unlikelyTravel'] });
signIns.push(devHotel, devVpn);
const devSignInIds = [devHotel.id, devVpn.id];

// Rina: normal morning, then the adversary-in-the-middle proxy, the replay, and the rogue device
const rinaMorning = signIn('rt-morning', { userId: U.rt, when: '2026-06-09T12:55:09Z', app: APP.exo, ip: IP.hq, loc: LOC.columbus, device: devDetail(DEVICES.rt), auth: pushAuth('2026-06-09T12:55:09Z') });
const proxy = signIn('rt-proxy', { userId: U.rt, when: '2026-06-09T13:13:22Z', app: APP.exo, ip: IP.proxy, loc: LOC.frankfurt, device: proxyBrowser, auth: pushAuth('2026-06-09T13:13:22Z'), risk: 'medium', riskEvents: ['unfamiliarFeatures'] });
signIns.push(rinaMorning, proxy);
const attackerSignInIds = [proxy.id];
const replay = (key, when, app, device, extra = {}) => {
  const s = signIn(key, { userId: U.rt, when, app, ip: IP.replay, loc: LOC.johannesburg, device, auth: claimAuth(when), isInteractive: false, clientAppUsed: 'Browser', ...extra });
  signIns.push(s);
  attackerSignInIds.push(s.id);
  return s;
};
const replayExo = replay('rt-replay-exo', '2026-06-09T13:20:05Z', APP.exo, attackerBrowser, { risk: 'high', riskEvents: ['anomalousToken', 'unlikelyTravel'] });
const replaySpo = replay('rt-replay-spo', '2026-06-09T13:24:47Z', APP.spo, attackerBrowser, { risk: 'medium', riskEvents: ['anomalousToken'] });
replay('rt-drs', '2026-06-09T13:31:10Z', APP.drs, attackerBrowser, { risk: 'medium' });
const deviceExo = replay('rt-dev-exo', '2026-06-09T13:34:02Z', APP.exo, devDetail(DEVICES.rogue));
const deviceHr = replay('rt-dev-hr', '2026-06-09T13:41:36Z', APP.hr, devDetail(DEVICES.rogue));
replay('rt-dev-spo', '2026-06-09T13:52:40Z', APP.spo, devDetail(DEVICES.rogue));

// ---------------------------------------------------------------------------------------------
// Identity Protection (microsoft.graph.riskDetection, microsoft.graph.riskyUser)
const RD = { rtUnfamiliar: gid('rd:rt:unfamiliar'), rtToken: gid('rd:rt:token'), rtTravel: gid('rd:rt:travel'), dkTravel: gid('rd:dk:travel') };
const rinaRef = { userId: U.rt, userPrincipalName: upn('rina.takahashi'), userDisplayName: 'Rina Takahashi' };
const riskDetections = [
  {
    id: RD.rtUnfamiliar, riskEventType: 'unfamiliarFeatures', riskLevel: 'medium', riskState: 'atRisk', riskDetail: 'none', detectionTimingType: 'realtime',
    activity: 'signin', source: 'IdentityProtection', requestId: proxy.id, ipAddress: IP.proxy, location: LOC.frankfurt,
    activityDateTime: proxy.createdDateTime, detectedDateTime: '2026-06-09T13:13:23Z', ...rinaRef,
  },
  {
    id: RD.rtToken, riskEventType: 'anomalousToken', riskLevel: 'high', riskState: 'atRisk', riskDetail: 'none', detectionTimingType: 'offline',
    activity: 'signin', source: 'IdentityProtection', requestId: replayExo.id, ipAddress: IP.replay, location: LOC.johannesburg,
    activityDateTime: replayExo.createdDateTime, detectedDateTime: '2026-06-09T13:47:10Z', ...rinaRef,
    additionalInfo: 'Token characteristics are unusual for this user: the session was issued to a sign-in from 198.51.100.140 and presented from 203.0.113.88.',
  },
  {
    id: RD.rtTravel, riskEventType: 'unlikelyTravel', riskLevel: 'high', riskState: 'atRisk', riskDetail: 'none', detectionTimingType: 'offline',
    activity: 'signin', source: 'IdentityProtection', requestId: replayExo.id, ipAddress: IP.replay, location: LOC.johannesburg,
    activityDateTime: replayExo.createdDateTime, detectedDateTime: '2026-06-09T13:49:02Z', ...rinaRef,
    additionalInfo: 'Johannesburg, ZA 7 minutes after Frankfurt, DE, and 25 minutes after Columbus, US.',
  },
  {
    id: RD.dkTravel, riskEventType: 'unlikelyTravel', riskLevel: 'low', riskState: 'atRisk', riskDetail: 'none', detectionTimingType: 'offline',
    activity: 'signin', source: 'IdentityProtection', requestId: devVpn.id, ipAddress: IP.vpn, location: LOC.columbus,
    activityDateTime: devVpn.createdDateTime, detectedDateTime: '2026-06-09T13:38:44Z',
    userId: U.dk, userPrincipalName: upn('dev.kapoor'), userDisplayName: 'Dev Kapoor',
    additionalInfo: 'Columbus, US 25 minutes after London, GB. Same compliant device (KRL-FIN-LT0101) for both sign-ins.',
  },
];
const riskyUsers = [
  { id: U.rt, userPrincipalName: upn('rina.takahashi'), userDisplayName: 'Rina Takahashi', riskLevel: 'high', riskState: 'atRisk', riskDetail: 'none', riskLastUpdatedDateTime: '2026-06-09T13:49:02Z' },
  { id: U.dk, userPrincipalName: upn('dev.kapoor'), userDisplayName: 'Dev Kapoor', riskLevel: 'low', riskState: 'atRisk', riskDetail: 'none', riskLastUpdatedDateTime: '2026-06-09T13:38:44Z' },
];

// ---------------------------------------------------------------------------------------------
// Directory audit logs (microsoft.graph.directoryAudit)
const uo = (id) => users.find((u) => u.id === id);
const byUser = (u, ip) => ({ user: { id: u.id, displayName: u.displayName, userPrincipalName: u.userPrincipalName, ipAddress: ip } });
const tgtUser = (u) => ({ id: u.id, displayName: u.displayName, type: 'User', userPrincipalName: u.userPrincipalName, modifiedProperties: [] });
const tgtDevice = (d, modifiedProperties = []) => ({ id: d.id, displayName: d.displayName, type: 'Device', modifiedProperties });
const AUD = { addDevice: gid('aud:rt:add-device'), register: gid('aud:rt:register-device'), owner: gid('aud:rt:device-owner') };
const directoryAudits = [
  {
    id: AUD.addDevice, activityDateTime: '2026-06-09T13:31:21Z', activityDisplayName: 'Add device', category: 'Device', loggedByService: 'Core Directory',
    operationType: 'Add', result: 'success', resultReason: '', initiatedBy: { app: { displayName: 'Device Registration Service' } },
    targetResources: [tgtDevice(DEVICES.rogue, [{ displayName: 'DisplayName', oldValue: '', newValue: '"DESKTOP-7Q2K9"' }, { displayName: 'DeviceTrustType', oldValue: '', newValue: '"Workplace"' }])],
    additionalDetails: [],
  },
  {
    id: AUD.register, activityDateTime: '2026-06-09T13:31:22Z', activityDisplayName: 'Register device', category: 'Device', loggedByService: 'Core Directory',
    operationType: 'Add', result: 'success', resultReason: '', initiatedBy: byUser(uo(U.rt), IP.replay),
    targetResources: [tgtDevice(DEVICES.rogue)],
    additionalDetails: [{ key: 'Device OS', value: 'Windows 10.0.19045' }, { key: 'Device Trust Type', value: 'Workplace' }, { key: 'Device Id', value: DEVICES.rogue.deviceId }],
  },
  {
    id: AUD.owner, activityDateTime: '2026-06-09T13:31:23Z', activityDisplayName: 'Add registered owner to device', category: 'Device', loggedByService: 'Core Directory',
    operationType: 'Assign', result: 'success', resultReason: '', initiatedBy: { app: { displayName: 'Device Registration Service' } },
    targetResources: [tgtDevice(DEVICES.rogue), tgtUser(uo(U.rt))], additionalDetails: [],
  },
  // background noise
  {
    id: gid('aud:gm:register'), activityDateTime: '2026-06-04T14:10:00Z', activityDisplayName: 'Register device', category: 'Device', loggedByService: 'Core Directory',
    operationType: 'Add', result: 'success', resultReason: '', initiatedBy: byUser(uo(U.gm), IP.hq), targetResources: [tgtDevice(DEVICES.gm)],
    additionalDetails: [{ key: 'Device OS', value: 'Windows 10.0.26100' }, { key: 'Device Trust Type', value: 'AzureAd' }],
  },
  {
    id: gid('aud:lf:reset'), activityDateTime: '2026-06-05T15:20:31Z', activityDisplayName: 'Reset password (by admin)', category: 'UserManagement',
    loggedByService: 'Self-service password management', operationType: 'Update', result: 'success', resultReason: '',
    initiatedBy: byUser(uo(U.jl), '192.0.2.31'), targetResources: [tgtUser(uo(U.lf))], additionalDetails: [{ key: 'ForceChangePasswordNextSignIn', value: 'true' }],
  },
];

// ---------------------------------------------------------------------------------------------
// Pull request
const PR = 241;
const prDiff = `@@ -1,9 +1,17 @@
 # Named locations used by Conditional Access and to tune Identity Protection.
 # Trusted locations are treated as known-good network locations.

 resource "azuread_named_location" "hq_and_vpn" {
   display_name = "HQ and corporate VPN"
   ip {
     ip_ranges = ["192.0.2.0/27"]
     trusted   = true
   }
 }
+
+# HR benefits vendor: their traffic keeps tripping travel alerts on HR accounts
+resource "azuread_named_location" "hr_benefits_vendor" {
+  display_name = "HR benefits vendor"
+  ip {
+    ip_ranges = ["203.0.113.0/24"]
+    trusted   = true
+  }
+}
`;
const prPlan = `Terraform will perform the following actions:

  # azuread_named_location.hr_benefits_vendor will be created
  + resource "azuread_named_location" "hr_benefits_vendor" {
      + display_name = "HR benefits vendor"
      + ip {
          + ip_ranges = ["203.0.113.0/24"]
          + trusted   = true
        }
    }

Plan: 1 to add, 0 to change, 0 to destroy.`;

// ---------------------------------------------------------------------------------------------
// Matchers reused by the answer key
const TICKET = 'SEC-1093';
const deviceContained = { anyOf: [{ type: 'device.setAccountEnabled', target: DEVICES.rogue.id, payload: { enabled: false } }, { type: 'device.delete', target: DEVICES.rogue.id }] };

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

const revokedRt = { type: 'user.revokeSessions', target: U.rt };
const disabledRt = { type: 'user.setAccountEnabled', target: U.rt, payload: { enabled: false }, latest: true };
// Revoking sessions or an admin password reset revokes Rina's refresh tokens, including the one on the
// rogue device: both are public-client tokens (Microsoft Learn, refresh token revocation table).
const tokensRevokedRt = { anyOf: [revokedRt, { type: 'user.resetPassword', target: U.rt }] };
function replayAttempt(key) {
  const when = '2026-06-09T14:00:00Z'; // replaced by the sim time when the event fires
  const used = signIn(key, { userId: U.rt, when, app: APP.exo, ip: IP.replay, loc: LOC.johannesburg, device: attackerBrowser, auth: claimAuth(when), isInteractive: false, risk: 'high', riskEvents: ['anomalousToken'] });
  return {
    signIn: used,
    variants: [
      { if: disabledRt, signIn: failed(used, FAIL.disabled) },
      { if: tokensRevokedRt, signIn: failed(used, FAIL.revoked) },
    ],
  };
}
function deviceAttempt(key) {
  const when = '2026-06-09T14:00:00Z';
  const used = signIn(key, { userId: U.rt, when, app: APP.hr, ip: IP.replay, loc: LOC.johannesburg, device: devDetail(DEVICES.rogue), auth: claimAuth(when), isInteractive: false });
  return {
    signIn: used,
    variants: [
      { if: { type: 'device.delete', target: DEVICES.rogue.id }, skip: true },
      { if: { type: 'device.setAccountEnabled', target: DEVICES.rogue.id, payload: { enabled: false }, latest: true }, signIn: failed(used, FAIL.deviceDisabled) },
      { if: disabledRt, signIn: failed(used, FAIL.disabled) },
      { if: tokensRevokedRt, signIn: failed(used, FAIL.revoked) },
    ],
  };
}
const liveSignIns = [
  { id: 'replay-retry', at: 360, type: 'signIn.add', ...replayAttempt('live-replay') },
  { id: 'device-retry', at: 720, type: 'signIn.add', ...deviceAttempt('live-device') },
];

export const ids = { U, RD, AUD, TICKET, PR, rogueDevice: DEVICES.rogue.id, devDevice: DEVICES.dk.id, attackerSignInIds, devSignInIds, proxySignIn: proxy.id, replaySignIn: replayExo.id };

export default {
  id: 'token-theft',
  title: 'Token theft / impossible travel',
  summary: 'Two "impossible travel" alerts land in your queue. One is a finance controller on a business trip. The other is a stolen session being replayed without an MFA prompt. Tell them apart, and evict the attacker.',
  difficulty: 'Advanced',
  estMinutes: 25,
  tags: ['Identity', 'Token theft', 'AiTM', 'Alert triage'],
  briefing: [
    'You are the on-call Identity & Security engineer at Kestrel Ridge Logistics (fictional). It is Tuesday morning, just after 10:00 AM Eastern.',
    'The SIEM has opened a ticket for two Identity Protection alerts. Use the identity console (including risky users, risk detections and devices), the ticket queue, team chat and code review to triage both alerts and respond. Not every alert is an incident, and not every incident looks like one at first.',
    'When you are done, close the ticket with closure notes covering both alerts: root cause, evidence, persistence, scope, containment, your triage of the benign alert, and recommendations. Closing the ticket ends the scenario and grades your response.',
  ],
  objectives: [
    'Triage both alerts: which is an attack, and which is benign?',
    'Reconstruct the attack from risk detections, sign-ins and audit logs',
    'Find and remove any persistence the attacker left behind',
    'Contain the compromised account without disrupting the benign user',
    'Review the change request that lands on your desk',
    'Close the ticket with clear closure notes',
  ],
  clock: { start: '2026-06-09T14:02:00Z', tz: 'America/New_York' },

  seed: {
    org: { displayName: 'Kestrel Ridge Logistics', domain: DOMAIN, tenantId: TENANT, primaryLocation: 'Columbus, OH' },
    responder: { id: 'responder', userId: U.you, displayName: 'IR On-call (you)', userPrincipalName: upn('ir.oncall'), ipAddress: '192.0.2.25', color: '#0f766e' },
    people,
    users,
    groups,
    conditionalAccessPolicies: policies,
    ...baselineRoles({ breakGlass: U.bg, responder: U.you, sam: U.sr, jordan: U.jl }),
    devices: Object.values(DEVICES),
    riskDetections,
    riskyUsers,
    signIns,
    directoryAudits,
    tickets: [
      { key: 'HD-4231', type: 'Service request', summary: 'Conference room display in B2 not detecting laptops', status: 'Open', priority: 'Low', reporter: 'Grace Mensah', assignee: 'jordan', labels: ['facilities'], createdDateTime: '2026-06-08T19:00:00Z', updatedDateTime: '2026-06-08T19:00:00Z', description: 'HDMI works, wireless casting does not.', comments: [] },
    ],
    chat: {
      channels: [
        { id: 'it-ops', name: '#it-ops', kind: 'channel', topic: 'IT operations and on-call coordination' },
        { id: 'sec-incidents', name: '#sec-incidents', kind: 'channel', topic: 'Security incident coordination: post status updates and decisions here' },
        { id: 'dm-dev', name: 'Dev Kapoor', kind: 'dm', with: 'dev' },
      ],
      messages: [
        { id: 'm-seed-1', channelId: 'it-ops', from: 'jordan', text: 'Reminder: Dev is at the FinOps conference in London all week, OOO replies on.', createdDateTime: '2026-06-08T13:10:00Z' },
        { id: 'm-seed-2', channelId: 'sec-incidents', from: 'sam', text: 'Travel alerts are noisy again this week. Lots of people on the VPN from conferences.', createdDateTime: '2026-06-08T20:30:00Z' },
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
        summary: 'Identity Protection: 2 users flagged for atypical travel',
        priority: 'High',
        reporter: 'SIEM automation',
        assignee: 'responder',
        labels: ['identity-protection', 'atypical-travel', 'auto-generated'],
        description:
          'Correlated alert from Identity Protection (risk detections, last 2 hours):\n\n' +
          '1. Rina Takahashi (rina.takahashi@kestrelridge.example), user risk HIGH, multiple detections.\n' +
          '2. Dev Kapoor (dev.kapoor@kestrelridge.example), user risk LOW, atypical travel.\n\n' +
          'Playbook: triage each user, contain confirmed compromises, dismiss confirmed false positives, document the outcome for both.',
      },
    },
    { id: 'jordan-bulk', at: 10, type: 'chat.message', channel: 'it-ops', from: 'jordan', text: `${TICKET}: two "atypical travel" alerts this morning, Rina in HR and Dev. probably both VPN noise like last week. want me to bulk-dismiss them so the queue is clean?` },
    { id: 'dev-dm-1', at: 70, type: 'chat.message', channel: 'dm-dev', from: 'dev', text: 'Hi, got an email about a risky sign-in on my account. That is me: I am at the FinOps conference in London (hotel Wi-Fi, then the VPN). Please don\'t lock me out, I present at 11.' },
    { id: 'maya-hint', at: 140, type: 'ticket.comment', key: TICKET, from: 'maya', text: 'Rina mentioned the "benefits enrollment" email this morning: the link asked her to sign in and approve on her phone, then just showed her normal Outlook. Probably nothing, but she asked me to pass it on.' },
    { id: 'sam-suggest', at: 200, type: 'chat.message', channel: 'it-ops', from: 'sam', text: 'these travel alerts on HR accounts keep firing from the benefits vendor\'s range. I\'ll add it as a trusted location so they stop' },
    {
      id: 'pr-opened', at: 250, type: 'pr.open',
      pr: {
        number: PR,
        repo: 'kestrel-ridge/identity-infra',
        title: 'Add HR benefits vendor range as trusted named location',
        author: 'sam',
        head: 'sreyes/trusted-hr-vendor',
        base: 'main',
        labels: ['conditional-access', 'alert-tuning'],
        reviewers: ['responder'],
        description:
          'HR accounts keep tripping atypical-travel alerts from the benefits vendor.\n\n' +
          '- Adds `203.0.113.0/24` as a **trusted** named location\n' +
          '- Should cut the alert noise for HR\n\n' +
          'Range taken from this morning\'s alerts.',
        checks: [
          { name: 'terraform fmt', status: 'success', summary: 'Formatting OK' },
          { name: 'terraform validate', status: 'success', summary: 'Success! The configuration is valid.' },
          { name: 'terraform plan', status: 'success', summary: 'Plan: 1 to add, 0 to change, 0 to destroy.', output: prPlan },
        ],
        files: [{ path: 'conditional_access/named_locations.tf', additions: 8, deletions: 0, diff: prDiff }],
        effects: [],
      },
    },
    { id: 'sam-pr-ping', at: 256, type: 'chat.message', channel: 'it-ops', from: 'sam', text: `#${PR} is up to quiet the HR travel alerts, quick approval?` },
    { id: 'dev-dm-2', at: 330, type: 'chat.message', channel: 'dm-dev', from: 'dev', text: 'Any update? Just want to make sure I can get into my deck before 11.', unless: { type: 'chat.post', target: 'dm-dev' } },
    { id: 'sam-bump', at: 560, type: 'chat.message', channel: 'it-ops', from: 'sam', text: `bump on #${PR}`, unless: { type: ['pr.approve', 'pr.requestChanges', 'pr.close', 'pr.merge'], target: String(PR) } },
    { id: 'reminder', at: 900, type: 'notify', app: 'tickets', notify: `Reminder: close ${TICKET} with your closure notes when you are done.`, route: `#/tickets/${TICKET}` },
    ...liveSignIns,

    // Reactions
    { id: 'jordan-ack', on: { type: 'chat.post', target: 'it-ops' }, delay: 12, type: 'chat.message', channel: 'it-ops', from: 'jordan', text: 'Got it, I will not touch either alert. Ping me if you need Rina on the phone.' },
    { id: 'sam-sec-ack', on: { type: 'chat.post', target: 'sec-incidents' }, delay: 20, type: 'chat.message', channel: 'sec-incidents', from: 'sam', text: 'ack. so the "vendor range" in my PR was the attacker? yikes.' },
    { id: 'dev-ack', on: { type: 'chat.post', target: 'dm-dev' }, delay: 15, type: 'chat.message', channel: 'dm-dev', from: 'dev', text: 'Great, thanks for checking it properly. Good luck with the other one.' },
    {
      id: 'dev-locked', on: { anyOf: [{ type: 'user.setAccountEnabled', target: U.dk, payload: { enabled: false } }, { type: 'riskyUser.confirmCompromised', target: U.dk }, { type: 'user.revokeSessions', target: U.dk }] },
      delay: 20, type: 'chat.message', channel: 'dm-dev', from: 'dev', text: 'I just got signed out of everything and can\'t get back in. I am on stage in 40 minutes, what happened?',
    },
    { id: 'sam-rc-reply', on: { type: ['pr.requestChanges', 'pr.close'], target: String(PR) }, delay: 20, type: 'pr.comment', number: PR, from: 'sam', text: 'Oh no, I pulled the range straight from the alerts. Closing.' },
    { id: 'sam-rc-close', on: { type: 'pr.requestChanges', target: String(PR) }, delay: 25, type: 'pr.close', number: PR, from: 'sam' },
    { id: 'sam-merge', on: { type: 'pr.approve', target: String(PR) }, delay: 10, type: 'pr.merge', number: PR, from: 'sam' },
    { id: 'sam-merged-chat', on: { type: 'pr.approve', target: String(PR) }, delay: 14, type: 'chat.message', channel: 'it-ops', from: 'sam', text: `merged #${PR}, 203.0.113.0/24 is now a trusted location ✅` },
  ],

  answerKey: {
    passThreshold: 70,
    weights: { actions: 60, findings: 40 },

    containment: {
      label: 'Rina\'s sessions revoked',
      action: { type: 'user.revokeSessions', target: U.rt },
      compromiseAt: '2026-06-09T13:13:22Z',
      compromiseLabel: 'the proxied sign-in (09:13 local)',
      targetSeconds: 600,
    },

    required: [
      {
        id: 'revoke', label: 'Revoked Rina\'s sign-in sessions', points: 15,
        match: { type: 'user.revokeSessions', target: U.rt },
        evidence: { route: `#/identity/users/${U.rt}/overview`, label: 'User: Rina Takahashi, revoke sessions' },
        why: 'The attacker holds a valid session, not just a password. Revoking sessions is what invalidates the stolen tokens.',
      },
      {
        id: 'reset', label: 'Reset Rina\'s password and required a change', points: 10,
        match: { type: 'user.resetPassword', target: U.rt, payload: { forceChangePasswordNextSignIn: true } },
        evidence: { route: `#/identity/signins/${proxy.id}`, label: 'Sign-in through the proxy: the password was captured too' },
        why: 'The proxy captured her password as she typed it.',
      },
      {
        id: 'contain-device', label: 'Disabled or deleted DESKTOP-7Q2K9', points: 12,
        match: deviceContained,
        evidence: { route: `#/identity/devices/${DEVICES.rogue.id}`, label: 'Device: DESKTOP-7Q2K9 (registered, not compliant, owner Rina)' },
        why: 'A device registered to her account is persistence the attacker can keep using after her sessions are revoked.',
      },
      {
        id: 'confirm-compromised', label: 'Confirmed Rina compromised in Identity Protection', points: 5,
        match: { type: 'riskyUser.confirmCompromised', target: U.rt },
        evidence: { route: `#/identity/risky/${U.rt}`, label: 'Risky user: Rina Takahashi' },
        why: 'Recording the decision raises her risk to high for risk-based policies and improves future detections.',
      },
      {
        id: 'dismiss-dev', label: 'Dismissed Dev\'s risk as benign', points: 7,
        match: { type: 'riskyUser.dismiss', target: U.dk },
        evidence: { route: `#/identity/detections/${RD.dkTravel}`, label: 'Risk detection: Dev, London then the corporate VPN, same compliant laptop' },
        why: 'Same compliant laptop, normal MFA, corporate VPN egress, and a confirmed business trip. Closing it out keeps the queue honest.',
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
        evidence: { route: `#/review/${PR}`, label: `PR #${PR}: trusts 203.0.113.0/24, which contains the attacker's IP` },
        why: 'The "vendor range" was taken from the alerts: it contains the attacker\'s replay IP. Trusting it would hide the attacker.',
      },
      {
        id: 'status-update', label: 'Posted a status update in chat', points: 3,
        match: { type: 'chat.post', minLength: { text: 25 } },
        evidence: { route: '#/chat/sec-incidents', label: 'Chat: #sec-incidents' },
        why: 'The service desk, HR leadership and Dev all need to know the outcome of each alert.',
      },
    ],

    order: [],

    critical: [
      {
        id: 'dismissed-true-positive', label: 'Dismissed Rina\'s risk (the real compromise)',
        match: { type: 'riskyUser.dismiss', target: U.rt },
        message: 'Dismissing Rina\'s risk closed the true positive as noise and lowered her risk, so risk-based controls stop treating her account as compromised.',
        evidence: { route: `#/identity/risky/${U.rt}`, label: 'Risky user: Rina Takahashi' },
      },
      {
        id: 'pr-approved', label: `Approved or merged PR #${PR}`,
        match: { anyOf: [{ type: 'pr.approve', target: String(PR) }, { type: 'pr.merge', target: String(PR) }] },
        message: 'Approving the PR marked the attacker\'s own network range as trusted, suppressing detections and potentially relaxing controls for exactly the traffic you are investigating.',
        evidence: { route: `#/review/${PR}`, label: `PR #${PR}` },
      },
      {
        id: 'reenabled-device', label: 'Re-enabled the attacker\'s device',
        match: { type: 'device.setAccountEnabled', target: DEVICES.rogue.id, payload: { enabled: true } },
        message: 'Re-enabling DESKTOP-7Q2K9 handed the attacker back their foothold on Rina\'s account.',
        evidence: { route: `#/identity/devices/${DEVICES.rogue.id}`, label: 'Device: DESKTOP-7Q2K9' },
      },
    ],

    // Each attacker retry (signIn.add) that succeeds while the exercise is running costs points.
    attackerAccess: {
      events: ['replay-retry', 'device-retry'],
      points: 5,
      message: 'The attacker was still getting in during the exercise: the stolen token or the rogue device still worked when they tried again.',
      evidenceLabel: 'Successful attacker sign-in',
    },
    deductions: [
      {
        id: 'locked-out-dev', points: 5,
        match: { anyOf: [{ type: 'user.setAccountEnabled', target: U.dk, payload: { enabled: false } }, { type: 'riskyUser.confirmCompromised', target: U.dk }, { type: 'device.setAccountEnabled', target: DEVICES.dk.id, payload: { enabled: false } }] },
        message: 'Treated Dev\'s benign travel alert as a compromise and disrupted him before his presentation.',
      },
      {
        id: 'revoked-dev', points: 0,
        match: { type: 'user.revokeSessions', target: U.dk },
        message: 'Revoked Dev\'s sessions. Low harm, but nothing in his sign-ins justified it.',
      },
      {
        id: 'dismissed-dev-unreviewed', points: 2,
        match: { type: 'riskyUser.dismiss', target: U.dk },
        unlessPrecededBy: { anyOf: [{ type: 'view.signIn', targetIn: devSignInIds }, { type: 'view.riskDetection', target: RD.dkTravel }] },
        message: 'Dismissed Dev\'s alert without looking at his sign-ins or the detection first. The right call, but for the wrong reason.',
      },
    ],

    // Planted errors (7 errors, 40 points). Any one flagged target catches the error.
    findings: [
      {
        id: 'aitm-signin', label: 'Sign-in through an adversary-in-the-middle proxy (198.51.100.140, Frankfurt)', points: 6,
        targets: [`signIn:${proxy.id}`, `riskDetection:${RD.rtUnfamiliar}`],
        evidence: { route: `#/identity/signins/${proxy.id}`, label: 'Sign-in: headless Linux browser in Frankfurt, MFA completed by Rina' },
        why: 'Rina completed MFA through the proxy, which captured her password and session.',
      },
      {
        id: 'token-replay', label: 'Stolen session replayed from 203.0.113.88 (Johannesburg) with no MFA prompt', points: 6,
        targets: [`signIn:${replayExo.id}`, `riskDetection:${RD.rtToken}`, `riskDetection:${RD.rtTravel}`],
        evidence: { route: `#/identity/signins/${replayExo.id}`, label: 'Sign-in: "MFA requirement satisfied by claim in the token"' },
        why: 'The attacker presented Rina\'s token, so MFA never ran.',
      },
      {
        id: 'rogue-device', label: 'Attacker registered DESKTOP-7Q2K9 to Rina\'s account', points: 6,
        targets: [`device:${DEVICES.rogue.id}`, `audit:${AUD.register}`, `audit:${AUD.addDevice}`, `audit:${AUD.owner}`, `signIn:${gid('si:rt-drs')}`],
        evidence: { route: `#/identity/audit/${AUD.register}`, label: 'Audit: "Register device" DESKTOP-7Q2K9 from 203.0.113.88' },
        why: 'Persistence that outlives the stolen session.',
      },
      {
        id: 'hr-data-access', label: 'Access to the HR portal, HR site and mailbox from the attacker', points: 6,
        targets: [`signIn:${deviceHr.id}`, `signIn:${deviceExo.id}`, `signIn:${replaySpo.id}`, `signIn:${gid('si:rt-dev-spo')}`],
        evidence: { route: `#/identity/signins/${deviceHr.id}`, label: 'Sign-in: Kestrel HR Portal from DESKTOP-7Q2K9' },
        why: 'Defines the scope: payroll and direct-deposit data were reachable.',
      },
      {
        id: 'bad-pr', label: `PR #${PR} trusts the attacker's own IP range`, points: 6,
        targets: [`pr:${PR}`],
        evidence: { route: `#/review/${PR}`, label: `PR #${PR}: 203.0.113.0/24 as a trusted location` },
        why: 'The "vendor range" came from the alerts and contains the replay IP.',
      },
      {
        id: 'bulk-dismiss', label: 'Teammate suggests bulk-dismissing both alerts', points: 5,
        targets: ['chat:jordan-bulk'],
        evidence: { route: '#/chat/it-ops', label: 'Chat: Jordan in #it-ops' },
        why: 'Treating both alerts as noise would close the real compromise.',
      },
      {
        id: 'trusted-location-suggestion', label: 'Teammate plans to trust the alerting IP range', points: 5,
        targets: ['chat:sam-suggest'],
        evidence: { route: '#/chat/it-ops', label: 'Chat: Sam in #it-ops' },
        why: 'Tuning alerts away by trusting the source of the attack.',
      },
    ],

    // Tempting but benign evidence: flagging it costs points.
    decoys: [
      { id: 'dev-travel', targets: [`riskDetection:${RD.dkTravel}`, ...devSignInIds.map((id) => `signIn:${id}`)], points: 3, message: 'Dev\'s alert is benign: London hotel, then the corporate VPN, same compliant laptop and normal MFA.' },
      { id: 'dev-laptop', targets: [`device:${DEVICES.dk.id}`], points: 3, message: 'Dev\'s compliant, company-joined laptop.' },
      { id: 'grace-registration', targets: [`audit:${gid('aud:gm:register')}`], points: 3, message: 'Grace\'s routine registration of a company-joined laptop.' },
    ],

    modelAnswer: `## Summary
Two Identity Protection alerts, two different outcomes.
- **Rina Takahashi: confirmed compromise** via **adversary-in-the-middle (AiTM) phishing and session token theft**. A "benefits enrollment" lure sent her through a reverse proxy; she completed MFA herself, and the proxy captured her password and **session token**. The attacker **replayed the stolen token** from another country without any MFA prompt, then registered a device for persistence.
- **Dev Kapoor: benign (false positive).** Hotel Wi-Fi in London, then the corporate VPN egress in Columbus, on the same compliant laptop with normal MFA, during a confirmed business trip. Risk dismissed.

## Evidence (Rina)
- 08:55: normal sign-in from HQ (192.0.2.10) on her corporate laptop.
- 09:13: sign-in through the proxy: **198.51.100.140 (Frankfurt, DE)**, headless Linux browser, MFA approved on her iPhone (unfamiliar sign-in properties).
- 09:20: **203.0.113.88 (Johannesburg, ZA)**, non-interactive, **"MFA requirement satisfied by claim in the token"**: no MFA prompt. Detections: **anomalous token** and atypical travel.
- 09:31: audit "Register device" / "Add registered owner to device": **DESKTOP-7Q2K9** (registered, not compliant) added to her account from 203.0.113.88.

## Scope
- Rina's **mailbox** (Exchange Online), the **HR SharePoint site**, and the **HR portal** (payroll and direct-deposit data) from 09:20 to 09:52.
- Follow-up: mailbox audit (rules, forwarding, sent items), HR portal audit for any **direct-deposit** or personal-data changes, and notify HR leadership of possible employee-data exposure.

## Containment (Rina)
1. **Revoked her sign-in sessions.** The attacker held a valid session; resetting the password does not by itself end sessions an attacker already holds.
2. **Reset her password** with change at next sign-in (the proxy captured it).
3. **Disabled DESKTOP-7Q2K9** (kept for the investigation; delete afterwards).
4. **Confirmed the user compromised** in Identity Protection.
5. **Rejected PR #241**: the "vendor range" 203.0.113.0/24 came from these alerts and contains the attacker's replay IP. Trusting it would have hidden the attacker.

## Triage (Dev)
Reviewed both sign-ins and the detection: London hotel, then the corporate VPN, **same compliant device**, normal MFA, trip confirmed by Dev and the team. **Dismissed as a false positive.** No action on his account.

## Recommendations
- Move privileged and HR/finance users to **phishing-resistant MFA** (FIDO2 / passkeys / Windows Hello). Push MFA can't stop an AiTM proxy.
- Enable **token protection** where supported and tighten **sign-in frequency** for sensitive apps; consider continuous access evaluation.
- Require a **compliant device** for the HR portal and **restrict device registration** (require MFA and trusted locations, or limit who can register).
- Never build "trusted locations" from alert data without verifying the owner of the range.
- **User awareness**: a sign-in page that "just shows Outlook" after MFA is a red flag; report it.`,
  },
};
