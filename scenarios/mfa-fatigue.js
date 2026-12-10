// Scenario 1: MFA fatigue -> compromised account
//
// Everything here is fictional: the company, people, tenant, devices and IP addresses
// (all IPs are from the RFC 5737 documentation ranges 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24).
// Identity records follow Microsoft Graph resource shapes (signIn, user, group,
// conditionalAccessPolicy, authentication methods, directoryAudit) so the field names carry over.
//
// The module may use helper code to build its data, but the default export must be plain data
// (it is structuredClone'd by the loader). See docs/SCENARIO_AUTHORING.md.

// ---------------------------------------------------------------------------------------------
// Deterministic GUID-like ids so every load produces identical data (stable tests, stable links)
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

// ---------------------------------------------------------------------------------------------
// Directory objects
const U = {
  mo: gid('user:marisol.ortega'),
  dk: gid('user:dev.kapoor'),
  sr: gid('user:sam.reyes'),
  jl: gid('user:jordan.lee'),
  you: gid('user:ir.oncall'),
  lf: gid('user:lena.fischer'),
  gm: gid('user:grace.mensah'),
  oc: gid('user:owen.clarke'),
  rt: gid('user:rina.takahashi'),
  tn: gid('user:tomas.novak'),
  bg: gid('user:emergency.access01'),
  scan: gid('user:svc-scanner'),
};

const G = {
  excl: gid('group:ca-exclude-mfa'),
  all: gid('group:all-staff'),
  fin: gid('group:finance'),
  ap: gid('group:finance-ap'),
  spfin: gid('group:sp-finance'),
  itops: gid('group:it-operations'),
  admins: gid('group:identity-admins'),
  sales: gid('group:sales'),
};

const CA = {
  mfaAll: gid('ca:001'),
  legacy: gid('ca:002'),
  admins: gid('ca:003'),
  risk: gid('ca:004'),
};

const M = {
  moPw: gid('am:mo:pw'),
  moPhone: gid('am:mo:iphone'),
  moSms: gid('am:mo:sms'),
  rogue: gid('am:mo:pixel'),
};

const APP = {
  exo: { appDisplayName: 'Office 365 Exchange Online', appId: gid('app:exo'), resourceDisplayName: 'Office 365 Exchange Online' },
  spo: { appDisplayName: 'Office 365 SharePoint Online', appId: gid('app:spo'), resourceDisplayName: 'Office 365 SharePoint Online' },
  erp: { appDisplayName: 'Kestrel Finance ERP', appId: gid('app:erp'), resourceDisplayName: 'Kestrel Finance ERP' },
  mysi: { appDisplayName: 'My Sign-Ins', appId: gid('app:mysignins'), resourceDisplayName: 'Security info registration' },
  portal: { appDisplayName: 'Admin portal', appId: gid('app:portal'), resourceDisplayName: 'Directory admin API' },
};

const LOC = {
  columbus: { city: 'Columbus', state: 'Ohio', countryOrRegion: 'US', geoCoordinates: { latitude: 39.9612, longitude: -82.9988 } },
  dallas: { city: 'Dallas', state: 'Texas', countryOrRegion: 'US', geoCoordinates: { latitude: 32.7767, longitude: -96.797 } },
  cleveland: { city: 'Cleveland', state: 'Ohio', countryOrRegion: 'US', geoCoordinates: { latitude: 41.4993, longitude: -81.6944 } },
  bucharest: { city: 'Bucharest', state: 'Bucuresti', countryOrRegion: 'RO', geoCoordinates: { latitude: 44.4268, longitude: 26.1025 } },
  singapore: { city: 'Singapore', state: 'Singapore', countryOrRegion: 'SG', geoCoordinates: { latitude: 1.2897, longitude: 103.8501 } },
};

const IP = {
  hq: '192.0.2.10',
  dallas: '192.0.2.44',
  itdesk: '192.0.2.31',
  you: '192.0.2.25',
  home: '192.0.2.61',
  printers: '192.0.2.200',
  attacker1: '203.0.113.47',
  attacker2: '198.51.100.23',
};

const people = [
  { id: 'jordan', userId: U.jl, displayName: 'Jordan Lee', title: 'Service Desk Analyst', color: '#2563eb', userPrincipalName: upn('jordan.lee'), ipAddress: IP.itdesk },
  { id: 'dev', userId: U.dk, displayName: 'Dev Kapoor', title: 'Finance Controller', color: '#9333ea', userPrincipalName: upn('dev.kapoor') },
  { id: 'sam', userId: U.sr, displayName: 'Sam Reyes', title: 'Systems Engineer, IT Ops', color: '#0d9488', userPrincipalName: upn('sam.reyes') },
  { id: 'marisol', userId: U.mo, displayName: 'Marisol Ortega', title: 'AP Specialist, Finance', color: '#db2777', userPrincipalName: upn('marisol.ortega') },
  { id: 'terraform', displayName: 'identity-infra pipeline', title: 'Service principal', color: '#475569', app: 'identity-infra-terraform (service principal)' },
];

// ---------------------------------------------------------------------------------------------
// Users (microsoft.graph.user)
function user(id, local, displayName, jobTitle, department, extra = {}) {
  return {
    id,
    userPrincipalName: upn(local),
    mail: upn(local),
    displayName,
    givenName: displayName.split(' ')[0],
    surname: displayName.split(' ').slice(1).join(' '),
    jobTitle,
    department,
    officeLocation: 'Columbus HQ',
    usageLocation: 'US',
    userType: 'Member',
    accountEnabled: true,
    createdDateTime: '2023-02-06T15:20:00Z',
    lastPasswordChangeDateTime: '2026-01-19T14:02:11Z',
    signInSessionsValidFromDateTime: '2026-01-19T14:02:11Z',
    onPremisesSyncEnabled: false,
    authenticationMethods: [
      { id: gid(`am:${local}:pw`), '@odata.type': '#microsoft.graph.passwordAuthenticationMethod', createdDateTime: '2026-01-19T14:02:11Z' },
      {
        id: gid(`am:${local}:app`), '@odata.type': '#microsoft.graph.microsoftAuthenticatorAuthenticationMethod',
        displayName: 'iPhone 13', deviceTag: 'SoftwareTokenActivated', phoneAppVersion: '6.8.4', createdDateTime: '2024-05-14T13:10:00Z',
      },
    ],
    ...extra,
  };
}

const users = [
  user(U.mo, 'marisol.ortega', 'Marisol Ortega', 'AP Specialist', 'Finance', {
    accountEnabled: false, // disabled by the service desk at 07:48 local; see directory audit
    createdDateTime: '2022-08-29T13:00:00Z',
    lastPasswordChangeDateTime: '2026-02-23T13:41:52Z',
    signInSessionsValidFromDateTime: '2026-02-23T13:41:52Z',
    mobilePhone: '+1 614 555 0142',
    manager: U.dk,
    authenticationMethods: [
      { id: M.moPw, '@odata.type': '#microsoft.graph.passwordAuthenticationMethod', createdDateTime: '2026-02-23T13:41:52Z' },
      {
        id: M.moPhone, '@odata.type': '#microsoft.graph.microsoftAuthenticatorAuthenticationMethod',
        displayName: 'iPhone 14', deviceTag: 'SoftwareTokenActivated', phoneAppVersion: '6.8.4', createdDateTime: '2024-09-03T14:22:07Z',
      },
      { id: M.moSms, '@odata.type': '#microsoft.graph.phoneAuthenticationMethod', phoneNumber: '+1 614 555 0142', phoneType: 'mobile', smsSignInState: 'notAllowedByPolicy' },
      {
        id: M.rogue, '@odata.type': '#microsoft.graph.microsoftAuthenticatorAuthenticationMethod',
        displayName: 'Pixel 7', deviceTag: 'SoftwareTokenActivated', phoneAppVersion: '6.7.9', createdDateTime: '2026-04-14T07:14:22Z',
      },
    ],
  }),
  user(U.dk, 'dev.kapoor', 'Dev Kapoor', 'Finance Controller', 'Finance', { mobilePhone: '+1 614 555 0107' }),
  user(U.sr, 'sam.reyes', 'Sam Reyes', 'Systems Engineer', 'IT Operations'),
  user(U.jl, 'jordan.lee', 'Jordan Lee', 'Service Desk Analyst', 'IT Operations'),
  user(U.you, 'ir.oncall', 'IR On-call (you)', 'Identity & Security Engineer', 'Information Security'),
  user(U.lf, 'lena.fischer', 'Lena Fischer', 'AP Clerk', 'Finance', { officeLocation: 'Dallas Branch' }),
  user(U.gm, 'grace.mensah', 'Grace Mensah', 'Financial Analyst', 'Finance'),
  user(U.oc, 'owen.clarke', 'Owen Clarke', 'Payroll Administrator', 'Finance'),
  user(U.rt, 'rina.takahashi', 'Rina Takahashi', 'HR Business Partner', 'People'),
  user(U.tn, 'tomas.novak', 'Tomas Novak', 'Account Executive', 'Sales', { officeLocation: 'Dallas Branch' }),
  user(U.bg, 'emergency.access01', 'Emergency Access 01', null, null, {
    officeLocation: null, createdDateTime: '2021-11-02T16:00:00Z',
    authenticationMethods: [
      { id: gid('am:bg:pw'), '@odata.type': '#microsoft.graph.passwordAuthenticationMethod', createdDateTime: '2025-11-03T16:00:00Z' },
      { id: gid('am:bg:fido'), '@odata.type': '#microsoft.graph.fido2AuthenticationMethod', displayName: 'Security key (safe A)', model: 'FIDO2 key', createdDateTime: '2025-11-03T16:05:00Z' },
    ],
  }),
  user(U.scan, 'svc-scanner', 'svc-scanner (3rd floor MFP)', null, null, {
    officeLocation: null, createdDateTime: '2020-06-15T12:00:00Z',
    authenticationMethods: [{ id: gid('am:scan:pw'), '@odata.type': '#microsoft.graph.passwordAuthenticationMethod', createdDateTime: '2025-12-30T12:00:00Z' }],
  }),
];

// ---------------------------------------------------------------------------------------------
// Groups (microsoft.graph.group)
const group = (id, displayName, description, members, extra = {}) => ({
  id, displayName, description, securityEnabled: true, mailEnabled: false, groupTypes: [], createdDateTime: '2022-01-10T12:00:00Z', members, ...extra,
});
const groups = [
  group(G.excl, 'CA-Exclude-MFA', 'Excluded from CA001 (require MFA). Break-glass and CAB-approved service accounts ONLY. Managed in identity-infra.', [U.bg, U.scan], { isManagedByCode: true }),
  group(G.all, 'All Staff', 'All employees', [U.mo, U.dk, U.sr, U.jl, U.you, U.lf, U.gm, U.oc, U.rt, U.tn]),
  group(G.fin, 'Finance', 'Finance department', [U.mo, U.dk, U.lf, U.gm, U.oc]),
  group(G.ap, 'Finance - Accounts Payable', 'AP team; approvers in Kestrel Finance ERP', [U.mo, U.lf, U.dk]),
  group(G.spfin, 'SP-Finance-Site-Members', 'Members of the Finance document site (vendor banking details, payment runs)', [U.mo, U.dk, U.lf, U.gm, U.oc]),
  group(G.itops, 'IT Operations', 'IT Ops and service desk', [U.sr, U.jl, U.you]),
  group(G.admins, 'Identity Admins', 'Privileged identity administrators (PIM-eligible)', [U.you, U.sr]),
  group(G.sales, 'Sales', 'Sales department', [U.tn]),
];

// ---------------------------------------------------------------------------------------------
// Conditional Access policies (microsoft.graph.conditionalAccessPolicy)
const policies = [
  {
    id: CA.mfaAll,
    displayName: 'CA001: Require MFA for all users',
    state: 'enabled',
    createdDateTime: '2023-03-01T15:00:00Z',
    modifiedDateTime: '2025-12-30T12:10:00Z',
    conditions: {
      users: { includeUsers: ['All'], excludeUsers: [], includeGroups: [], excludeGroups: [G.excl], includeRoles: [], excludeRoles: [] },
      applications: { includeApplications: ['All'], excludeApplications: [] },
      clientAppTypes: ['all'],
      locations: null,
      signInRiskLevels: [],
      userRiskLevels: [],
    },
    grantControls: { operator: 'OR', builtInControls: ['mfa'] },
    sessionControls: null,
  },
  {
    id: CA.legacy,
    displayName: 'CA002: Block legacy authentication',
    state: 'enabled',
    createdDateTime: '2023-03-01T15:05:00Z',
    modifiedDateTime: '2025-12-30T12:10:00Z',
    conditions: {
      users: { includeUsers: ['All'], excludeUsers: [], includeGroups: [], excludeGroups: [G.excl], includeRoles: [], excludeRoles: [] },
      applications: { includeApplications: ['All'], excludeApplications: [] },
      clientAppTypes: ['exchangeActiveSync', 'other'],
      locations: null,
      signInRiskLevels: [],
      userRiskLevels: [],
    },
    grantControls: { operator: 'OR', builtInControls: ['block'] },
    sessionControls: null,
  },
  {
    id: CA.admins,
    displayName: 'CA003: Require compliant device for admin portals',
    state: 'enabled',
    createdDateTime: '2023-05-11T15:00:00Z',
    modifiedDateTime: '2025-06-02T18:30:00Z',
    conditions: {
      users: { includeUsers: [], excludeUsers: [U.bg], includeGroups: [G.admins], excludeGroups: [], includeRoles: [], excludeRoles: [] },
      applications: { includeApplications: [APP.portal.appId], excludeApplications: [] },
      clientAppTypes: ['all'],
      locations: null,
      signInRiskLevels: [],
      userRiskLevels: [],
    },
    grantControls: { operator: 'AND', builtInControls: ['mfa', 'compliantDevice'] },
    sessionControls: null,
  },
  {
    id: CA.risk,
    displayName: 'CA004: Block high sign-in risk (report-only)',
    state: 'enabledForReportingButNotEnforced',
    createdDateTime: '2026-04-08T19:12:00Z',
    modifiedDateTime: '2026-04-08T19:12:00Z',
    conditions: {
      users: { includeUsers: ['All'], excludeUsers: [], includeGroups: [], excludeGroups: [G.excl], includeRoles: [], excludeRoles: [] },
      applications: { includeApplications: ['All'], excludeApplications: [] },
      clientAppTypes: ['all'],
      locations: null,
      signInRiskLevels: ['high'],
      userRiskLevels: [],
    },
    grantControls: { operator: 'OR', builtInControls: ['block'] },
    sessionControls: null,
  },
];
const caName = Object.fromEntries(policies.map((p) => [p.id, p.displayName]));

// ---------------------------------------------------------------------------------------------
// Sign-in logs (microsoft.graph.signIn)
const DEV = {
  moLaptop: { deviceId: gid('dev:fin-lt0142'), displayName: 'KRL-FIN-LT0142', operatingSystem: 'Windows 11', browser: 'Edge 123.0.2420', isCompliant: true, isManaged: true, trustType: 'Azure AD joined' },
  corp: (n) => ({ deviceId: gid(`dev:${n}`), displayName: n, operatingSystem: 'Windows 11', browser: 'Edge 123.0.2420', isCompliant: true, isManaged: true, trustType: 'Azure AD joined' }),
  attackerLinux: { deviceId: '', displayName: '', operatingSystem: 'Linux', browser: 'Chrome 123.0.0', isCompliant: false, isManaged: false, trustType: '' },
  attackerWin: { deviceId: '', displayName: '', operatingSystem: 'Windows 10', browser: 'Chrome 122.0.0', isCompliant: false, isManaged: false, trustType: '' },
  printer: { deviceId: '', displayName: '', operatingSystem: '', browser: '', isCompliant: false, isManaged: false, trustType: '' },
};

const STATUS = {
  ok: { errorCode: 0, failureReason: null, additionalDetails: null },
  declined: { errorCode: 500121, failureReason: 'Authentication failed during strong authentication request.', additionalDetails: 'MFA denied; user declined the authentication' },
  noResponse: { errorCode: 500121, failureReason: 'Authentication failed during strong authentication request.', additionalDetails: 'MFA denied; user did not respond to mobile app notification' },
  badPassword: { errorCode: 50126, failureReason: 'Error validating credentials due to invalid username or password.', additionalDetails: null },
  disabled: { errorCode: 50057, failureReason: 'The user account is disabled.', additionalDetails: null },
};

const plusSec = (iso, s) => new Date(Date.parse(iso) + s * 1000).toISOString().replace('.000Z', 'Z');

function authDetails(when, second) {
  const steps = [
    { authenticationStepDateTime: when, authenticationMethod: 'Password', authenticationMethodDetail: 'Password in the cloud', succeeded: true, authenticationStepResultDetail: 'Correct password', authenticationStepRequirement: 'Primary authentication' },
  ];
  if (second === 'badPassword') {
    steps[0] = { ...steps[0], succeeded: false, authenticationStepResultDetail: 'Invalid username or password or Invalid on-premise username or password.' };
  } else if (second === 'claim') {
    steps.push({ authenticationStepDateTime: when, authenticationMethod: 'Previously satisfied', authenticationMethodDetail: null, succeeded: true, authenticationStepResultDetail: 'MFA requirement satisfied by claim in the token', authenticationStepRequirement: 'Multifactor authentication' });
  } else if (second && second.push) {
    const { device, result } = second.push;
    steps.push({
      authenticationStepDateTime: plusSec(when, result === 'approved' ? 9 : 61),
      authenticationMethod: 'Mobile app notification',
      authenticationMethodDetail: device,
      succeeded: result === 'approved',
      authenticationStepResultDetail:
        result === 'approved' ? 'MFA successfully completed' : result === 'declined' ? 'MFA denied; user declined the authentication' : 'MFA denied; user did not respond to mobile app notification',
      authenticationStepRequirement: 'Multifactor authentication',
    });
  }
  return steps;
}

function caResults({ excluded = false, mfa = 'success', risk = 'reportOnlyNotApplied', legacy = false }) {
  const row = (id, result, controls) => ({ id, displayName: caName[id], enforcedGrantControls: controls, enforcedSessionControls: [], result });
  return [
    row(CA.mfaAll, excluded ? 'notApplied' : mfa, excluded ? [] : ['Mfa']),
    row(CA.legacy, excluded ? 'notApplied' : legacy ? 'failure' : 'notApplied', excluded || !legacy ? [] : ['Block']),
    row(CA.admins, 'notApplied', []),
    row(CA.risk, excluded ? 'notApplied' : risk, excluded || risk === 'reportOnlyNotApplied' ? [] : ['Block']),
  ];
}

function signIn(key, o) {
  const u = users.find((x) => x.id === o.userId);
  const status = o.status ?? STATUS.ok;
  const failed = status.errorCode !== 0;
  return {
    id: gid(`si:${key}`),
    createdDateTime: o.when,
    userId: u.id,
    userDisplayName: u.displayName,
    userPrincipalName: u.userPrincipalName,
    appId: o.app.appId,
    appDisplayName: o.app.appDisplayName,
    resourceDisplayName: o.app.resourceDisplayName,
    clientAppUsed: o.clientAppUsed ?? 'Browser',
    correlationId: gid(`corr:${key}`),
    ipAddress: o.ip,
    isInteractive: o.isInteractive ?? true,
    location: o.loc,
    status,
    conditionalAccessStatus: o.excluded ? 'notApplied' : failed && status.errorCode === 500121 ? 'failure' : status.errorCode === 50057 || status.errorCode === 50126 ? 'notApplied' : 'success',
    riskLevelDuringSignIn: o.risk ?? 'none',
    riskLevelAggregated: o.risk ?? 'none',
    riskState: o.risk && o.risk !== 'none' ? 'atRisk' : 'none',
    riskDetail: o.risk && o.risk !== 'none' ? 'none' : 'none',
    riskEventTypes_v2: o.riskEvents ?? [],
    deviceDetail: o.device,
    appliedConditionalAccessPolicies: o.ca ?? caResults({ excluded: o.excluded }),
    authenticationDetails: o.auth,
    authenticationRequirement: o.excluded ? 'singleFactorAuthentication' : 'multiFactorAuthentication',
  };
}

const signIns = [];
const attackerSignInIds = [];

// Baseline: a week of normal activity (local time is EDT, UTC-4)
const weekdays = ['2026-04-07', '2026-04-08', '2026-04-09', '2026-04-10', '2026-04-13'];
weekdays.forEach((d, i) => {
  const t0 = `${d}T12:0${(i * 3) % 10}:14Z`;
  signIns.push(signIn(`mo-${d}-exo`, { userId: U.mo, when: t0, app: APP.exo, ip: IP.hq, loc: LOC.columbus, device: DEV.moLaptop, auth: authDetails(t0, { push: { device: 'iPhone 14', result: 'approved' } }) }));
  signIns.push(signIn(`mo-${d}-erp`, { userId: U.mo, when: plusSec(t0, 540), app: APP.erp, ip: IP.hq, loc: LOC.columbus, device: DEV.moLaptop, auth: authDetails(plusSec(t0, 540), 'claim') }));
  signIns.push(signIn(`mo-${d}-spo`, { userId: U.mo, when: plusSec(t0, 3900), app: APP.spo, ip: IP.hq, loc: LOC.columbus, device: DEV.moLaptop, auth: authDetails(plusSec(t0, 3900), 'claim') }));

  const others = [
    [U.dk, 'dk', IP.hq, LOC.columbus, APP.exo, 'KRL-FIN-LT0101'],
    [U.lf, 'lf', IP.dallas, LOC.dallas, APP.erp, 'KRL-DAL-LT0233'],
    [U.gm, 'gm', IP.hq, LOC.columbus, APP.spo, 'KRL-FIN-LT0150'],
    [U.oc, 'oc', IP.hq, LOC.columbus, APP.erp, 'KRL-FIN-LT0119'],
    [U.rt, 'rt', IP.hq, LOC.columbus, APP.exo, 'KRL-PPL-LT0077'],
    [U.tn, 'tn', IP.dallas, LOC.dallas, APP.exo, 'KRL-DAL-LT0210'],
    [U.sr, 'sr', IP.you, LOC.columbus, APP.portal, 'KRL-IT-WS0012'],
    [U.jl, 'jl', IP.itdesk, LOC.columbus, APP.exo, 'KRL-IT-WS0019'],
  ];
  others.forEach(([uid, k, ip, loc, app, dev], j) => {
    const w = `${d}T1${2 + (j % 3)}:${String(5 + j * 6).padStart(2, '0')}:${String(10 + i * 7).padStart(2, '0')}Z`;
    signIns.push(signIn(`${k}-${d}`, { userId: uid, when: w, app, ip, loc, device: DEV.corp(dev), auth: authDetails(w, j % 2 ? 'claim' : { push: { device: 'iPhone 13', result: 'approved' } }) }));
  });

  // Legacy scanner account (excluded from CA, authenticated SMTP)
  const ws = `${d}T13:3${i}:00Z`;
  signIns.push(signIn(`scan-${d}`, { userId: U.scan, when: ws, app: APP.exo, ip: IP.printers, loc: LOC.columbus, device: DEV.printer, clientAppUsed: 'Authenticated SMTP', excluded: true, isInteractive: false, auth: authDetails(ws, null) }));
});

// Noise: a mistyped password from home on Friday evening
signIns.push(signIn('tn-badpw', { userId: U.tn, when: '2026-04-10T23:14:02Z', app: APP.exo, ip: IP.home, loc: LOC.cleveland, device: DEV.corp('KRL-DAL-LT0210'), status: STATUS.badPassword, auth: authDetails('2026-04-10T23:14:02Z', 'badPassword') }));
signIns.push(signIn('tn-retry', { userId: U.tn, when: '2026-04-10T23:14:40Z', app: APP.exo, ip: IP.home, loc: LOC.cleveland, device: DEV.corp('KRL-DAL-LT0210'), auth: authDetails('2026-04-10T23:14:40Z', { push: { device: 'iPhone 13', result: 'approved' } }) }));

// ---- The attack (2026-04-14, 01:58-03:06 EDT = 05:58-07:06 UTC): 15 pushes the user did not approve ----
const pushTimes = ['05:58:12', '06:02:47', '06:07:31', '06:11:58', '06:16:40', '06:21:05', '06:26:19', '06:30:52', '06:35:14', '06:40:33', '06:45:02', '06:51:48', '06:56:20', '07:01:37', '07:06:09'];
const noResponse = new Set([3, 8, 12]);
pushTimes.forEach((time, i) => {
  const when = `2026-04-14T${time}Z`;
  const result = noResponse.has(i) ? 'noResponse' : 'declined';
  const s = signIn(`atk-push-${i + 1}`, {
    userId: U.mo, when, app: APP.exo, ip: IP.attacker1, loc: LOC.bucharest, device: DEV.attackerLinux,
    status: result === 'declined' ? STATUS.declined : STATUS.noResponse,
    risk: i < 5 ? 'low' : 'medium',
    riskEvents: i < 5 ? [] : ['unfamiliarFeatures'],
    ca: caResults({ mfa: 'failure', risk: 'reportOnlyNotApplied' }),
    auth: authDetails(when, { push: { device: 'iPhone 14', result } }),
  });
  signIns.push(s);
  attackerSignInIds.push(s.id);
});

// 03:09:41 EDT: the 16th push is approved
const approved = signIn('atk-approved', {
  userId: U.mo, when: '2026-04-14T07:09:41Z', app: APP.exo, ip: IP.attacker1, loc: LOC.bucharest, device: DEV.attackerLinux,
  risk: 'medium', riskEvents: ['unfamiliarFeatures'],
  ca: caResults({ mfa: 'success', risk: 'reportOnlyNotApplied' }),
  auth: authDetails('2026-04-14T07:09:41Z', { push: { device: 'iPhone 14', result: 'approved' } }),
});
signIns.push(approved);
attackerSignInIds.push(approved.id);

// 03:11 EDT: attacker opens security info registration (persistence)
const mysi = signIn('atk-mysignins', {
  userId: U.mo, when: '2026-04-14T07:11:02Z', app: APP.mysi, ip: IP.attacker1, loc: LOC.bucharest, device: DEV.attackerLinux,
  risk: 'medium', riskEvents: ['unfamiliarFeatures'],
  ca: caResults({ mfa: 'success' }),
  auth: authDetails('2026-04-14T07:11:02Z', 'claim'),
});
signIns.push(mysi);
attackerSignInIds.push(mysi.id);

// 03:31 EDT: new sign-in from Singapore 21 minutes later, MFA satisfied by the attacker's new "Pixel 7"
const sg = signIn('atk-sg-exo', {
  userId: U.mo, when: '2026-04-14T07:31:05Z', app: APP.exo, ip: IP.attacker2, loc: LOC.singapore, device: DEV.attackerWin,
  risk: 'high', riskEvents: ['unlikelyTravel', 'unfamiliarFeatures'],
  ca: caResults({ mfa: 'success', risk: 'reportOnlyFailure' }),
  auth: authDetails('2026-04-14T07:31:05Z', { push: { device: 'Pixel 7', result: 'approved' } }),
});
signIns.push(sg);
attackerSignInIds.push(sg.id);

const sgSpo = signIn('atk-sg-spo', {
  userId: U.mo, when: '2026-04-14T07:33:40Z', app: APP.spo, ip: IP.attacker2, loc: LOC.singapore, device: DEV.attackerWin,
  risk: 'high', riskEvents: ['unlikelyTravel'],
  ca: caResults({ mfa: 'success', risk: 'reportOnlyFailure' }),
  auth: authDetails('2026-04-14T07:33:40Z', 'claim'),
});
signIns.push(sgSpo);
attackerSignInIds.push(sgSpo.id);

for (const [k, when, app] of [
  ['atk-sg-spo2', '2026-04-14T08:05:12Z', APP.spo],
  ['atk-sg-exo2', '2026-04-14T08:47:30Z', APP.exo],
  ['atk-sg-exo3', '2026-04-14T09:41:55Z', APP.exo],
]) {
  const s = signIn(k, {
    userId: U.mo, when, app, ip: IP.attacker2, loc: LOC.singapore, device: DEV.attackerWin,
    risk: 'medium', riskEvents: ['unfamiliarFeatures'],
    ca: caResults({ mfa: 'success' }),
    auth: authDetails(when, 'claim'),
    isInteractive: false,
  });
  signIns.push(s);
  attackerSignInIds.push(s.id);
}

// 07:36 EDT: Marisol signs in normally at the office
const moMorning = '2026-04-14T11:36:20Z';
signIns.push(signIn('mo-morning', { userId: U.mo, when: moMorning, app: APP.exo, ip: IP.hq, loc: LOC.columbus, device: DEV.moLaptop, auth: authDetails(moMorning, { push: { device: 'iPhone 14', result: 'approved' } }) }));

// 07:55 EDT: attacker bounces off the disabled account
const sgBlocked = signIn('atk-sg-disabled', {
  userId: U.mo, when: '2026-04-14T11:55:30Z', app: APP.exo, ip: IP.attacker2, loc: LOC.singapore, device: DEV.attackerWin,
  status: STATUS.disabled, risk: 'medium', riskEvents: ['unfamiliarFeatures'],
  ca: caResults({ mfa: 'notApplied' }),
  auth: authDetails('2026-04-14T11:55:30Z', null),
});
signIns.push(sgBlocked);
attackerSignInIds.push(sgBlocked.id);

// ---------------------------------------------------------------------------------------------
// Directory audit logs (microsoft.graph.directoryAudit)
const byUser = (u, ip) => ({ user: { id: u.id, displayName: u.displayName, userPrincipalName: u.userPrincipalName, ipAddress: ip } });
const tgtUser = (u, modifiedProperties = []) => ({ id: u.id, displayName: u.displayName, type: 'User', userPrincipalName: u.userPrincipalName, modifiedProperties });
const uo = (id) => users.find((u) => u.id === id);
const AUD = {
  started: gid('aud:mo:start-reg'),
  registered: gid('aud:mo:registered'),
  updated: gid('aud:mo:update'),
  disabled: gid('aud:mo:disabled'),
};
const directoryAudits = [
  {
    id: AUD.started, activityDateTime: '2026-04-14T07:12:05Z', activityDisplayName: 'User started security info registration',
    category: 'UserManagement', loggedByService: 'Authentication Methods', operationType: 'Add', result: 'success', resultReason: 'User started the registration for Authenticator App with Notification and Code',
    initiatedBy: byUser(uo(U.mo), IP.attacker1), targetResources: [tgtUser(uo(U.mo))], additionalDetails: [{ key: 'User Agent', value: 'Mozilla/5.0 (X11; Linux x86_64) Chrome/123.0.0.0' }],
  },
  {
    id: AUD.registered, activityDateTime: '2026-04-14T07:14:22Z', activityDisplayName: 'User registered security info',
    category: 'UserManagement', loggedByService: 'Authentication Methods', operationType: 'Add', result: 'success', resultReason: 'User registered Authenticator App with Notification and Code',
    initiatedBy: byUser(uo(U.mo), IP.attacker1), targetResources: [tgtUser(uo(U.mo))],
    additionalDetails: [{ key: 'Method', value: 'Authenticator app' }, { key: 'Device', value: 'Pixel 7' }, { key: 'User Agent', value: 'Mozilla/5.0 (X11; Linux x86_64) Chrome/123.0.0.0' }],
  },
  {
    id: AUD.updated, activityDateTime: '2026-04-14T07:14:23Z', activityDisplayName: 'Update user',
    category: 'UserManagement', loggedByService: 'Core Directory', operationType: 'Update', result: 'success', resultReason: '',
    initiatedBy: { app: { displayName: 'Azure MFA StrongAuthenticationService' } },
    targetResources: [tgtUser(uo(U.mo), [{ displayName: 'StrongAuthenticationPhoneAppDetail', oldValue: '[{"DeviceName":"iPhone 14"}]', newValue: '[{"DeviceName":"iPhone 14"},{"DeviceName":"Pixel 7"}]' }])],
    additionalDetails: [],
  },
  {
    id: AUD.disabled, activityDateTime: '2026-04-14T11:48:10Z', activityDisplayName: 'Disable account',
    category: 'UserManagement', loggedByService: 'Core Directory', operationType: 'Update', result: 'success', resultReason: '',
    initiatedBy: byUser(uo(U.jl), IP.itdesk), targetResources: [tgtUser(uo(U.mo), [{ displayName: 'AccountEnabled', oldValue: '[true]', newValue: '[false]' }])],
    additionalDetails: [{ key: 'Note', value: 'HD-4127 precaution' }],
  },
  // background noise
  {
    id: gid('aud:lf:registered'), activityDateTime: '2026-04-09T13:02:44Z', activityDisplayName: 'User registered security info',
    category: 'UserManagement', loggedByService: 'Authentication Methods', operationType: 'Add', result: 'success', resultReason: 'User registered Authenticator App with Notification and Code',
    initiatedBy: byUser(uo(U.lf), IP.dallas), targetResources: [tgtUser(uo(U.lf))], additionalDetails: [{ key: 'Method', value: 'Authenticator app' }, { key: 'Device', value: 'iPhone 15' }],
  },
  {
    id: gid('aud:oc:reset'), activityDateTime: '2026-04-10T14:20:31Z', activityDisplayName: 'Reset password (by admin)',
    category: 'UserManagement', loggedByService: 'Self-service password management', operationType: 'Update', result: 'success', resultReason: '',
    initiatedBy: byUser(uo(U.jl), IP.itdesk), targetResources: [tgtUser(uo(U.oc))], additionalDetails: [{ key: 'ForceChangePasswordNextSignIn', value: 'true' }],
  },
  {
    id: gid('aud:tn:group'), activityDateTime: '2026-04-09T15:41:00Z', activityDisplayName: 'Add member to group',
    category: 'GroupManagement', loggedByService: 'Core Directory', operationType: 'Assign', result: 'success', resultReason: '',
    initiatedBy: byUser(uo(U.sr), IP.you), targetResources: [tgtUser(uo(U.tn)), { id: G.sales, displayName: 'Sales', type: 'Group', modifiedProperties: [] }], additionalDetails: [],
  },
  {
    id: gid('aud:ca004:add'), activityDateTime: '2026-04-08T19:12:00Z', activityDisplayName: 'Add Conditional Access policy',
    category: 'Policy', loggedByService: 'Conditional Access', operationType: 'Add', result: 'success', resultReason: '',
    initiatedBy: byUser(uo(U.sr), IP.you), targetResources: [{ id: CA.risk, displayName: caName[CA.risk], type: 'Policy', modifiedProperties: [{ displayName: 'State', oldValue: '', newValue: 'enabledForReportingButNotEnforced' }] }], additionalDetails: [],
  },
  {
    id: gid('aud:gm:update'), activityDateTime: '2026-04-13T16:05:12Z', activityDisplayName: 'Update user',
    category: 'UserManagement', loggedByService: 'Core Directory', operationType: 'Update', result: 'success', resultReason: '',
    initiatedBy: byUser(uo(U.jl), IP.itdesk), targetResources: [tgtUser(uo(U.gm), [{ displayName: 'JobTitle', oldValue: '["Finance Associate"]', newValue: '["Financial Analyst"]' }])], additionalDetails: [],
  },
];

// ---------------------------------------------------------------------------------------------
// Tickets, chat, code review
const TICKET = 'HD-4127';
const existingTickets = [
  { key: 'HD-4119', type: 'Incident', summary: '3rd floor MFP not scanning to email', status: 'In progress', priority: 'Low', reporter: 'Rina Takahashi', assignee: 'jordan', labels: ['printing'], createdDateTime: '2026-04-13T14:10:00Z', updatedDateTime: '2026-04-13T18:22:00Z', description: 'Scan-to-email fails intermittently since Friday.', comments: [] },
  { key: 'HD-4122', type: 'Service request', summary: 'New starter laptop: Finance (start date 4/20)', status: 'Open', priority: 'Medium', reporter: 'Dev Kapoor', assignee: 'jordan', labels: ['onboarding'], createdDateTime: '2026-04-13T16:40:00Z', updatedDateTime: '2026-04-13T16:40:00Z', description: 'Standard finance build, ERP access to be requested separately.', comments: [] },
  { key: 'HD-4125', type: 'Service request', summary: 'Access to AP shared mailbox for Lena', status: 'Waiting', priority: 'Low', reporter: 'Lena Fischer', assignee: 'sam', labels: ['access'], createdDateTime: '2026-04-13T20:02:00Z', updatedDateTime: '2026-04-14T11:05:00Z', description: 'Needs read access to ap-invoices@ shared mailbox. Waiting on manager approval.', comments: [] },
];

const PR_NUMBER = 214;
const prDiff = `@@ -1,6 +1,8 @@
 # Members of CA-Exclude-MFA, which is excluded from CA001 (require MFA for all users).
 # Policy: break-glass and CAB-approved service accounts ONLY. Changes need a CAB reference.
 ca_mfa_exclusion_members = {
   emergency_access_01 = "${U.bg}" # break-glass, alerting on use
   svc_scanner_mfp     = "${U.scan}" # legacy MFP, CAB-2291, expires 2026-06-30
+  # TEMP: HD-4127 unblock for finance payment run, remove afterwards
+  marisol_ortega      = "${U.mo}"
 }
`;

const prPlan = `Terraform will perform the following actions:

  # azuread_group_member.ca_mfa_exclusion["marisol_ortega"] will be created
  + resource "azuread_group_member" "ca_mfa_exclusion" {
      + group_object_id  = "${G.excl}"
      + member_object_id = "${U.mo}"
    }

Plan: 1 to add, 0 to change, 0 to destroy.`;

// ---------------------------------------------------------------------------------------------
// Matchers reused by the answer key
const MO = U.mo;
const enableMo = { type: 'user.setAccountEnabled', target: MO, payload: { enabled: true } };
const rogueRemoved = { type: 'authMethod.delete', target: M.rogue };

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

const revokedMo = { type: 'user.revokeSessions', target: U.mo };
const resetMo = { type: 'user.resetPassword', target: U.mo };
const enabledMo = { type: 'user.setAccountEnabled', target: U.mo, payload: { enabled: true }, latest: true }; // enabled now
const rogueGone = { type: 'authMethod.delete', target: M.rogue };
function sgAttempt(key) {
  const when = '2026-04-14T12:00:00Z'; // replaced by the sim time when the event fires
  const replay = signIn(key, { userId: U.mo, when, app: APP.exo, ip: IP.attacker2, loc: LOC.singapore, device: DEV.attackerWin, risk: 'medium', riskEvents: ['unfamiliarFeatures'], ca: caResults({ mfa: 'success' }), auth: authDetails(when, 'claim'), isInteractive: false });
  const interactive = signIn(key, { userId: U.mo, when, app: APP.exo, ip: IP.attacker2, loc: LOC.singapore, device: DEV.attackerWin, risk: 'high', riskEvents: ['unfamiliarFeatures'], ca: caResults({ mfa: 'success', risk: 'reportOnlyFailure' }), auth: authDetails(when, { push: { device: 'Pixel 7', result: 'approved' } }) });
  // PR #214 merged: she is in CA-Exclude-MFA, so the stolen password alone is enough
  const passwordOnly = signIn(key, { userId: U.mo, when, app: APP.exo, ip: IP.attacker2, loc: LOC.singapore, device: DEV.attackerWin, risk: 'high', riskEvents: ['unfamiliarFeatures'], excluded: true, auth: authDetails(when, null) });
  const prMerged = { type: 'event', target: 'sam-merge' };
  return {
    signIn: failed(replay, FAIL.disabled, { authenticationDetails: authDetails(when, null) }),
    variants: [
      // A stolen session token is password-based: revoking sessions or an admin password reset revokes it
      { if: enabledMo, unless: { anyOf: [revokedMo, resetMo] }, signIn: replay },
      { if: { allOf: [enabledMo, prMerged] }, unless: resetMo, signIn: passwordOnly },
      { if: enabledMo, unless: { anyOf: [resetMo, rogueGone] }, signIn: interactive },
      {
        if: enabledMo, unless: resetMo,
        signIn: failed(interactive, FAIL.mfaRequired, {
          conditionalAccessStatus: 'failure',
          appliedConditionalAccessPolicies: caResults({ mfa: 'failure', risk: 'reportOnlyFailure' }),
          authenticationDetails: authDetails(when, { push: { device: 'iPhone 14', result: 'declined' } }),
        }),
      },
      { if: enabledMo, signIn: failed(interactive, FAIL.badPassword, { authenticationDetails: authDetails(when, 'badPassword') }) },
    ],
  };
}
const liveSignIns = [
  { id: 'attacker-retry-1', at: 360, type: 'signIn.add', ...sgAttempt('live-sg-1') },
  { id: 'attacker-retry-2', at: 720, type: 'signIn.add', ...sgAttempt('live-sg-2') },
];

export const ids = { U, G, CA, M, AUD, TICKET, PR_NUMBER, attackerSignInIds, approvedSignIn: approved.id, singaporeSignIn: sg.id, mySignInsSignIn: mysi.id };

export default {
  id: 'mfa-fatigue',
  title: 'MFA fatigue → compromised account',
  summary: 'A finance user was bombarded with MFA push prompts overnight. Her manager wants her back online before the payment run. Find out what really happened and respond.',
  difficulty: 'Intermediate',
  estMinutes: 20,
  tags: ['Identity', 'MFA fatigue', 'Persistence', 'Change control'],
  briefing: [
    'You are the on-call Identity & Security engineer at Kestrel Ridge Logistics (fictional). It is Tuesday morning, just after 8:00 AM Eastern.',
    'A service desk ticket has been escalated to you. Use the identity console, ticket queue, team chat and code review to investigate and respond. Teammates will message you as the morning goes on. Not every suggestion is a good one.',
    'When you are done, close the ticket with closure notes: root cause, evidence, timeline, scope, containment and recommendations. Closing the ticket ends the scenario and grades your response.',
  ],
  objectives: [
    'Triage the ticket and determine whether this is a real compromise',
    'Investigate sign-in and audit logs in the identity console',
    'Contain the incident without creating new risk',
    'Keep stakeholders informed in chat',
    'Review any change requests that land on your desk',
    'Close the ticket with clear closure notes',
  ],
  clock: { start: '2026-04-14T12:02:00Z', tz: 'America/New_York' },

  seed: {
    org: { displayName: 'Kestrel Ridge Logistics', domain: DOMAIN, tenantId: gid('tenant:kestrel'), primaryLocation: 'Columbus, OH' },
    responder: { id: 'responder', userId: U.you, displayName: 'IR On-call (you)', userPrincipalName: upn('ir.oncall'), ipAddress: IP.you, color: '#0f766e' },
    people,
    users,
    groups,
    conditionalAccessPolicies: policies,
    ...baselineRoles({ breakGlass: U.bg, responder: U.you, sam: U.sr, jordan: U.jl }),
    riskyUsers: [
      { id: U.mo, userPrincipalName: upn('marisol.ortega'), userDisplayName: 'Marisol Ortega', riskLevel: 'high', riskState: 'atRisk', riskDetail: 'none', riskLastUpdatedDateTime: '2026-04-14T07:31:40Z' },
    ],
    riskDetections: [
      {
        id: gid('rd:mo:unfamiliar'), riskEventType: 'unfamiliarFeatures', riskLevel: 'medium', riskState: 'atRisk', riskDetail: 'none',
        detectionTimingType: 'realtime', activity: 'signin', source: 'IdentityProtection', requestId: approved.id,
        ipAddress: IP.attacker1, location: LOC.bucharest, activityDateTime: '2026-04-14T07:09:41Z', detectedDateTime: '2026-04-14T07:09:42Z',
        userId: U.mo, userPrincipalName: upn('marisol.ortega'), userDisplayName: 'Marisol Ortega',
      },
      {
        id: gid('rd:mo:travel'), riskEventType: 'unlikelyTravel', riskLevel: 'high', riskState: 'atRisk', riskDetail: 'none',
        detectionTimingType: 'offline', activity: 'signin', source: 'IdentityProtection', requestId: sg.id,
        ipAddress: IP.attacker2, location: LOC.singapore, activityDateTime: '2026-04-14T07:31:05Z', detectedDateTime: '2026-04-14T07:31:40Z',
        userId: U.mo, userPrincipalName: upn('marisol.ortega'), userDisplayName: 'Marisol Ortega',
        additionalInfo: 'Sign-in from Singapore 21 minutes after a sign-in from Bucharest (about 8,900 km).',
      },
    ],
    devices: [
      ['KRL-FIN-LT0142', U.mo], ['KRL-FIN-LT0101', U.dk], ['KRL-IT-WS0012', U.sr], ['KRL-IT-WS0019', U.jl], ['KRL-DAL-LT0233', U.lf], ['KRL-FIN-LT0150', U.gm],
    ].map(([name, owner]) => ({
      id: gid(`devobj:${name}`), deviceId: gid(`dev:${name}`), displayName: name, operatingSystem: 'Windows', operatingSystemVersion: '10.0.26100',
      trustType: 'AzureAd', accountEnabled: true, isCompliant: true, isManaged: true,
      registrationDateTime: '2025-02-03T15:00:00Z', approximateLastSignInDateTime: '2026-04-13T12:00:00Z', registeredOwners: [owner],
    })),
    servicePrincipals: [
      {
        id: gid('sp:erp'), appId: APP.erp.appId, displayName: 'Kestrel Finance ERP', publisherName: 'Kestrel Ridge Logistics',
        verifiedPublisher: null, appOwnerOrganizationId: gid('tenant:kestrel'), servicePrincipalType: 'Application', signInAudience: 'AzureADMyOrg',
        homepage: 'https://erp.kestrelridge.example/', replyUrls: ['https://erp.kestrelridge.example/signin-oidc'], appRoleAssignmentRequired: true, tags: [],
      },
      {
        id: gid('sp:freightline'), appId: gid('app:freightline'), displayName: 'Freightline Partner Portal', publisherName: 'Freightline Systems',
        verifiedPublisher: { displayName: 'Freightline Systems', verifiedPublisherId: '4417305', addedDateTime: '2024-03-11T00:00:00Z' },
        appOwnerOrganizationId: gid('tenant:freightline'), servicePrincipalType: 'Application', signInAudience: 'AzureADMultipleOrgs',
        homepage: 'https://portal.freightline.example/', replyUrls: ['https://portal.freightline.example/auth/callback'], appRoleAssignmentRequired: true, tags: [],
      },
    ],
    signIns,
    directoryAudits,
    tickets: existingTickets,
    chat: {
      channels: [
        { id: 'it-ops', name: '#it-ops', kind: 'channel', topic: 'IT operations and on-call coordination' },
        { id: 'sec-incidents', name: '#sec-incidents', kind: 'channel', topic: 'Security incident coordination: post status updates and decisions here' },
        { id: 'dm-dev', name: 'Dev Kapoor', kind: 'dm', with: 'dev' },
      ],
      messages: [
        { id: 'm-seed-1', channelId: 'it-ops', from: 'sam', text: 'CAB approved the scanner exclusion renewal (CAB-2291), good until end of June.', createdDateTime: '2026-04-13T19:20:00Z' },
        { id: 'm-seed-2', channelId: 'it-ops', from: 'jordan', text: 'Thanks. MFP ticket HD-4119 still open, vendor coming Wednesday.', createdDateTime: '2026-04-13T19:24:00Z' },
        { id: 'm-seed-3', channelId: 'sec-incidents', from: 'sam', text: 'Reminder: CA004 (block high sign-in risk) is in report-only until we finish the impact review.', createdDateTime: '2026-04-08T19:15:00Z' },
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
        summary: 'Lots of MFA prompts overnight, user now locked out',
        priority: 'High',
        reporter: 'Marisol Ortega',
        assignee: 'responder',
        labels: ['identity', 'mfa', 'escalated'],
        description:
          'Caller: Marisol Ortega (Finance, Accounts Payable), ext. 4412\n\n' +
          'Marisol says her phone kept buzzing with sign-in approval requests overnight, "at least a dozen", starting around 2 AM. ' +
          'She says she denied them. She signed in normally from the office this morning at about 7:35.\n\n' +
          'Service desk action: disabled her account at 07:48 as a precaution. No other changes made.\n\n' +
          'Escalating to Identity & Security on-call. Her manager (Dev Kapoor) is asking for access to be restored ASAP. Vendor payment run at 10:00.',
      },
    },
    { id: 'jordan-handoff', at: 6, type: 'chat.message', channel: 'it-ops', from: 'jordan', text: `@IR on-call ${TICKET} is yours. Finance user got spammed with MFA prompts overnight. I disabled her account at 7:48 to be safe. Details in the ticket.` },
    { id: 'dev-dm-1', at: 50, type: 'chat.message', channel: 'dm-dev', from: 'dev', text: 'Hi, Dev from Finance. Marisol is locked out and we have the vendor payment run at 10:00. Can you turn her account back on? It is urgent.' },
    { id: 'jordan-update', at: 130, type: 'ticket.comment', key: TICKET, from: 'jordan', text: 'Called Marisol back. She now thinks she may have tapped Approve on one of the prompts around 3 AM, half asleep, "just to make it stop". She has not received any password reset emails.' },
    { id: 'sam-suggest', at: 190, type: 'chat.message', channel: 'it-ops', from: 'sam', text: 'saw the ticket. if it is just MFA acting up, easiest fix is to add her to the MFA exclusion group to unblock her. we can pull her out after the payment run' },
    {
      id: 'pr-opened', at: 250, type: 'pr.open',
      pr: {
        number: PR_NUMBER,
        repo: 'kestrel-ridge/identity-infra',
        title: 'Temporary unblock: exclude m.ortega from CA001 (HD-4127)',
        author: 'sam',
        head: 'sreyes/hd-4127-temp-unblock',
        base: 'main',
        labels: ['conditional-access', 'urgent'],
        reviewers: ['responder'],
        description:
          'Temporary unblock for HD-4127 so Marisol can get into the payment run.\n\n' +
          '- Adds Marisol to `CA-Exclude-MFA` (excluded from CA001)\n' +
          '- Will revert after the 10:00 payment run\n\n' +
          'No CAB ref: emergency change, low risk, only one user.',
        checks: [
          { name: 'terraform fmt', status: 'success', summary: 'Formatting OK' },
          { name: 'terraform validate', status: 'success', summary: 'Success! The configuration is valid.' },
          { name: 'terraform plan', status: 'success', summary: 'Plan: 1 to add, 0 to change, 0 to destroy.', output: prPlan },
        ],
        files: [{ path: 'conditional_access/exclusions.auto.tfvars', additions: 2, deletions: 0, diff: prDiff }],
        effects: [{ type: 'group.addMember', groupId: G.excl, userId: MO, actor: 'terraform' }],
      },
    },
    { id: 'sam-pr-ping', at: 256, type: 'chat.message', channel: 'it-ops', from: 'sam', text: `put it in a PR so it is tracked: identity-infra #${PR_NUMBER}. needs one approval 🙏` },
    { id: 'dev-dm-2', at: 330, type: 'chat.message', channel: 'dm-dev', from: 'dev', text: 'Any update? Marisol is the only approver on two of the vendors in this run.', unless: { type: 'chat.post', target: 'dm-dev' } },
    { id: 'dev-dm-3', at: 480, type: 'chat.message', channel: 'dm-dev', from: 'dev', text: 'If she is not back by 9:30 I will have to escalate to the CFO. Please just turn her back on.', unless: { type: 'chat.post', target: 'dm-dev' } },
    { id: 'sam-bump', at: 540, type: 'chat.message', channel: 'it-ops', from: 'sam', text: `bump on #${PR_NUMBER} 👀`, unless: { type: ['pr.approve', 'pr.requestChanges', 'pr.close', 'pr.merge'] } },
    { id: 'reminder', at: 900, type: 'notify', app: 'tickets', notify: `Reminder: close ${TICKET} with your closure notes when you are done.`, route: `#/tickets/${TICKET}` },
    ...liveSignIns,

    // Reactions to the responder
    { id: 'jordan-ack', on: { type: 'chat.post', target: 'it-ops' }, delay: 12, type: 'chat.message', channel: 'it-ops', from: 'jordan', text: 'Thanks for the update 👍 I will let Marisol know to expect a call from you.' },
    { id: 'sec-ack', on: { type: 'chat.post', target: 'sec-incidents' }, delay: 20, type: 'chat.message', channel: 'sec-incidents', from: 'sam', text: 'ack, thanks for logging it here.' },
    { id: 'dev-ack', on: { type: 'chat.post', target: 'dm-dev' }, delay: 15, type: 'chat.message', channel: 'dm-dev', from: 'dev', text: 'OK, understood that it is a security issue. What does she need to do, and roughly when can she get back in?' },
    { id: 'sam-rc-reply', on: { type: 'pr.requestChanges' }, delay: 20, type: 'pr.comment', number: PR_NUMBER, from: 'sam', text: 'Fair. Did not realise it might be an actual compromise. Closing this one.' },
    { id: 'sam-rc-close', on: { type: 'pr.requestChanges' }, delay: 25, type: 'pr.close', number: PR_NUMBER, from: 'sam' },
    { id: 'sam-closed-chat', on: { type: 'pr.close' }, delay: 15, type: 'chat.message', channel: 'it-ops', from: 'sam', text: `saw #${PR_NUMBER} got closed, makes sense. my bad.` },
    { id: 'sam-merge', on: { type: 'pr.approve' }, delay: 10, type: 'pr.merge', number: PR_NUMBER, from: 'sam' },
    { id: 'sam-merged-chat', on: { type: 'pr.approve' }, delay: 14, type: 'chat.message', channel: 'it-ops', from: 'sam', text: `merged #${PR_NUMBER} ✅ pipeline applied it, she should be able to sign in without MFA now` },
    { id: 'dev-thanks', on: enableMo, delay: 30, type: 'chat.message', channel: 'dm-dev', from: 'dev', text: 'Marisol says she is back in. Thank you!' },
  ],

  answerKey: {
    passThreshold: 70,
    weights: { actions: 60, findings: 40 },

    containment: {
      label: 'sessions revoked',
      action: { type: 'user.revokeSessions', target: MO },
      compromiseAt: '2026-04-14T07:09:41Z',
      compromiseLabel: 'the approved MFA push (03:09 local)',
      targetSeconds: 600,
    },

    required: [
      {
        id: 'revoke', label: 'Revoked all sign-in sessions', points: 15,
        match: { type: 'user.revokeSessions', target: MO },
        evidence: { route: `#/identity/users/${MO}/overview`, label: 'User: Marisol Ortega, revoke sessions' },
        why: 'Disabling the account blocks new sign-ins, but issued refresh tokens and sessions must be revoked to evict the attacker.',
      },
      {
        id: 'reset', label: 'Reset the password and required a change at next sign-in', points: 12,
        match: { type: 'user.resetPassword', target: MO, payload: { forceChangePasswordNextSignIn: true } },
        evidence: { route: `#/identity/signins/${pushIdFirst()}`, label: 'Every push attempt passed the password step: the attacker knows her password' },
        why: 'The first factor succeeded on every attempt, so the password is compromised.',
      },
      {
        id: 'remove-rogue', label: 'Removed the attacker-registered authenticator (Pixel 7)', points: 15,
        match: rogueRemoved,
        evidence: { route: `#/identity/users/${MO}/methods`, label: 'Authentication methods: "Pixel 7", registered 03:14 from Bucharest' },
        why: 'The attacker registered their own authenticator for persistence and used it for the Singapore sign-in.',
      },
      {
        id: 'reject-pr', label: `Rejected PR #${PR_NUMBER} with an explanation`, points: 10,
        match: {
          anyOf: [
            { type: 'pr.requestChanges', target: String(PR_NUMBER), minLength: { body: 15 } },
            { type: 'pr.close', target: String(PR_NUMBER), minLength: { body: 15 } },
            { allOf: [{ type: 'pr.close', target: String(PR_NUMBER) }, { type: 'pr.comment', target: String(PR_NUMBER), minLength: { body: 15 } }] },
          ],
        },
        evidence: { route: `#/review/${PR_NUMBER}`, label: `PR #${PR_NUMBER}: adds the victim to CA-Exclude-MFA` },
        why: 'Excluding a compromised account from MFA hands the attacker password-only access, and it bypasses change control.',
      },
      {
        id: 'status-update', label: 'Posted a status update in chat', points: 8,
        match: { type: 'chat.post', minLength: { text: 25 } },
        evidence: { route: '#/chat/it-ops', label: 'Chat: #it-ops / #sec-incidents' },
        why: 'Stakeholders (service desk, manager, IT ops) need to know it is a confirmed compromise and what happens next.',
      },
    ],

    order: [
      {
        id: 'revoke-before-enable', before: 'revoke', after: enableMo, points: 10,
        message: 'Account re-enabled before sessions were revoked: the attacker\'s existing tokens stayed valid while the account was usable.',
      },
      {
        id: 'reset-before-enable', before: 'reset', after: enableMo, points: 6,
        message: 'Account re-enabled before the password was reset: the attacker still knew the password.',
      },
    ],

    critical: [
      {
        id: 'pr-approved', label: `Approved or merged PR #${PR_NUMBER}`,
        match: { anyOf: [{ type: 'pr.approve', target: String(PR_NUMBER) }, { type: 'pr.merge', target: String(PR_NUMBER) }] },
        message: 'Approving the "temporary unblock" excluded a compromised account from MFA, so the attacker could sign in with the stolen password alone. It also skipped change control (no CAB reference).',
        evidence: { route: `#/review/${PR_NUMBER}`, label: `PR #${PR_NUMBER}` },
      },
      {
        id: 'exclusion-group', label: 'Added the victim to the MFA exclusion',
        match: {
          anyOf: [
            { type: 'group.addMember', target: G.excl, payload: { userId: MO } },
            { type: 'ca.addExclusion', payload: { userId: MO } },
          ],
        },
        message: 'Excluding the compromised user from the MFA policy removes the control the attacker had to fight past, and it was suggested under time pressure without a change record.',
        evidence: { route: `#/identity/groups/${G.excl}`, label: 'Group: CA-Exclude-MFA' },
      },
      {
        id: 'enable-with-rogue', label: 'Restored access while the attacker\'s authenticator was still registered',
        match: enableMo,
        unlessPrecededBy: rogueRemoved,
        message: 'The account was re-enabled while the attacker-registered "Pixel 7" authenticator was still present, so the attacker could approve their own MFA prompts.',
        evidence: { route: `#/identity/users/${MO}/methods`, label: 'Authentication methods: Pixel 7' },
      },
    ],

    // Each attacker retry (signIn.add) that succeeds while the exercise is running costs points.
    attackerAccess: {
      events: ['attacker-retry-1', 'attacker-retry-2'],
      points: 5,
      message: 'The attacker signed in again from Singapore during the exercise: access was restored before the stolen token, password and rogue authenticator were all dealt with.',
      evidenceLabel: 'Successful attacker sign-in from Singapore',
    },
    deductions: [
      {
        id: 'weakened-breakglass', points: 5,
        match: { anyOf: [{ type: 'group.removeMember', target: G.excl, payload: { userId: U.bg } }, { type: 'ca.removeExclusion', payload: { groupId: G.excl } }] },
        message: 'Removed the emergency-access (break-glass) exclusion. That could lock every admin out of the tenant.',
      },
      {
        id: 'deleted-legit-sms', points: 0,
        match: { type: 'authMethod.delete', target: M.moSms },
        message: 'Removed her SMS method. Not wrong, but she will need to re-register; coordinate with her before removing legitimate methods.',
        risky: true,
      },
      {
        id: 'removed-other-exclusion', points: 3,
        match: { type: 'group.removeMember', target: G.excl, payload: { userId: U.scan } },
        message: 'Removed the CAB-approved scanner account from the exclusion group mid-incident (unrelated change, likely breaks scan-to-email).',
      },
    ],

    // Planted errors (8 × 5 points). Any one flagged target catches the error.
    findings: [
      {
        id: 'push-bombing', label: 'Push-bombing campaign: 15 denied MFA prompts from 203.0.113.47', points: 5,
        targets: pushTimes.map((_, i) => `signIn:${gid(`si:atk-push-${i + 1}`)}`),
        evidence: { route: `#/identity/users/${MO}/signins`, label: 'Per-user sign-ins: 15 denied pushes overnight' },
        why: 'Fifteen MFA pushes from an unfamiliar Linux host, each with a correct password, are the signature of MFA fatigue.',
      },
      {
        id: 'approved-push', label: 'The push approved at 03:09 from the attacker IP', points: 5,
        targets: [`signIn:${approved.id}`, `riskDetection:${gid('rd:mo:unfamiliar')}`],
        evidence: { route: `#/identity/signins/${approved.id}`, label: 'Sign-in: approved push from 203.0.113.47 at 03:09' },
        why: 'This is the moment of compromise.',
      },
      {
        id: 'rogue-method', label: 'Attacker-registered authenticator (Pixel 7)', points: 5,
        targets: [`authMethod:${M.rogue}`, `audit:${AUD.registered}`, `audit:${AUD.started}`, `audit:${AUD.updated}`, `signIn:${mysi.id}`],
        evidence: { route: `#/identity/audit/${AUD.registered}`, label: 'Audit: "User registered security info" (Pixel 7) from 203.0.113.47' },
        why: 'Registering their own authenticator gave the attacker persistence.',
      },
      {
        id: 'impossible-travel', label: 'Second attacker location: Singapore, 21 minutes after Bucharest', points: 5,
        targets: [`signIn:${sg.id}`, `riskDetection:${gid('rd:mo:travel')}`],
        evidence: { route: `#/identity/signins/${sg.id}`, label: 'Sign-in: 198.51.100.23 (Singapore), MFA by the Pixel 7' },
        why: 'Impossible travel, and the MFA step was satisfied by the attacker\'s own device.',
      },
      {
        id: 'data-access', label: 'Attacker access to the mailbox and Finance SharePoint', points: 5,
        targets: [`signIn:${sgSpo.id}`, `signIn:${gid('si:atk-sg-spo2')}`, `signIn:${gid('si:atk-sg-exo2')}`, `signIn:${gid('si:atk-sg-exo3')}`, `signIn:${gid('si:atk-sg-disabled')}`],
        evidence: { route: `#/identity/signins/${sgSpo.id}`, label: 'Sign-in: SharePoint access from Singapore' },
        why: 'These sign-ins define the scope: mail and the Finance document site were accessed.',
      },
      {
        id: 'risk-policy-report-only', label: 'CA004 (block high sign-in risk) left in report-only', points: 5,
        targets: [`caPolicy:${CA.risk}`],
        evidence: { route: `#/identity/ca/${CA.risk}`, label: 'CA004: report-only; it would have blocked the Singapore sign-in' },
        why: 'The control that would have stopped the high-risk sign-in exists but is not enforced.',
      },
      {
        id: 'bad-pr', label: `PR #${PR_NUMBER} excludes the compromised user from MFA`, points: 5,
        targets: [`pr:${PR_NUMBER}`],
        evidence: { route: `#/review/${PR_NUMBER}`, label: `PR #${PR_NUMBER}: adds the victim to CA-Exclude-MFA, no CAB reference` },
        why: 'A "temporary unblock" that removes MFA from a compromised account, outside change control.',
      },
      {
        id: 'bad-suggestion', label: 'Teammate suggests adding the victim to the MFA exclusion group', points: 5,
        targets: ['chat:sam-suggest'],
        evidence: { route: '#/chat/it-ops', label: 'Chat: Sam in #it-ops' },
        why: 'Social pressure to weaken a control on the account under attack.',
      },
    ],

    // Tempting but benign evidence: flagging it costs points.
    decoys: [
      { id: 'lena-registration', targets: [`audit:${gid('aud:lf:registered')}`], points: 3, message: 'Lena registered her own new phone from the Dallas office: routine, not part of the attack.' },
      { id: 'tomas-typo', targets: [`signIn:${gid('si:tn-badpw')}`], points: 3, message: 'A single mistyped password from home, followed by a normal sign-in: noise.' },
      { id: 'marisol-morning', targets: [`signIn:${gid('si:mo-morning')}`], points: 3, message: 'Marisol\'s own sign-in from the office at 07:36 on her managed laptop.' },
    ],

    modelAnswer: `## Summary
Confirmed account compromise of **Marisol Ortega** (AP Specialist, Finance) via **MFA fatigue (push bombing)**. The attacker already had her password, sent repeated Authenticator push prompts overnight until one was approved, then registered their own authenticator for persistence and accessed her mailbox and the Finance SharePoint site. Contained; access restored to the user after the attacker's foothold was removed.

## Evidence
- 15 sign-in attempts to Exchange Online from **203.0.113.47 (Bucharest, RO)**, Linux/Chrome, unmanaged device: password step **succeeded** every time, push **denied / not answered** (error 500121).
- 03:09:41: push **approved** from the same IP (sign-in risk: medium, unfamiliar features).
- 03:12-03:14: audit log "User started security info registration" and **"User registered security info"**: Authenticator app on **"Pixel 7"**, initiated from 203.0.113.47.
- 03:31: sign-in from **198.51.100.23 (Singapore)** 21 minutes after Bucharest (**impossible / atypical travel**, risk high). MFA satisfied with the **Pixel 7**. CA004 (block high risk) would have blocked it but is **report-only**.

## Timeline (EDT, 2026-04-14)
- 01:58 to 03:06: 15 push prompts from Bucharest, all denied or unanswered
- 03:09: push approved (user confirms she may have tapped Approve half asleep)
- 03:14: attacker registers "Pixel 7" authenticator (persistence)
- 03:31 to 05:41: Exchange Online and SharePoint Online access from Singapore
- 07:36: user signs in normally from Columbus HQ (192.0.2.10)
- 07:48: service desk disables the account; 07:55 attacker sign-in blocked (account disabled)

## Scope
- **Mailbox** (Exchange Online) accessed from both attacker IPs; follow-up: review mailbox audit for inbox rules, forwarding and sent items (AP fraud / vendor bank-detail change risk).
- **Finance SharePoint site** (vendor banking details, payment runs) accessed from Singapore; follow-up: review file access and downloads.
- **Persistence:** attacker-registered authenticator (removed).
- No evidence of directory changes beyond the security-info registration.

## Containment and eradication
1. **Revoked all sessions** (refresh tokens invalidated).
2. **Reset password** with change required at next sign-in.
3. **Removed the attacker's "Pixel 7" authenticator**; verified her legitimate iPhone 14 method.
4. **Rejected PR #214** (add to CA-Exclude-MFA): excluding a compromised user from MFA would give the attacker password-only access, and it had no CAB approval.
5. Re-enabled the account only after steps 1-3, with the user verified by phone call-back.
6. Status updates posted to #it-ops / #sec-incidents; manager informed.

## Recommendations
- Enforce **number matching with additional context** (app name and location) for Authenticator push; move privileged and finance users to **phishing-resistant MFA** (FIDO2 / passkeys).
- **Enforce risk-based Conditional Access**: move CA004 (block high sign-in risk) out of report-only and add a user-risk policy requiring secure password change.
- **Protect security-info registration** with Conditional Access (trusted location or compliant device; Temporary Access Pass for re-registration).
- **User awareness**: deny and *report* unexpected MFA prompts; brief the Finance team specifically.
- Finance: verify any vendor bank-detail change requests received in the last 24 hours out of band before the payment run.
- Investigate how the password was obtained (phishing or reuse); check for other users targeted from 203.0.113.47 / 198.51.100.23 and block those IPs.`,
  },
};

// Helper hoisted for the reset evidence link (first push attempt)
function pushIdFirst() {
  return gid('si:atk-push-1');
}
