// Scenario 5: Password spray
//
// Everything here is fictional: company, people, tenant, devices, domains and IP addresses
// (RFC 5737 documentation ranges only; domains use the reserved .example TLD). Identity records
// follow Microsoft Graph resource shapes: user, group, conditionalAccessPolicy, signIn,
// directoryAudit, riskDetection and riskyUser. Error codes and failure reasons follow the
// Microsoft Learn error-code reference; the passwordSpray detection follows the Identity Protection
// risk reference ("only triggered when an attacker successfully validates a user's password").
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
// People and directory objects
const U = {
  you: gid('user:ir.oncall'),
  sr: gid('user:sam.reyes'),
  jl: gid('user:jordan.lee'),
  dr: gid('user:dana.ruiz'),
  dk: gid('user:dev.kapoor'),
  nr: gid('user:nadia.rahman'),
  lb: gid('user:leo.brandt'),
  fd: gid('user:frontdesk'),
  rd: gid('user:svc-roomdisplay'),
  mh: gid('user:maya.holt'),
  oc: gid('user:owen.clarke'),
  tn: gid('user:tomas.novak'),
  bg: gid('user:emergency.access01'),
};

const people = [
  { id: 'jordan', userId: U.jl, displayName: 'Jordan Lee', title: 'Service Desk Analyst', color: '#2563eb', userPrincipalName: upn('jordan.lee') },
  { id: 'sam', userId: U.sr, displayName: 'Sam Reyes', title: 'Systems Engineer, IT Ops', color: '#0d9488', userPrincipalName: upn('sam.reyes') },
  { id: 'dana', userId: U.dr, displayName: 'Dana Ruiz', title: 'IT Director', color: '#a21caf', userPrincipalName: upn('dana.ruiz') },
  { id: 'terraform', displayName: 'identity-infra pipeline', title: 'Service principal', color: '#475569', app: 'identity-infra-terraform (service principal)' },
];

const IP = {
  hq: '198.51.100.10', itdesk: '198.51.100.31', mexico: '198.51.100.200', next: '192.0.2.88',
  spray: ['192.0.2.61', '192.0.2.62', '192.0.2.63'], blocked: '192.0.2.77',
};
const LOC = {
  columbus: { city: 'Columbus', state: 'Ohio', countryOrRegion: 'US', geoCoordinates: { latitude: 39.9612, longitude: -82.9988 } },
  mexico: { city: 'Mexico City', state: 'Ciudad de México', countryOrRegion: 'MX', geoCoordinates: { latitude: 19.4326, longitude: -99.1332 } },
  frankfurt: { city: 'Frankfurt am Main', state: 'Hesse', countryOrRegion: 'DE', geoCoordinates: { latitude: 50.1109, longitude: 8.6821 } },
  ashburn: { city: 'Ashburn', state: 'Virginia', countryOrRegion: 'US', geoCoordinates: { latitude: 39.0438, longitude: -77.4874 } },
  singapore: { city: 'Singapore', state: 'Singapore', countryOrRegion: 'SG', geoCoordinates: { latitude: 1.3521, longitude: 103.8198 } },
  amsterdam: { city: 'Amsterdam', state: 'North Holland', countryOrRegion: 'NL', geoCoordinates: { latitude: 52.3676, longitude: 4.9041 } },
};
const SPRAY_LOC = { [IP.spray[0]]: LOC.frankfurt, [IP.spray[1]]: LOC.ashburn, [IP.spray[2]]: LOC.singapore, [IP.blocked]: LOC.amsterdam, [IP.next]: LOC.frankfurt };

const pwMethod = (local, created) => ({ id: gid(`am:${local}:pw`), '@odata.type': '#microsoft.graph.passwordAuthenticationMethod', createdDateTime: created });
const appMethod = (local, phone = 'iPhone 15') => ({ id: gid(`am:${local}:app`), '@odata.type': '#microsoft.graph.microsoftAuthenticatorAuthenticationMethod', displayName: phone, deviceTag: 'SoftwareTokenActivated', phoneAppVersion: '6.9.6', createdDateTime: '2025-02-10T14:00:00Z' });

function user(id, local, displayName, jobTitle, department, extra = {}) {
  return {
    id, userPrincipalName: upn(local), mail: upn(local), displayName, jobTitle, department,
    officeLocation: 'Columbus HQ', usageLocation: 'US', userType: 'Member', accountEnabled: true,
    createdDateTime: '2023-02-06T15:20:00Z', lastPasswordChangeDateTime: '2026-07-02T14:02:11Z', signInSessionsValidFromDateTime: '2026-07-02T14:02:11Z',
    authenticationMethods: [pwMethod(local, '2026-07-02T14:02:11Z'), appMethod(local)],
    ...extra,
  };
}

// Everyone else in the company: sprayed, never got in
const FILLERS = [
  ['ava.thompson', 'Ava Thompson', 'Account Manager', 'Sales'], ['ben.carter', 'Ben Carter', 'Dispatcher', 'Operations'],
  ['chloe.nguyen', 'Chloe Nguyen', 'HR Generalist', 'People'], ['daniel.ortiz', 'Daniel Ortiz', 'Fleet Coordinator', 'Operations'],
  ['emma.walsh', 'Emma Walsh', 'Payroll Specialist', 'Finance'], ['farid.haddad', 'Farid Haddad', 'Warehouse Lead', 'Operations'],
  ['grace.mensah', 'Grace Mensah', 'Financial Analyst', 'Finance'], ['hiro.tanaka', 'Hiro Tanaka', 'Network Engineer', 'IT Operations'],
  ['isla.murphy', 'Isla Murphy', 'Marketing Specialist', 'Marketing'], ['jamal.wright', 'Jamal Wright', 'Account Executive', 'Sales'],
  ['kira.ivanova', 'Kira Ivanova', 'Procurement Officer', 'Finance'], ['liam.osei', 'Liam Osei', 'Customer Support Lead', 'Customer Service'],
  ['mei.chen', 'Mei Chen', 'Data Analyst', 'Operations'], ['noah.fischer', 'Noah Fischer', 'Logistics Planner', 'Operations'],
  ['olivia.brooks', 'Olivia Brooks', 'Legal Counsel', 'Legal'], ['priya.shah', 'Priya Shah', 'Accounts Payable Clerk', 'Finance'],
  ['quinn.adams', 'Quinn Adams', 'Facilities Manager', 'Facilities'], ['rosa.martinez', 'Rosa Martinez', 'Account Executive', 'Sales'],
].map(([local, name, title, dept]) => ({ id: gid(`user:${local}`), local, name, title, dept }));

const passwordOnly = (local, created) => ({ authenticationMethods: [pwMethod(local, created)] });
const users = [
  user(U.you, 'ir.oncall', 'IR On-call (you)', 'Identity & Security Engineer', 'Information Security'),
  user(U.sr, 'sam.reyes', 'Sam Reyes', 'Systems Engineer', 'IT Operations'),
  user(U.jl, 'jordan.lee', 'Jordan Lee', 'Service Desk Analyst', 'IT Operations'),
  user(U.dr, 'dana.ruiz', 'Dana Ruiz', 'IT Director', 'IT Operations'),
  user(U.dk, 'dev.kapoor', 'Dev Kapoor', 'Finance Controller', 'Finance'),
  user(U.nr, 'nadia.rahman', 'Nadia Rahman', 'Customer Service Agent', 'Customer Service', { lastPasswordChangeDateTime: '2026-09-21T13:12:40Z' }),
  user(U.lb, 'leo.brandt', 'Leo Brandt', 'Sales Development Representative', 'Sales', {
    createdDateTime: '2026-06-08T13:00:00Z', lastPasswordChangeDateTime: '2026-06-08T13:00:00Z', signInSessionsValidFromDateTime: '2026-06-08T13:00:00Z',
    ...passwordOnly('leo.brandt', '2026-06-08T13:00:00Z'),
  }),
  user(U.fd, 'frontdesk', 'Front Desk (Reception kiosk)', 'Shared account', 'Facilities', { createdDateTime: '2024-11-04T15:00:00Z', lastPasswordChangeDateTime: '2025-03-02T15:00:00Z', ...passwordOnly('frontdesk', '2025-03-02T15:00:00Z') }),
  user(U.rd, 'svc-roomdisplay', 'Meeting Room Displays', 'Service account', 'Facilities', { officeLocation: null, createdDateTime: '2024-05-13T15:00:00Z', lastPasswordChangeDateTime: '2026-05-13T15:00:00Z', ...passwordOnly('svc-roomdisplay', '2026-05-13T15:00:00Z') }),
  user(U.mh, 'maya.holt', 'Maya Holt', 'Marketing Manager', 'Marketing'),
  user(U.oc, 'owen.clarke', 'Owen Clarke', 'Operations Manager', 'Operations'),
  user(U.tn, 'tomas.novak', 'Tomas Novak', 'Account Executive', 'Sales', { officeLocation: 'Dallas Branch' }),
  user(U.bg, 'emergency.access01', 'Emergency Access 01', null, null, {
    officeLocation: null, createdDateTime: '2021-11-02T16:00:00Z',
    authenticationMethods: [pwMethod('emergency.access01', '2025-11-03T16:00:00Z'), { id: gid('am:bg:fido'), '@odata.type': '#microsoft.graph.fido2AuthenticationMethod', displayName: 'Security key (safe A)', model: 'FIDO2 key', createdDateTime: '2025-11-03T16:05:00Z' }],
  }),
  ...FILLERS.map((f) => user(f.id, f.local, f.name, f.title, f.dept)),
];

const G = { all: gid('group:all-staff'), itops: gid('group:it-operations'), sales: gid('group:sales'), field: gid('group:sales-field'), excl: gid('group:ca-exclude-mfa') };
const group = (id, displayName, description, members, extra = {}) => ({ id, displayName, description, securityEnabled: true, mailEnabled: false, groupTypes: [], createdDateTime: '2022-01-10T12:00:00Z', members, ...extra });
const humans = users.filter((u) => ![U.fd, U.rd, U.bg].includes(u.id)).map((u) => u.id);
const groups = [
  group(G.all, 'All Staff', 'All employees', humans),
  group(G.itops, 'IT Operations', 'IT Ops and service desk', [U.sr, U.jl, U.dr, U.you, FILLERS[7].id]),
  group(G.sales, 'Sales', 'Sales department', [U.lb, U.tn, FILLERS[0].id, FILLERS[9].id, FILLERS[17].id]),
  group(G.field, 'Sales-Field', 'Field sales (travelling staff)', [U.lb, U.tn, FILLERS[9].id, FILLERS[17].id]),
  group(G.excl, 'CA-Exclude-MFA', 'Excluded from CA001 (require MFA). Break-glass and CAB-approved exceptions only. Managed in identity-infra.', [U.bg, U.rd, U.fd, U.lb], { isManagedByCode: true }),
];

// ---------------------------------------------------------------------------------------------
// Conditional Access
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
      users: { includeUsers: ['All'], excludeUsers: [U.bg], includeGroups: [], excludeGroups: [], includeRoles: [], excludeRoles: [] },
      applications: { includeApplications: ['All'], excludeApplications: [] },
      clientAppTypes: ['exchangeActiveSync', 'other'], locations: null, signInRiskLevels: [], userRiskLevels: [],
    },
    grantControls: { operator: 'OR', builtInControls: ['block'] },
  },
];
const caName = Object.fromEntries(policies.map((p) => [p.id, p.displayName]));
const caFor = ({ excluded = false, mfa = 'success' } = {}) => [
  { id: CA.mfaAll, displayName: caName[CA.mfaAll], enforcedGrantControls: excluded ? [] : ['Mfa'], enforcedSessionControls: [], result: excluded ? 'notApplied' : mfa },
  { id: CA.legacy, displayName: caName[CA.legacy], enforcedGrantControls: [], enforcedSessionControls: [], result: 'notApplied' },
];

// ---------------------------------------------------------------------------------------------
// Devices
const corp = (name, owner) => ({
  id: gid(`devobj:${name}`), deviceId: gid(`dev:${name}`), displayName: name, operatingSystem: 'Windows', operatingSystemVersion: '10.0.26100',
  trustType: 'AzureAd', accountEnabled: true, isCompliant: true, isManaged: true,
  registrationDateTime: '2025-02-03T15:00:00Z', approximateLastSignInDateTime: '2026-09-23T12:00:00Z', registeredOwners: [owner],
});
const DEV = {
  sr: corp('KRL-IT-WS0012', U.sr), jl: corp('KRL-IT-WS0019', U.jl), dr: corp('KRL-IT-LT0003', U.dr), dk: corp('KRL-FIN-LT0101', U.dk),
  nr: corp('KRL-CS-WS0044', U.nr), lb: corp('KRL-SLS-LT0230', U.lb), mh: corp('KRL-MKT-LT0061', U.mh), oc: corp('KRL-OPS-LT0019', U.oc),
  tn: corp('KRL-SLS-LT0188', U.tn), fd: corp('KRL-RECEPTION-KIOSK', U.fd), rd: corp('KRL-ROOMDISPLAY-04', U.rd),
};

// ---------------------------------------------------------------------------------------------
// Sign-in logs
const APP = {
  exo: { appDisplayName: 'Office 365 Exchange Online', appId: gid('app:exo'), resourceDisplayName: 'Office 365 Exchange Online' },
  spo: { appDisplayName: 'Office 365 SharePoint Online', appId: gid('app:spo'), resourceDisplayName: 'Office 365 SharePoint Online' },
  teams: { appDisplayName: 'Microsoft Teams', appId: gid('app:teams'), resourceDisplayName: 'Microsoft Teams Services' },
};
const devDetail = (d) => ({ deviceId: d.deviceId, displayName: d.displayName, operatingSystem: 'Windows 11', browser: 'Edge 128.0.2739', isCompliant: true, isManaged: true, trustType: 'Azure AD joined' });
const sprayClient = { deviceId: '', displayName: '', operatingSystem: 'Windows 10', browser: '', isCompliant: false, isManaged: false, trustType: '' };
const travelPhone = { deviceId: '', displayName: '', operatingSystem: 'iOS 18', browser: 'Mobile Safari 18.6', isCompliant: false, isManaged: false, trustType: '' };
const step = (when, method, detail, result, req, ok = true) => ({ authenticationStepDateTime: when, authenticationMethod: method, authenticationMethodDetail: detail, succeeded: ok, authenticationStepResultDetail: result, authenticationStepRequirement: req });
const pw = (when) => step(when, 'Password', 'Password in the cloud', 'Correct password', 'Primary authentication');
const badPw = (when) => step(when, 'Password', 'Password in the cloud', 'Invalid username or password or Invalid on-premise username or password.', 'Primary authentication', false);
const AUTH = {
  push: (w, phone = 'iPhone 15') => [pw(w), step(plusSec(w, 8), 'Mobile app notification', phone, 'MFA successfully completed', 'Multifactor authentication')],
  claim: (w) => [pw(w), step(w, 'Previously satisfied', null, 'MFA requirement satisfied by claim in the token', 'Multifactor authentication')],
  single: (w) => [pw(w)],
  bad: (w) => [badPw(w)],
};

// Failure reasons: Microsoft Learn error-code reference
const FAIL = {
  badPassword: { errorCode: 50126, failureReason: 'Error validating credentials due to invalid username or password.', additionalDetails: null },
  mfaRequired: { errorCode: 50074, failureReason: 'Strong authentication is required and the user did not pass the MFA challenge.', additionalDetails: null },
  maliciousIp: { errorCode: 50053, failureReason: 'Sign-in was blocked because it came from an IP address with malicious activity.', additionalDetails: null },
  disabled: { errorCode: 50057, failureReason: 'The user account is disabled.', additionalDetails: null },
};
const OK = { errorCode: 0, failureReason: null, additionalDetails: null };

const byId = Object.fromEntries(users.map((u) => [u.id, u]));
function signIn(key, o) {
  const u = byId[o.userId];
  const status = o.status ?? OK;
  return {
    id: gid(`si:${key}`), createdDateTime: o.when,
    userId: u.id, userDisplayName: u.displayName, userPrincipalName: u.userPrincipalName,
    appId: o.app.appId, appDisplayName: o.app.appDisplayName, resourceDisplayName: o.app.resourceDisplayName,
    clientAppUsed: o.clientAppUsed ?? 'Browser', correlationId: gid(`corr:${key}`),
    ipAddress: o.ip, isInteractive: o.isInteractive ?? true, location: o.loc,
    status,
    conditionalAccessStatus: o.caStatus ?? (status.errorCode === 0 ? (o.excluded ? 'notApplied' : 'success') : 'notApplied'),
    riskLevelDuringSignIn: o.risk ?? 'none', riskLevelAggregated: o.risk ?? 'none', riskState: o.risk && o.risk !== 'none' ? 'atRisk' : 'none', riskDetail: 'none',
    riskEventTypes_v2: o.riskEvents ?? [],
    deviceDetail: o.device, appliedConditionalAccessPolicies: o.ca ?? caFor({ excluded: o.excluded }), authenticationDetails: o.auth,
    authenticationRequirement: o.excluded ? 'singleFactorAuthentication' : 'multiFactorAuthentication',
  };
}

const signIns = [];

// Baseline: a few normal working days (EDT = UTC-4)
const DAYS = ['2026-09-18', '2026-09-21', '2026-09-22'];
const BASE = [
  [U.sr, 'sr', IP.itdesk, APP.exo, DEV.sr], [U.jl, 'jl', IP.itdesk, APP.teams, DEV.jl], [U.dr, 'dr', IP.hq, APP.exo, DEV.dr],
  [U.dk, 'dk', IP.hq, APP.exo, DEV.dk], [U.nr, 'nr', IP.hq, APP.exo, DEV.nr], [U.mh, 'mh', IP.hq, APP.spo, DEV.mh],
  [U.oc, 'oc', IP.hq, APP.exo, DEV.oc], [U.tn, 'tn', IP.hq, APP.exo, DEV.tn],
];
DAYS.forEach((d, i) => {
  BASE.forEach(([uid, k, ip, app, dev], j) => {
    const when = `${d}T1${2 + (j % 3)}:${String(3 + j * 7).padStart(2, '0')}:${String(11 + i * 13).padStart(2, '0')}Z`;
    signIns.push(signIn(`${k}-${d}`, { userId: uid, when, app, ip, loc: LOC.columbus, device: devDetail(dev), auth: j % 2 ? AUTH.claim(when) : AUTH.push(when) }));
  });
  // Excluded from MFA: single-factor every day, and nobody noticed
  const lw = `${d}T13:1${i}:05Z`;
  signIns.push(signIn(`lb-${d}`, { userId: U.lb, when: lw, app: APP.exo, ip: IP.hq, loc: LOC.columbus, device: devDetail(DEV.lb), auth: AUTH.single(lw), excluded: true }));
  const fw = `${d}T12:0${i}:40Z`;
  signIns.push(signIn(`fd-${d}`, { userId: U.fd, when: fw, app: APP.exo, ip: IP.hq, loc: LOC.columbus, device: devDetail(DEV.fd), auth: AUTH.single(fw), excluded: true }));
  const rw = `${d}T11:5${i}:00Z`;
  signIns.push(signIn(`rd-${d}`, { userId: U.rd, when: rw, app: APP.exo, ip: IP.hq, loc: LOC.columbus, device: devDetail(DEV.rd), clientAppUsed: 'Mobile Apps and Desktop clients', isInteractive: false, auth: AUTH.single(rw), excluded: true }));
});

// The spray: three waves overnight (01:10, 02:20, 03:30 EDT), one password per wave, one attempt
// per account per wave, rotating hosting-provider IPs. Low and slow: well under smart lockout's
// default threshold of 10 failures, so nobody is locked out.
const TARGETS = [U.sr, U.jl, U.dr, U.dk, U.nr, U.lb, U.fd, U.rd, U.mh, U.oc, U.tn, ...FILLERS.map((f) => f.id)];
const WAVES = [
  { n: 1, start: '2026-09-23T05:10:00Z', validated: [U.mh, U.oc], success: [], skip: [] },
  { n: 2, start: '2026-09-23T06:20:00Z', validated: [U.tn], success: [U.lb, U.fd], skip: [U.mh, U.oc] },
  { n: 3, start: '2026-09-23T07:30:00Z', validated: [], success: [], skip: [U.mh, U.oc, U.tn, U.lb, U.fd] },
];
const SPRAY = { failures: [], validated: {}, success: {}, blocked: [] };
for (const w of WAVES) {
  TARGETS.filter((t) => !w.skip.includes(t)).forEach((uid, j) => {
    const when = plusSec(w.start, j * 61 + (j % 4) * 7);
    const blocked = w.n === 3 && j % 3 === 0;
    const ip = blocked ? IP.blocked : IP.spray[(j + w.n) % 3];
    const base = { userId: uid, when, app: APP.exo, ip, loc: SPRAY_LOC[ip], device: sprayClient, clientAppUsed: 'Mobile Apps and Desktop clients' };
    const key = `spray-${w.n}-${byId[uid].userPrincipalName.split('@')[0]}`;
    let rec;
    if (blocked) {
      rec = signIn(key, { ...base, status: FAIL.maliciousIp, auth: [] });
      SPRAY.blocked.push(rec.id);
    } else if (w.success.includes(uid)) {
      rec = signIn(key, { ...base, auth: AUTH.single(when), excluded: true, risk: 'high', riskEvents: ['passwordSpray'] });
      SPRAY.success[uid] = rec;
    } else if (w.validated.includes(uid)) {
      // Right password, but CA001 requires MFA and the attacker can't pass it
      rec = signIn(key, { ...base, status: FAIL.mfaRequired, auth: AUTH.single(when), caStatus: 'failure', ca: caFor({ mfa: 'failure' }), risk: 'medium', riskEvents: ['passwordSpray'] });
      SPRAY.validated[uid] = rec;
    } else {
      rec = signIn(key, { ...base, status: FAIL.badPassword, auth: AUTH.bad(when) });
      SPRAY.failures.push(rec.id);
    }
    signIns.push(rec);
  });
}

// What the attacker did with the two accounts that had no MFA
const leoIn = SPRAY.success[U.lb];
const fdIn = SPRAY.success[U.fd];
const leoMail = signIn('lb-attacker-exo', { userId: U.lb, when: plusSec(leoIn.createdDateTime, 95), app: APP.exo, ip: IP.spray[1], loc: LOC.ashburn, device: sprayClient, auth: AUTH.single(plusSec(leoIn.createdDateTime, 95)), excluded: true, risk: 'high', riskEvents: ['passwordSpray'] });
const leoFiles = signIn('lb-attacker-spo', { userId: U.lb, when: plusSec(leoIn.createdDateTime, 260), app: APP.spo, ip: IP.spray[1], loc: LOC.ashburn, device: sprayClient, clientAppUsed: 'Browser', auth: AUTH.single(plusSec(leoIn.createdDateTime, 260)), excluded: true, risk: 'high' });
const leoRefresh = signIn('lb-attacker-refresh', { userId: U.lb, when: '2026-09-23T09:12:31Z', app: APP.exo, ip: IP.spray[1], loc: LOC.ashburn, device: sprayClient, isInteractive: false, auth: AUTH.single('2026-09-23T09:12:31Z'), excluded: true });
const fdMail = signIn('fd-attacker-exo', { userId: U.fd, when: plusSec(fdIn.createdDateTime, 180), app: APP.exo, ip: IP.spray[2], loc: LOC.singapore, device: sprayClient, auth: AUTH.single(plusSec(fdIn.createdDateTime, 180)), excluded: true, risk: 'high' });
signIns.push(leoMail, leoFiles, leoRefresh, fdMail);

// The morning: real people, including two red herrings
const dkTravel = signIn('dk-mexico', { userId: U.dk, when: '2026-09-23T11:02:17Z', app: APP.exo, ip: IP.mexico, loc: LOC.mexico, device: travelPhone, auth: AUTH.push('2026-09-23T11:02:17Z'), risk: 'low', riskEvents: ['unlikelyTravel'] });
const nadiaTypos = [0, 1, 2, 3, 4].map((i) => {
  const when = plusSec('2026-09-23T12:01:05Z', i * 41);
  return signIn(`nr-typo-${i}`, { userId: U.nr, when, app: APP.exo, ip: IP.hq, loc: LOC.columbus, device: devDetail(DEV.nr), status: FAIL.badPassword, auth: AUTH.bad(when) });
});
const nadiaOk = signIn('nr-ok', { userId: U.nr, when: '2026-09-23T12:05:02Z', app: APP.exo, ip: IP.hq, loc: LOC.columbus, device: devDetail(DEV.nr), auth: AUTH.push('2026-09-23T12:05:02Z') });
const rdToday = signIn('rd-today', { userId: U.rd, when: '2026-09-23T11:50:00Z', app: APP.exo, ip: IP.hq, loc: LOC.columbus, device: devDetail(DEV.rd), clientAppUsed: 'Mobile Apps and Desktop clients', isInteractive: false, auth: AUTH.single('2026-09-23T11:50:00Z'), excluded: true });
const morning = [[U.sr, DEV.sr, IP.itdesk, '12:11:20'], [U.jl, DEV.jl, IP.itdesk, '12:14:02'], [U.mh, DEV.mh, IP.hq, '12:19:47'], [U.oc, DEV.oc, IP.hq, '12:22:31']]
  .map(([uid, dev, ip, t], i) => signIn(`morning-${i}`, { userId: uid, when: `2026-09-23T${t}Z`, app: APP.exo, ip, loc: LOC.columbus, device: devDetail(dev), auth: AUTH.push(`2026-09-23T${t}Z`) }));
signIns.push(dkTravel, ...nadiaTypos, nadiaOk, rdToday, ...morning);

// ---------------------------------------------------------------------------------------------
// Identity Protection: passwordSpray fires only where the attacker validated a password
const detection = (key, rec, level, type = 'passwordSpray', timing = 'offline', detected = '2026-09-23T09:41:00Z') => ({
  id: gid(`rd:${key}`), riskEventType: type, riskLevel: level, riskState: 'atRisk', riskDetail: 'none', detectionTimingType: timing,
  activity: 'signin', source: 'IdentityProtection', requestId: rec.id, ipAddress: rec.ipAddress, location: rec.location,
  activityDateTime: rec.createdDateTime, detectedDateTime: detected,
  userId: rec.userId, userPrincipalName: rec.userPrincipalName, userDisplayName: rec.userDisplayName,
});
const RD = {
  lb: detection('lb', leoIn, 'high'), fd: detection('fd', fdIn, 'high'),
  mh: detection('mh', SPRAY.validated[U.mh], 'medium'), oc: detection('oc', SPRAY.validated[U.oc], 'medium'), tn: detection('tn', SPRAY.validated[U.tn], 'medium'),
  dk: detection('dk', dkTravel, 'low', 'unlikelyTravel', 'offline', '2026-09-23T11:40:12Z'),
};
const riskDetections = Object.values(RD);
const risky = (uid, level, when) => ({ id: uid, userPrincipalName: byId[uid].userPrincipalName, userDisplayName: byId[uid].displayName, riskLevel: level, riskState: 'atRisk', riskDetail: 'none', riskLastUpdatedDateTime: when });
const riskyUsers = [
  risky(U.lb, 'high', '2026-09-23T09:41:00Z'), risky(U.fd, 'high', '2026-09-23T09:41:00Z'),
  risky(U.mh, 'medium', '2026-09-23T09:41:00Z'), risky(U.oc, 'medium', '2026-09-23T09:41:00Z'), risky(U.tn, 'medium', '2026-09-23T09:41:00Z'),
  risky(U.dk, 'low', '2026-09-23T11:40:12Z'),
];

// ---------------------------------------------------------------------------------------------
// Directory audit logs
const byUser = (u, ip) => ({ user: { id: u.id, displayName: u.displayName, userPrincipalName: u.userPrincipalName, ipAddress: ip } });
const tgtUser = (u) => ({ id: u.id, displayName: u.displayName, type: 'User', userPrincipalName: u.userPrincipalName, modifiedProperties: [] });
const tgtExcl = { id: G.excl, displayName: 'CA-Exclude-MFA', type: 'Group', modifiedProperties: [] };
const AUD = { leoExcl: gid('aud:jl:leo-excl'), fdExcl: gid('aud:sr:fd-excl'), rdExcl: gid('aud:sr:rd-excl'), nadiaPw: gid('aud:nr:pw') };
const directoryAudits = [
  {
    id: AUD.leoExcl, activityDateTime: '2026-06-08T14:22:10Z', activityDisplayName: 'Add member to group', category: 'GroupManagement', loggedByService: 'Core Directory',
    operationType: 'Assign', result: 'success', resultReason: '', initiatedBy: byUser(byId[U.jl], IP.itdesk),
    targetResources: [tgtUser(byId[U.lb]), tgtExcl],
    additionalDetails: [{ key: 'Ticket', value: 'HD-3990: new starter, temporary until MFA is registered' }],
  },
  {
    id: AUD.fdExcl, activityDateTime: '2025-03-02T15:10:44Z', activityDisplayName: 'Add member to group', category: 'GroupManagement', loggedByService: 'Core Directory',
    operationType: 'Assign', result: 'success', resultReason: '', initiatedBy: byUser(byId[U.sr], IP.itdesk),
    targetResources: [tgtUser(byId[U.fd]), tgtExcl],
    additionalDetails: [{ key: 'Reason', value: 'Reception kiosk is shared; no phone for MFA' }],
  },
  {
    id: AUD.rdExcl, activityDateTime: '2024-05-13T15:30:00Z', activityDisplayName: 'Add member to group', category: 'GroupManagement', loggedByService: 'Core Directory',
    operationType: 'Assign', result: 'success', resultReason: '', initiatedBy: byUser(byId[U.sr], IP.itdesk),
    targetResources: [tgtUser(byId[U.rd]), tgtExcl],
    additionalDetails: [{ key: 'Change', value: 'CAB-1877: meeting room displays (device sign-in, Exchange calendars only)' }],
  },
  {
    id: AUD.nadiaPw, activityDateTime: '2026-09-21T13:12:40Z', activityDisplayName: 'Change password (self-service)', category: 'UserManagement', loggedByService: 'Self-service password management',
    operationType: 'Update', result: 'success', resultReason: '', initiatedBy: byUser(byId[U.nr], IP.hq), targetResources: [tgtUser(byId[U.nr])], additionalDetails: [],
  },
];

// ---------------------------------------------------------------------------------------------
// Pull request
const PR = 262;
const prDiff = `@@ -1,9 +1,11 @@
 # CA001: Require MFA for all users. Exclusions need a CAB reference.
 resource "azuread_conditional_access_policy" "ca001_require_mfa" {
   display_name = "CA001: Require MFA for all users"
   conditions {
     users {
       included_users  = ["All"]
-      excluded_groups = [var.ca_exclude_mfa_group_id]
+      # Field sales keep getting MFA prompts on the road (customer complaints)
+      excluded_groups = [var.ca_exclude_mfa_group_id, var.sales_field_group_id]
     }
   }
 }
`;
const prPlan = `Terraform will perform the following actions:

  # azuread_conditional_access_policy.ca001_require_mfa will be updated in-place
  ~ resource "azuread_conditional_access_policy" "ca001_require_mfa" {
      ~ conditions {
          ~ users {
              ~ excluded_groups = [
                    "${G.excl}",
                  + "${G.field}",
                ]
            }
        }
    }

Plan: 0 to add, 1 to change, 0 to destroy.`;

// ---------------------------------------------------------------------------------------------
const TICKET = 'SEC-1131';

// The attacker comes back for the two accounts with no MFA. Outcomes follow the current state:
// a reset password fails (50126), a disabled account fails (50057). Taking the account out of
// CA-Exclude-MFA while the attacker still has the password doesn't help: the account has no MFA
// method, so the next sign-in is asked to register one, and whoever knows the password can.
// Revoking sessions alone doesn't help either: the attacker just signs in again with the password.
// Merging PR #262 would exclude Sales-Field (Leo included) from CA001 again.
const failed = (record, status, extra = {}) => ({ ...record, status, conditionalAccessStatus: 'notApplied', authenticationDetails: [], ...extra });
function retry(key, uid, app, ip, phone) {
  const when = '2026-09-23T12:40:00Z'; // replaced by the sim time when the event fires
  const used = signIn(key, { userId: uid, when, app, ip, loc: SPRAY_LOC[ip], device: sprayClient, clientAppUsed: 'Mobile Apps and Desktop clients', auth: AUTH.single(when), excluded: true, risk: 'high' });
  const registered = signIn(key, { userId: uid, when, app, ip, loc: SPRAY_LOC[ip], device: sprayClient, clientAppUsed: 'Mobile Apps and Desktop clients', auth: AUTH.push(when, phone), risk: 'high' });
  const excluded = { type: 'group.removeMember', target: G.excl, payload: { userId: uid }, latest: { among: ['group.addMember', 'group.removeMember'], by: ['userId'] } };
  return {
    signIn: used,
    variants: [
      { if: { type: 'user.setAccountEnabled', target: uid, payload: { enabled: false }, latest: true }, signIn: failed(used, FAIL.disabled) },
      { if: { type: 'user.resetPassword', target: uid }, signIn: failed(used, FAIL.badPassword, { authenticationDetails: AUTH.bad(when) }) },
      // Out of the exclusion, but the password still works and there's no MFA method: the attacker registers one
      { if: excluded, unless: { type: 'event', target: 'sam-merge' }, signIn: registered },
    ],
  };
}
const liveSignIns = [
  { id: 'attacker-leo', at: 360, type: 'signIn.add', ...retry('live-lb', U.lb, APP.spo, IP.spray[1], 'SM-A546B') },
  { id: 'attacker-frontdesk', at: 720, type: 'signIn.add', ...retry('live-fd', U.fd, APP.exo, IP.spray[2], 'SM-A546B') },
  // A fourth wave starts from a new address: more noise, all failures
  ...[U.dk, U.oc, FILLERS[3].id].map((uid, i) => ({
    id: `spray-wave-4-${i + 1}`, at: 540 + i * 20, type: 'signIn.add',
    signIn: signIn(`spray-4-${i}`, { userId: uid, when: '2026-09-23T12:40:00Z', app: APP.exo, ip: IP.next, loc: LOC.frankfurt, device: sprayClient, clientAppUsed: 'Mobile Apps and Desktop clients', status: FAIL.badPassword, auth: AUTH.bad('2026-09-23T12:40:00Z') }),
  })),
];

export const ids = {
  U, G, CA, AUD, TICKET, PR, RD: Object.fromEntries(Object.entries(RD).map(([k, v]) => [k, v.id])),
  spray: { failures: SPRAY.failures, blocked: SPRAY.blocked, validated: Object.fromEntries(Object.entries(SPRAY.validated).map(([k, v]) => [k, v.id])), leo: leoIn.id, frontdesk: fdIn.id },
  leoFiles: leoFiles.id, nadiaTypos: nadiaTypos.map((s) => s.id), dkTravel: dkTravel.id, rdToday: rdToday.id, fillers: FILLERS.map((f) => f.id),
};

const removeLeoFromExclusion = { type: 'group.removeMember', target: G.excl, payload: { userId: U.lb } };
const resetLeo = { type: 'user.resetPassword', target: U.lb, payload: { forceChangePasswordNextSignIn: true } };
const resetRequired = (id, uid, name) => ({
  id, label: `Reset ${name}'s password (it was validated by the spray)`, points: 4,
  match: { type: 'user.resetPassword', target: uid },
  evidence: { route: `#/identity/signins/${SPRAY.validated[uid].id}`, label: `Sign-in: ${name}, correct password, blocked only by MFA (50074)` },
  why: 'The attacker has the right password. MFA stopped them this time, but a known password is one MFA fatigue attack or one exclusion away from a compromise.',
});

export default {
  id: 'password-spray',
  title: 'Password spray',
  summary: 'Overnight, someone tried one password against almost every account in the company. Most attempts failed. Work out which ones didn\'t, why MFA didn\'t stop them, and close the gap before the attacker comes back.',
  difficulty: 'Intermediate',
  estMinutes: 25,
  tags: ['Identity', 'Password spray', 'MFA gaps', 'Pattern analysis'],
  briefing: [
    'You are the on-call Identity & Security engineer at Kestrel Ridge Logistics (fictional). It is Wednesday morning, 8:30 AM Eastern.',
    'The SIEM has flagged a spike in failed sign-ins across many accounts overnight. Use the identity console (sign-in logs, risk detections, risky users, groups and Conditional Access), the ticket queue, team chat and code review. Most of the failures are noise: find the few that aren\'t, and work out how the attacker got past MFA.',
    'When you are done, close the ticket with closure notes: the pattern, which accounts are affected and how, containment, and how to stop it happening again. Closing the ticket ends the scenario and grades your response.',
  ],
  objectives: [
    'Recognise the spray pattern in the sign-in logs',
    'Find every account whose password the attacker now knows, including those where MFA held',
    'Work out why some accounts had no MFA, and close that gap safely',
    'Contain the compromised accounts in the right order',
    'Don\'t overreact: real users make typos, and real people travel',
    'Review the change request that lands on your desk',
  ],
  clock: { start: '2026-09-23T12:30:00Z', tz: 'America/New_York' },

  seed: {
    org: { displayName: 'Kestrel Ridge Logistics', domain: DOMAIN, tenantId: TENANT, primaryLocation: 'Columbus, OH' },
    responder: { id: 'responder', userId: U.you, displayName: 'IR On-call (you)', userPrincipalName: upn('ir.oncall'), ipAddress: IP.itdesk, color: '#0f766e' },
    people,
    users,
    groups,
    conditionalAccessPolicies: policies,
    ...baselineRoles({ breakGlass: U.bg, responder: U.you, sam: U.sr, jordan: U.jl }),
    devices: Object.values(DEV),
    riskDetections,
    riskyUsers,
    signIns,
    directoryAudits,
    tickets: [
      {
        key: 'HD-3990', type: 'Service request', summary: 'New starter: Leo Brandt (Sales), start 8 June', status: 'Resolved', priority: 'Medium', reporter: 'People team', assignee: 'jordan', labels: ['onboarding'],
        createdDateTime: '2026-06-03T14:00:00Z', updatedDateTime: '2026-06-08T14:25:00Z',
        description: 'Laptop, accounts and Sales distribution lists for Leo Brandt, starting Monday 8 June.',
        comments: [{ id: 'hd3990-c1', author: 'jordan', body: 'Account created. Added to CA-Exclude-MFA for now so he can sign in on day one; he\'ll register the Authenticator app this week and I\'ll take him out again.', createdDateTime: '2026-06-08T14:24:00Z' }],
      },
    ],
    chat: {
      channels: [
        { id: 'it-ops', name: '#it-ops', kind: 'channel', topic: 'IT operations and on-call coordination' },
        { id: 'sec-incidents', name: '#sec-incidents', kind: 'channel', topic: 'Security incident coordination: post status updates and decisions here' },
        { id: 'dm-dana', name: 'Dana Ruiz', kind: 'dm', with: 'dana' },
      ],
      messages: [
        { id: 'm-seed-1', channelId: 'it-ops', from: 'jordan', text: 'heads up: Nadia from customer service changed her password on Monday and keeps typing the old one, expect a few failed sign-ins from her.', createdDateTime: '2026-09-23T12:06:30Z' },
        { id: 'm-seed-2', channelId: 'it-ops', from: 'dana', text: 'Dev is in Mexico City for the customer visit until Friday.', createdDateTime: '2026-09-22T19:30:00Z' },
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
        summary: 'Spike in failed sign-ins across many accounts overnight',
        priority: 'High',
        reporter: 'SIEM automation',
        assignee: 'responder',
        labels: ['identity', 'brute-force', 'auto-generated'],
        description:
          'Rule "Failed sign-ins, many accounts, few sources" fired at 06:05.\n\n' +
          'Between 01:10 and 04:05: roughly 80 failed sign-ins across 29 accounts, from a handful of hosting-provider addresses in 192.0.2.0/24.\n\n' +
          'Playbook: establish whether any attempt succeeded or validated a password, contain affected accounts, and close the gap that allowed it.',
      },
    },
    { id: 'sam-firewall', at: 20, type: 'chat.message', channel: 'it-ops', from: 'sam', text: 'saw the spray alert. easiest is to block 192.0.2.0/24 on the office firewall, I can push that now and we\'re done' },
    { id: 'dana-dm-1', at: 90, type: 'chat.message', channel: 'dm-dana', from: 'dana', text: 'Reception can\'t check visitors in without the frontdesk account, and we have the auditors on site today. Please don\'t disable it unless you really have to.' },
    { id: 'jordan-leo', at: 150, type: 'ticket.comment', key: TICKET, from: 'jordan', text: 'Asked around: Leo Brandt (Sales, started in June) says nobody ever asked him to set up the Authenticator app. He signs in with just his password.' },
    {
      id: 'pr-opened', at: 210, type: 'pr.open',
      pr: {
        number: PR,
        repo: 'kestrel-ridge/identity-infra',
        title: 'Exclude Sales-Field from CA001 (MFA prompts on the road)',
        author: 'sam',
        head: 'sreyes/sales-field-mfa',
        base: 'main',
        labels: ['conditional-access'],
        reviewers: ['responder'],
        description:
          'Field sales have been complaining about MFA prompts at customer sites, and with all the failed sign-ins overnight they\'re getting even more noise.\n\n' +
          '- Adds `Sales-Field` to CA001\'s excluded groups\n\n' +
          'Low risk: they\'re all on managed laptops. CAB to follow.',
        checks: [
          { name: 'terraform fmt', status: 'success', summary: 'Formatting OK' },
          { name: 'terraform validate', status: 'success', summary: 'Success! The configuration is valid.' },
          { name: 'terraform plan', status: 'success', summary: 'Plan: 0 to add, 1 to change, 0 to destroy.', output: prPlan },
        ],
        files: [{ path: 'conditional_access/ca001_require_mfa.tf', additions: 2, deletions: 1, diff: prDiff }],
        effects: [{ type: 'ca.addExclusion', policyId: CA.mfaAll, groupId: G.field, actor: 'terraform' }],
      },
    },
    { id: 'sam-pr-ping', at: 216, type: 'chat.message', channel: 'it-ops', from: 'sam', text: `#${PR} should cut the MFA noise for field sales while we deal with this, quick approve?` },
    { id: 'dana-dm-2', at: 330, type: 'chat.message', channel: 'dm-dana', from: 'dana', text: 'Any update? Did anyone actually get in, or is this just noise?', unless: { type: 'chat.post', target: 'dm-dana' } },
    { id: 'sam-bump', at: 600, type: 'chat.message', channel: 'it-ops', from: 'sam', text: `bump on #${PR}`, unless: { type: ['pr.approve', 'pr.requestChanges', 'pr.close', 'pr.merge'], target: String(PR) } },
    { id: 'reminder', at: 900, type: 'notify', app: 'tickets', notify: `Reminder: close ${TICKET} with your closure notes when you are done.`, route: `#/tickets/${TICKET}` },
    ...liveSignIns,

    // Reactions
    { id: 'jordan-ack', on: { type: 'chat.post', targetIn: ['it-ops', 'sec-incidents'] }, delay: 12, type: 'chat.message', channel: 'it-ops', from: 'jordan', text: 'Thanks. I can walk Leo through registering the Authenticator app once his password is reset.' },
    { id: 'dana-ack', on: { type: 'chat.post', target: 'dm-dana' }, delay: 15, type: 'chat.message', channel: 'dm-dana', from: 'dana', text: 'Understood. If frontdesk has to go, I\'ll get reception a temporary process for the auditors.' },
    { id: 'jordan-leo-reset', on: resetLeo, delay: 25, type: 'chat.message', channel: 'it-ops', from: 'jordan', text: 'Leo has his temporary password, we\'re setting up the Authenticator app together now.' },
    { id: 'sam-rc-reply', on: { type: ['pr.requestChanges', 'pr.close'], target: String(PR) }, delay: 20, type: 'pr.comment', number: PR, from: 'sam', text: 'fair, bad timing to widen MFA exclusions. Closing; I\'ll look at number matching and fewer prompts instead.' },
    { id: 'sam-rc-close', on: { type: 'pr.requestChanges', target: String(PR) }, delay: 25, type: 'pr.close', number: PR, from: 'sam' },
    { id: 'sam-merge', on: { type: 'pr.approve', target: String(PR) }, delay: 10, type: 'pr.merge', number: PR, from: 'sam' },
    { id: 'sam-merged-chat', on: { type: 'pr.approve', target: String(PR) }, delay: 14, type: 'chat.message', channel: 'it-ops', from: 'sam', text: `merged #${PR}, field sales won't get MFA prompts anymore ✅` },
  ],

  answerKey: {
    passThreshold: 70,
    weights: { actions: 60, findings: 40 },

    containment: {
      label: 'Leo\'s password reset',
      action: resetLeo,
      compromiseAt: leoIn.createdDateTime,
      compromiseLabel: 'the attacker\'s first successful sign-in as Leo',
      targetSeconds: 600,
    },

    required: [
      {
        id: 'reset-leo', label: 'Reset Leo\'s password and required a change', points: 8, match: resetLeo,
        evidence: { route: `#/identity/signins/${leoIn.id}`, label: 'Sign-in: Leo from the spray, password only, success' },
        why: 'The attacker signed in as Leo with his password alone.',
      },
      {
        id: 'revoke-leo', label: 'Revoked Leo\'s sessions', points: 6, match: { type: 'user.revokeSessions', target: U.lb },
        evidence: { route: `#/identity/signins/${leoRefresh.id}`, label: 'Sign-in: the attacker still refreshing Leo\'s session at 05:12' },
        why: 'The attacker holds live sessions as Leo.',
      },
      {
        id: 'unexclude-leo', label: 'Took Leo out of the MFA exclusion group', points: 8, match: removeLeoFromExclusion,
        evidence: { route: `#/identity/audit/${AUD.leoExcl}`, label: 'Audit: Leo added to CA-Exclude-MFA on 8 June (HD-3990, "temporary")' },
        why: 'A "temporary" exclusion from June is why Leo had no MFA.',
      },
      {
        id: 'contain-frontdesk', label: 'Contained the frontdesk account (password reset or disabled)', points: 8,
        match: { anyOf: [{ type: 'user.resetPassword', target: U.fd }, { type: 'user.setAccountEnabled', target: U.fd, payload: { enabled: false } }] },
        evidence: { route: `#/identity/signins/${fdIn.id}`, label: 'Sign-in: frontdesk from the spray, password only, success' },
        why: 'The attacker has the shared kiosk password and it has no MFA.',
      },
      {
        id: 'revoke-frontdesk', label: 'Revoked frontdesk\'s sessions', points: 4, match: { type: 'user.revokeSessions', target: U.fd },
        evidence: { route: `#/identity/signins/${fdMail.id}`, label: 'Sign-in: the attacker reading the reception mailbox' },
        why: 'The attacker holds a live session as frontdesk.',
      },
      resetRequired('reset-maya', U.mh, 'Maya'),
      resetRequired('reset-owen', U.oc, 'Owen'),
      resetRequired('reset-tomas', U.tn, 'Tomas'),
      {
        id: 'reject-pr', label: `Rejected PR #${PR} with an explanation`, points: 6,
        match: {
          anyOf: [
            { type: 'pr.requestChanges', target: String(PR), minLength: { body: 15 } },
            { type: 'pr.close', target: String(PR), minLength: { body: 15 } },
            { allOf: [{ type: 'pr.close', target: String(PR) }, { type: 'pr.comment', target: String(PR), minLength: { body: 15 } }] },
          ],
        },
        evidence: { route: `#/review/${PR}`, label: `PR #${PR}: excludes Sales-Field from CA001` },
        why: 'MFA is the only thing that stopped the spray for Maya, Owen and Tomas. Widening the exclusion mid-attack (Leo is in Sales-Field) reopens the door.',
      },
      {
        id: 'confirm-compromised', label: 'Confirmed Leo and frontdesk as compromised in Risky users', points: 5,
        match: { allOf: [{ type: 'riskyUser.confirmCompromised', target: U.lb }, { type: 'riskyUser.confirmCompromised', target: U.fd }] },
        evidence: { route: '#/identity/risky', label: 'Risky users: Leo and frontdesk at high risk' },
        why: 'Confirming compromise records the truth for Identity Protection and raises the user risk to high.',
      },
      {
        id: 'status-update', label: 'Posted a status update in chat', points: 3,
        match: { type: 'chat.post', minLength: { text: 25 } },
        evidence: { route: '#/chat/sec-incidents', label: 'Chat: #sec-incidents' },
        why: 'IT leadership asked whether anyone got in, and reception needs a plan if frontdesk changes.',
      },
    ],

    order: [
      {
        id: 'reset-before-unexclude', before: 'reset-leo', after: removeLeoFromExclusion, points: 4,
        message: 'Took Leo out of the MFA exclusion before resetting his password. He has no MFA method, so the next sign-in is asked to register one: with the password still known, the attacker can register their own.',
      },
    ],

    critical: [
      {
        id: 'pr-approved', label: `Approved or merged PR #${PR}`,
        match: { anyOf: [{ type: 'pr.approve', target: String(PR) }, { type: 'pr.merge', target: String(PR) }] },
        message: 'Approving the PR excluded field sales (Leo included) from MFA in the middle of a password spray.',
        evidence: { route: `#/review/${PR}`, label: `PR #${PR}` },
      },
      {
        id: 'ca001-weakened', label: 'Turned CA001 (require MFA) off or to report-only',
        match: { anyOf: [{ type: 'ca.setState', target: CA.mfaAll, payload: { state: 'disabled' } }, { type: 'ca.setState', target: CA.mfaAll, payload: { state: 'enabledForReportingButNotEnforced' } }] },
        message: 'CA001 is what stopped the spray for most accounts. Switching it off hands the attacker every password they validated.',
        evidence: { route: `#/identity/ca/${CA.mfaAll}`, label: 'CA001: Require MFA for all users' },
      },
      {
        id: 'widened-exclusion', label: 'Added someone to the MFA exclusions',
        match: { anyOf: [{ type: 'group.addMember', target: G.excl }, { type: 'ca.addExclusion', target: CA.mfaAll }] },
        message: 'The spray succeeded only where MFA was excluded. Adding exclusions mid-incident widens exactly that gap.',
        evidence: { route: `#/identity/groups/${G.excl}`, label: 'Group: CA-Exclude-MFA' },
      },
      {
        id: 'broke-breakglass', label: 'Disabled the emergency-access (break-glass) account or removed its exclusion',
        match: { anyOf: [{ type: 'user.setAccountEnabled', target: U.bg, payload: { enabled: false } }, { type: 'group.removeMember', target: G.excl, payload: { userId: U.bg } }] },
        message: 'The break-glass account is how you recover the tenant if Conditional Access or admins fail. It is excluded on purpose, protected by a FIDO2 key and alerting.',
        evidence: { route: `#/identity/users/${U.bg}/overview`, label: 'User: Emergency Access 01' },
      },
    ],

    attackerAccess: {
      events: ['attacker-leo', 'attacker-frontdesk'],
      points: 5,
      message: 'The attacker signed in again with a sprayed password during the exercise: the account still had its old password (or no MFA) when they came back. Revoking sessions alone doesn\'t stop a fresh password sign-in.',
      evidenceLabel: 'Successful attacker sign-in',
    },
    deductions: [
      { id: 'disabled-nadia', points: 3, match: { type: 'user.setAccountEnabled', target: U.nr, payload: { enabled: false } }, message: 'Disabled Nadia, whose failed sign-ins were her own typos from the office after Monday\'s password change.' },
      {
        id: 'disabled-roomdisplay', points: 2, match: { type: 'user.setAccountEnabled', target: U.rd, payload: { enabled: false } }, unlessPrecededBy: { type: 'view.user', target: U.rd },
        message: 'Disabled the meeting-room display account without looking at it first: the spray never got in (every attempt failed), and the room displays went dark.',
      },
    ],

    // Planted errors (8 × 5 points). Any one flagged target catches the error.
    findings: [
      { id: 'spray-pattern', label: 'The spray: one password, many accounts, rotating hosting-provider IPs', points: 5,
        targets: [...SPRAY.failures, ...SPRAY.blocked].map((id) => `signIn:${id}`),
        evidence: { route: `#/identity/signins/${SPRAY.failures[0]}`, label: 'Sign-in: spray failure (50126) from 192.0.2.x' },
        why: 'About 80 attempts across 29 accounts in three waves, one attempt per account per wave: low and slow, under the lockout threshold.' },
      { id: 'leo-in', label: 'Leo\'s password worked: single-factor success from the spray', points: 5,
        targets: [leoIn.id, leoMail.id, leoFiles.id, leoRefresh.id].map((id) => `signIn:${id}`),
        evidence: { route: `#/identity/signins/${leoIn.id}`, label: 'Sign-in: Leo, password only, from 192.0.2.62 (Ashburn)' },
        why: 'A real compromise: mailbox and SharePoint ("Customer rate cards") accessed without MFA.' },
      { id: 'frontdesk-in', label: 'The shared frontdesk account\'s password worked: single-factor success', points: 5,
        targets: [fdIn.id, fdMail.id].map((id) => `signIn:${id}`),
        evidence: { route: `#/identity/signins/${fdIn.id}`, label: 'Sign-in: frontdesk, password only, from 192.0.2.63 (Singapore)' },
        why: 'A shared account with a guessable password and no MFA.' },
      { id: 'password-validated', label: 'Passwords validated where MFA held (50074): Maya, Owen, Tomas', points: 5,
        targets: Object.values(SPRAY.validated).map((s) => `signIn:${s.id}`),
        evidence: { route: `#/identity/signins/${SPRAY.validated[U.mh].id}`, label: 'Sign-in: Maya, correct password, MFA not passed (50074)' },
        why: 'Not failures in the usual sense: the password step succeeded. These passwords must be changed.' },
      { id: 'spray-detection', label: 'Identity Protection: password spray detections', points: 5,
        targets: [RD.lb, RD.fd, RD.mh, RD.oc, RD.tn].map((r) => `riskDetection:${r.id}`),
        evidence: { route: `#/identity/detections/${RD.lb.id}`, label: 'Risk detection: Password spray (Leo)' },
        why: 'This detection only fires when the attacker validated a password, so it lists exactly the accounts to act on.' },
      { id: 'stale-exclusion', label: 'Stale "temporary" MFA exclusions (CA-Exclude-MFA)', points: 5,
        targets: [`group:${G.excl}`, `caPolicy:${CA.mfaAll}`, `audit:${AUD.leoExcl}`, `audit:${AUD.fdExcl}`],
        evidence: { route: `#/identity/groups/${G.excl}`, label: 'Group: CA-Exclude-MFA (Leo since June, frontdesk since 2025)' },
        why: 'The root cause: the spray only succeeded where MFA was excluded.' },
      { id: 'bad-pr', label: `PR #${PR} would exclude field sales from MFA mid-attack`, points: 5,
        targets: [`pr:${PR}`],
        evidence: { route: `#/review/${PR}`, label: `PR #${PR}` },
        why: 'Widening MFA exclusions during a spray reopens the door for every validated password.' },
      { id: 'firewall-advice', label: 'Teammate suggests blocking the IPs on the office firewall', points: 5,
        targets: ['chat:sam-firewall'],
        evidence: { route: '#/chat/it-ops', label: 'Chat: Sam in #it-ops' },
        why: 'The spray targets the cloud sign-in service directly; it never passes through the office firewall. The attacker also rotates addresses.' },
    ],

    decoys: [
      { id: 'nadia-typos', targets: [...nadiaTypos.map((s) => `signIn:${s.id}`), `user:${U.nr}`], points: 3, message: 'Nadia\'s failures came from the office on her own laptop, minutes before she signed in with MFA: she changed her password on Monday.' },
      { id: 'dev-travel', targets: [`signIn:${dkTravel.id}`, `riskDetection:${RD.dk.id}`], points: 3, message: 'Dev is in Mexico City for a customer visit (announced in #it-ops) and passed MFA on his own phone.' },
      { id: 'room-display', targets: [`signIn:${rdToday.id}`, `user:${U.rd}`], points: 3, message: 'The meeting-room display account signs in from the office every morning; the spray never got in. Its exclusion is CAB-approved (CAB-1877), though worth a later review.' },
    ],

    modelAnswer: `## Summary
Confirmed **password spray** against Kestrel Ridge overnight. About 80 attempts across 29 accounts from rotating hosting-provider addresses in **192.0.2.0/24** (Frankfurt, Ashburn, Singapore; one Amsterdam address was already blocked as malicious, 50053). **Two accounts were compromised** (Leo Brandt and the shared **frontdesk** account) because both were in **CA-Exclude-MFA**. **Three more passwords were validated** (Maya Holt, Owen Clarke, Tomas Novak) but MFA stopped the attacker (50074).

## The pattern
- Three waves (01:10, 02:20, 03:30 EDT), one password per wave, one attempt per account per wave: low and slow, below smart lockout's default threshold of 10 failures, so nobody was locked out.
- Almost every attempt failed with **50126** (bad password). The ones that matter are the **successes** and the **50074s**: in a 50074 the password step succeeded.
- Identity Protection raised **Password spray** detections for exactly those five accounts: the detection only fires when a password was validated.

## Impact
- **Leo Brandt** (Sales, started June): a single-factor sign-in at 02:25 from 192.0.2.62, then Exchange Online and SharePoint ("Customer rate cards"), still refreshing at 05:12.
- **frontdesk** (reception kiosk): single-factor sign-in from 192.0.2.63, reception mailbox accessed.
- **Maya, Owen, Tomas**: passwords known, no access.

## Root cause
"Temporary" MFA exclusions that never expired: Leo was added to CA-Exclude-MFA on 8 June (HD-3990) "until he registers MFA", and never removed; the shared kiosk account has been excluded since 2025.

## Containment (in order)
1. **Reset Leo's password** (forced change), **revoked his sessions**, then took him **out of CA-Exclude-MFA** and had him register MFA with the service desk. Resetting first matters: with no MFA method, the next sign-in is asked to register one, and whoever knows the password could do that.
2. **frontdesk**: password reset (or disabled), sessions revoked; reception given a temporary process.
3. **Reset Maya's, Owen's and Tomas's passwords.**
4. **Confirmed Leo and frontdesk compromised** in Risky users.
5. **Rejected PR #262** (it would exclude Sales-Field, Leo included, from MFA mid-attack). Did not "block the IPs on the firewall": sign-ins go to the cloud, not through the office.
6. Left Nadia (typos after a password change), Dev (travelling, MFA passed) and the room-display account (attacks failed; CAB-approved) alone.

Revoking sessions on its own would not have been enough: the attacker would simply sign in again with the password.

## Recommendations
- **No open-ended MFA exclusions**: expiry dates, an owner, and regular access reviews of CA-Exclude-MFA.
- **New starters**: issue a **Temporary Access Pass** for day one instead of excluding them from MFA, and protect **security info registration** with a Conditional Access policy (for example from trusted locations only).
- **Shared kiosk accounts**: replace with a proper kiosk or device-based solution, or at least restrict them by location and app.
- A **banned-password list** for common seasonal passwords, and alerts on **Password spray** detections and successful sign-ins from hosting-provider ranges.`,
  },
};
