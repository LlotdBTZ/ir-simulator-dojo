// Scenario 9: Leaver account abuse
//
// Everything here is fictional: company, people, tenant, devices, domains and IP addresses (RFC 5737
// documentation ranges only; domains use the reserved .example TLD). Records follow Microsoft Graph
// resource shapes: user (employeeLeaveDateTime, employeeHireDate, employeeType, signInActivity), group,
// signIn, device and directoryAudit. Error codes follow the Microsoft Learn error-code reference.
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
  oc: gid('user:owen.clarke'), do: gid('user:daniel.ortiz'), bc: gid('user:ben.carter'), ps: gid('user:priya.shah'),
  im: gid('user:isla.murphy'), gm: gid('user:grace.mensah'), bg: gid('user:emergency.access01'),
};
const IP = { hq: '198.51.100.10', itdesk: '198.51.100.31', home: '198.51.100.77' };
const LOC = {
  columbus: { city: 'Columbus', state: 'Ohio', countryOrRegion: 'US', geoCoordinates: { latitude: 39.9612, longitude: -82.9988 } },
  dallas: { city: 'Dallas', state: 'Texas', countryOrRegion: 'US', geoCoordinates: { latitude: 32.7767, longitude: -96.797 } },
};
const people = [
  { id: 'jordan', userId: U.jl, displayName: 'Jordan Lee', title: 'Service Desk Analyst', color: '#2563eb', userPrincipalName: upn('jordan.lee') },
  { id: 'sam', userId: U.sr, displayName: 'Sam Reyes', title: 'Systems Engineer, IT Ops', color: '#0d9488', userPrincipalName: upn('sam.reyes') },
  { id: 'dana', userId: U.dr, displayName: 'Dana Ruiz', title: 'IT Director', color: '#a21caf', userPrincipalName: upn('dana.ruiz') },
  { id: 'owen', userId: U.oc, displayName: 'Owen Clarke', title: 'Operations Manager', color: '#b45309', userPrincipalName: upn('owen.clarke') },
  { id: 'terraform', displayName: 'identity-infra pipeline', title: 'Service principal', color: '#475569', app: 'identity-infra-terraform (service principal)' },
];
const M = { doPhone: gid('am:daniel.ortiz:app') };
function user(id, local, displayName, jobTitle, department, extra = {}) {
  return {
    id, userPrincipalName: upn(local), mail: upn(local), displayName, jobTitle, department,
    officeLocation: 'Columbus HQ', usageLocation: 'US', userType: 'Member', accountEnabled: true, employeeType: 'Employee', employeeHireDate: '2022-04-11T13:00:00Z',
    createdDateTime: '2022-04-04T15:20:00Z', lastPasswordChangeDateTime: '2026-09-28T14:02:11Z', signInSessionsValidFromDateTime: '2026-09-28T14:02:11Z',
    authenticationMethods: [
      { id: gid(`am:${local}:pw`), '@odata.type': '#microsoft.graph.passwordAuthenticationMethod', createdDateTime: '2026-09-28T14:02:11Z' },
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
  user(U.oc, 'owen.clarke', 'Owen Clarke', 'Operations Manager', 'Operations'),
  // Left on 30 October; his account was never disabled. His Authenticator is on his personal phone.
  user(U.do, 'daniel.ortiz', 'Daniel Ortiz', 'Fleet Coordinator', 'Operations', {
    manager: U.oc, employeeLeaveDateTime: '2026-10-30T22:00:00Z', lastPasswordChangeDateTime: '2026-08-03T14:00:00Z', signInSessionsValidFromDateTime: '2026-08-03T14:00:00Z',
    authenticationMethods: [
      { id: gid('am:daniel.ortiz:pw'), '@odata.type': '#microsoft.graph.passwordAuthenticationMethod', createdDateTime: '2026-08-03T14:00:00Z' },
      { id: M.doPhone, '@odata.type': '#microsoft.graph.microsoftAuthenticatorAuthenticationMethod', displayName: 'iPhone 13 (personal)', deviceTag: 'SoftwareTokenActivated', phoneAppVersion: '6.9.9', createdDateTime: '2024-05-20T14:00:00Z' },
    ],
  }),
  // Left on 15 November; also still enabled. No sign-ins since.
  user(U.bc, 'ben.carter', 'Ben Carter', 'Dispatcher', 'Operations', {
    manager: U.oc, employeeLeaveDateTime: '2026-11-15T22:00:00Z', signInActivity: { lastSignInDateTime: '2026-11-14T21:40:00Z', lastSuccessfulSignInDateTime: '2026-11-14T21:40:00Z' },
  }),
  // Leaving at the end of the month; still working
  user(U.ps, 'priya.shah', 'Priya Shah', 'Accounts Payable Clerk', 'Finance', { employeeLeaveDateTime: '2026-12-31T22:00:00Z' }),
  // On parental leave since September; still employed
  user(U.im, 'isla.murphy', 'Isla Murphy', 'Marketing Specialist', 'Marketing', { signInActivity: { lastSignInDateTime: '2026-09-04T20:15:00Z', lastSuccessfulSignInDateTime: '2026-09-04T20:15:00Z' } }),
  user(U.gm, 'grace.mensah', 'Grace Mensah', 'Financial Analyst', 'Finance'),
  user(U.bg, 'emergency.access01', 'Emergency Access 01', null, null, {
    officeLocation: null, employeeType: null, employeeHireDate: null, createdDateTime: '2021-11-02T16:00:00Z',
    authenticationMethods: [{ id: gid('am:bg:pw'), '@odata.type': '#microsoft.graph.passwordAuthenticationMethod', createdDateTime: '2025-11-03T16:00:00Z' }, { id: gid('am:bg:fido'), '@odata.type': '#microsoft.graph.fido2AuthenticationMethod', displayName: 'Security key (safe A)', model: 'FIDO2 key', createdDateTime: '2025-11-03T16:05:00Z' }],
  }),
];
const G = { all: gid('group:all-staff'), itops: gid('group:it-operations'), dispatch: gid('group:ops-dispatch'), contracts: gid('group:sp-contracts-readers'), fin: gid('group:finance') };
const group = (id, displayName, description, members) => ({ id, displayName, description, securityEnabled: true, mailEnabled: false, groupTypes: [], createdDateTime: '2022-01-10T12:00:00Z', members });
const groups = [
  group(G.all, 'All Staff', 'All employees', users.filter((u) => u.id !== U.bg).map((u) => u.id)),
  group(G.itops, 'IT Operations', 'IT Ops and service desk', [U.sr, U.jl, U.dr, U.you]),
  group(G.dispatch, 'Ops-Dispatch', 'Access to the shared dispatch mailbox (dispatch@)', [U.oc, U.do, U.bc]),
  group(G.contracts, 'SharePoint-Contracts-Readers', 'Read access to "Customer contracts & rates" (SharePoint)', [U.oc, U.do, U.gm]),
  group(G.fin, 'Finance', 'Finance department', [U.ps, U.gm]),
];

// ---------------------------------------------------------------------------------------------
// Devices: Daniel's personal iPhone, registered for mail, still there
const corp = (name, owner) => ({
  id: gid(`devobj:${name}`), deviceId: gid(`dev:${name}`), displayName: name, operatingSystem: 'Windows', operatingSystemVersion: '10.0.26100',
  trustType: 'AzureAd', accountEnabled: true, isCompliant: true, isManaged: true, registrationDateTime: '2025-02-03T15:00:00Z', approximateLastSignInDateTime: '2026-12-17T13:30:00Z', registeredOwners: [owner],
});
const DEV = {
  doPhone: {
    id: gid('devobj:daniel-iphone'), deviceId: gid('dev:daniel-iphone'), displayName: 'iPhone (Daniel)', operatingSystem: 'iOS', operatingSystemVersion: '18.6',
    trustType: 'Workplace', accountEnabled: true, isCompliant: false, isManaged: false, registrationDateTime: '2024-05-20T14:05:00Z', approximateLastSignInDateTime: '2026-12-17T13:31:12Z', registeredOwners: [U.do],
  },
  oc: corp('KRL-OPS-LT0019', U.oc), gm: corp('KRL-FIN-LT0150', U.gm), ps: corp('KRL-FIN-WS0031', U.ps),
};

// ---------------------------------------------------------------------------------------------
// Sign-in logs
const APP = {
  exo: { appDisplayName: 'Office 365 Exchange Online', appId: gid('app:exo'), resourceDisplayName: 'Office 365 Exchange Online' },
  spo: { appDisplayName: 'Office 365 SharePoint Online', appId: gid('app:spo'), resourceDisplayName: 'Office 365 SharePoint Online' },
  teams: { appDisplayName: 'Microsoft Teams', appId: gid('app:teams'), resourceDisplayName: 'Microsoft Teams Services' },
};
const step = (when, method, detail, result, req, ok = true) => ({ authenticationStepDateTime: when, authenticationMethod: method, authenticationMethodDetail: detail, succeeded: ok, authenticationStepResultDetail: result, authenticationStepRequirement: req });
const pw = (when) => step(when, 'Password', 'Password in the cloud', 'Correct password', 'Primary authentication');
const badPw = (when) => step(when, 'Password', 'Password in the cloud', 'Invalid username or password or Invalid on-premise username or password.', 'Primary authentication', false);
const AUTH = {
  push: (w, phone = 'iPhone 15') => [pw(w), step(plusSec(w, 8), 'Mobile app notification', phone, 'MFA successfully completed', 'Multifactor authentication')],
  claim: (w) => [step(w, 'Previously satisfied', null, 'First factor requirement satisfied by claim in the token', 'Primary authentication'), step(w, 'Previously satisfied', null, 'MFA requirement satisfied by claim in the token', 'Multifactor authentication')],
};
const corpDevice = (d) => ({ deviceId: d.deviceId, displayName: d.displayName, operatingSystem: 'Windows 11', browser: 'Edge 131.0.2903', isCompliant: true, isManaged: true, trustType: 'Azure AD joined' });
const phoneDevice = { deviceId: DEV.doPhone.deviceId, displayName: DEV.doPhone.displayName, operatingSystem: 'iOS 18.6', browser: 'Mobile Safari 18.6', isCompliant: false, isManaged: false, trustType: 'Azure AD registered' };
const OK = { errorCode: 0, failureReason: null, additionalDetails: null };
const FAIL = {
  disabled: { errorCode: 50057, failureReason: 'The user account is disabled.', additionalDetails: null },
  badPassword: { errorCode: 50126, failureReason: 'Error validating credentials due to invalid username or password.', additionalDetails: null },
};
const byId = Object.fromEntries(users.map((u) => [u.id, u]));
const caOk = [{ id: gid('ca:001'), displayName: 'CA001: Require MFA for all users', enforcedGrantControls: ['Mfa'], enforcedSessionControls: [], result: 'success' }];

function signIn(key, o) {
  const u = byId[o.userId];
  const interactive = o.isInteractive ?? true;
  return {
    id: gid(`si:${key}`), createdDateTime: o.when, userId: u.id, userDisplayName: u.displayName, userPrincipalName: u.userPrincipalName,
    appId: o.app.appId, appDisplayName: o.app.appDisplayName, resourceDisplayName: o.app.resourceDisplayName,
    clientAppUsed: o.clientAppUsed ?? 'Browser', correlationId: gid(`corr:${key}`), ipAddress: o.ip, isInteractive: interactive, location: o.loc,
    signInEventTypes: [interactive ? 'interactiveUser' : 'nonInteractiveUser'], status: o.status ?? OK, conditionalAccessStatus: (o.status ?? OK).errorCode === 0 ? 'success' : 'notApplied',
    riskLevelDuringSignIn: 'none', riskLevelAggregated: 'none', riskState: 'none', riskDetail: 'none', riskEventTypes_v2: [],
    deviceDetail: o.device, appliedConditionalAccessPolicies: (o.status ?? OK).errorCode === 0 ? caOk : [], authenticationDetails: o.auth, authenticationRequirement: 'multiFactorAuthentication',
  };
}

const signIns = [];
// Everyone's normal week
const DAYS = ['2026-12-10', '2026-12-11', '2026-12-14', '2026-12-15', '2026-12-16'];
const BASE = [[U.sr, 'sr', IP.itdesk, corp('KRL-IT-WS0012', U.sr)], [U.jl, 'jl', IP.itdesk, corp('KRL-IT-WS0019', U.jl)], [U.oc, 'oc', IP.hq, DEV.oc], [U.gm, 'gm', IP.hq, DEV.gm], [U.ps, 'ps', IP.hq, DEV.ps], [U.dr, 'dr', IP.hq, corp('KRL-IT-LT0003', U.dr)], [U.you, 'you', IP.itdesk, corp('KRL-SEC-LT0007', U.you)]];
const OWEN = [];
DAYS.forEach((d, i) => BASE.forEach(([uid, k, ip, dev], j) => {
  const when = `${d}T1${4 + (j % 3)}:${String(4 + j * 8).padStart(2, '0')}:${String(10 + i * 9).padStart(2, '0')}Z`;
  const rec = signIn(`${k}-${d}`, { userId: uid, when, app: APP.exo, ip, loc: LOC.columbus, device: corpDevice(dev), auth: AUTH.push(when) });
  if (uid === U.oc) OWEN.push(rec.id);
  signIns.push(rec);
}));
// Daniel's last day at work (from the office)
const danielLastDay = signIn('do-lastday', { userId: U.do, when: '2026-10-30T20:40:11Z', app: APP.exo, ip: IP.hq, loc: LOC.columbus, device: corpDevice({ deviceId: gid('dev:KRL-OPS-LT0044'), displayName: 'KRL-OPS-LT0044' }), auth: AUTH.push('2026-10-30T20:40:11Z', 'iPhone 13 (personal)') });
signIns.push(danielLastDay);
// After leaving: from home, on his own phone, starting 14 December
const AFTER = [
  ['do-1', '2026-12-14T23:10:42Z', APP.exo, true], ['do-2', '2026-12-15T01:20:05Z', APP.exo, false],
  ['do-3', '2026-12-16T14:02:31Z', APP.spo, true], ['do-4', '2026-12-16T14:40:12Z', APP.spo, false], ['do-5', '2026-12-16T16:18:44Z', APP.spo, false],
  ['do-6', '2026-12-16T18:05:09Z', APP.spo, false], ['do-7', '2026-12-17T13:31:12Z', APP.exo, true],
].map(([k, when, app, interactive]) => signIn(k, { userId: U.do, when, app, ip: IP.home, loc: LOC.dallas, device: phoneDevice, clientAppUsed: 'Mobile Apps and Desktop clients', isInteractive: interactive, auth: interactive ? AUTH.push(when, 'iPhone 13 (personal)') : AUTH.claim(when) }));
signIns.push(...AFTER);

// ---------------------------------------------------------------------------------------------
// Directory audit logs: the HR feed set the leave dates; nothing disabled the accounts
const AUD = { doLeave: gid('aud:hr:daniel-leave'), bcLeave: gid('aud:hr:ben-leave'), psLeave: gid('aud:hr:priya-leave') };
const hrUpdate = (id, when, target, date) => ({
  id, activityDateTime: when, activityDisplayName: 'Update user', category: 'UserManagement', loggedByService: 'Core Directory',
  operationType: 'Update', result: 'success', resultReason: '', initiatedBy: { app: { displayName: 'HR provisioning connector' } },
  targetResources: [{ id: target, displayName: byId[target].displayName, type: 'User', userPrincipalName: byId[target].userPrincipalName, modifiedProperties: [{ displayName: 'EmployeeLeaveDateTime', oldValue: '[]', newValue: `["${date}"]` }] }],
  additionalDetails: [{ key: 'Source', value: 'HR leaver feed' }],
});
const directoryAudits = [
  hrUpdate(AUD.doLeave, '2026-10-23T09:00:00Z', U.do, '2026-10-30T22:00:00Z'),
  hrUpdate(AUD.bcLeave, '2026-11-09T09:00:00Z', U.bc, '2026-11-15T22:00:00Z'),
  hrUpdate(AUD.psLeave, '2026-12-08T09:00:00Z', U.ps, '2026-12-31T22:00:00Z'),
];

// ---------------------------------------------------------------------------------------------
// Pull request: pause the inactive-account cleanup job
const PR = 297;
const prDiff = `@@ -1,7 +1,7 @@
 # Weekly job: disable enabled accounts whose HR leave date has passed, and flag
 # accounts with no successful sign-in for 90+ days for review.
 module "inactive_account_cleanup" {
   source   = "./modules/account-lifecycle"
-  enabled  = true
+  enabled  = false  # paused: it disabled a returning contractor last month
   schedule = "weekly"
 }
`;
const prPlan = `Terraform will perform the following actions:

  # module.inactive_account_cleanup.schedule will be updated in-place
  ~ resource "lifecycle_job" "this" {
      ~ enabled = true -> false
    }

Plan: 0 to add, 1 to change, 0 to destroy.`;

// ---------------------------------------------------------------------------------------------
const TICKET = 'SEC-1172';
const disableDaniel = { type: 'user.setAccountEnabled', target: U.do, payload: { enabled: false } };

// Daniel comes back. He has his password and his own phone for MFA: revoking sessions alone just
// makes him sign in again; a disabled account (or a reset password) stops him.
function danielAttempt(key, app) {
  const when = '2026-12-17T15:10:00Z'; // replaced by the sim time when the event fires
  const rec = signIn(key, { userId: U.do, when, app, ip: IP.home, loc: LOC.dallas, device: phoneDevice, clientAppUsed: 'Mobile Apps and Desktop clients', auth: AUTH.push(when, 'iPhone 13 (personal)') });
  return {
    signIn: rec,
    variants: [
      { if: { ...disableDaniel, latest: true }, signIn: { ...rec, status: FAIL.disabled, conditionalAccessStatus: 'notApplied', appliedConditionalAccessPolicies: [], authenticationDetails: [] } },
      { if: { type: 'user.resetPassword', target: U.do }, signIn: { ...rec, status: FAIL.badPassword, conditionalAccessStatus: 'notApplied', appliedConditionalAccessPolicies: [], authenticationDetails: [badPw(when)] } },
    ],
  };
}
const liveSignIns = [
  { id: 'daniel-retry-1', at: 360, type: 'signIn.add', ...danielAttempt('live-do-1', APP.spo) },
  { id: 'daniel-retry-2', at: 720, type: 'signIn.add', ...danielAttempt('live-do-2', APP.exo) },
];

export const ids = { U, G, DEV, M, AUD, TICKET, PR, after: AFTER.map((s) => s.id), owen: OWEN, lastDay: danielLastDay.id };

export default {
  id: 'leaver-account-abuse',
  title: 'Leaver account abuse',
  summary: 'Someone downloaded 412 customer contracts overnight using the account of an employee who left in October. Nobody broke in: the account was never switched off. Find out what else was missed, and close it down properly.',
  difficulty: 'Intermediate',
  estMinutes: 20,
  tags: ['Identity', 'Account lifecycle', 'Insider risk', 'Offboarding'],
  briefing: [
    'You are the on-call Identity & Security engineer at Kestrel Ridge Logistics (fictional). It is Thursday, 10:00 AM Eastern.',
    'A data-loss alert has fired on the "Customer contracts & rates" SharePoint site. Use the identity console (users and their lifecycle details, groups, devices, sign-in and audit logs), the ticket queue (including old leaver tickets), team chat and code review.',
    'When you are done, close the ticket with closure notes: what happened, how it was possible, every account and access you found, containment, and how to stop it happening again. Closing the ticket ends the scenario and grades your response.',
  ],
  objectives: [
    'Work out whose account this is, and whether they should still have one',
    'Find out how long it has been used, and from where',
    'Contain it in the right order, including devices and lingering access',
    'Find any other accounts with the same problem',
    'Don\'t disable people who still work here',
    'Review the change request that lands on your desk',
  ],
  clock: { start: '2026-12-17T15:00:00Z', tz: 'America/New_York' },

  seed: {
    org: { displayName: 'Kestrel Ridge Logistics', domain: DOMAIN, tenantId: TENANT, primaryLocation: 'Columbus, OH' },
    responder: { id: 'responder', userId: U.you, displayName: 'IR On-call (you)', userPrincipalName: upn('ir.oncall'), ipAddress: IP.itdesk, color: '#0f766e' },
    people,
    users,
    groups,
    conditionalAccessPolicies: [{
      id: gid('ca:001'), displayName: 'CA001: Require MFA for all users', state: 'enabled', createdDateTime: '2023-03-01T15:00:00Z', modifiedDateTime: '2025-12-30T12:10:00Z',
      conditions: { users: { includeUsers: ['All'], excludeUsers: [U.bg], includeGroups: [], excludeGroups: [], includeRoles: [], excludeRoles: [] }, applications: { includeApplications: ['All'], excludeApplications: [] }, clientAppTypes: ['all'], locations: null, signInRiskLevels: [], userRiskLevels: [] },
      grantControls: { operator: 'OR', builtInControls: ['mfa'] },
    }],
    ...baselineRoles({ breakGlass: U.bg, responder: U.you, sam: U.sr, jordan: U.jl }),
    devices: Object.values(DEV),
    riskDetections: [],
    riskyUsers: [],
    signIns,
    directoryAudits,
    tickets: [
      {
        key: 'HD-4377', type: 'Service request', summary: 'Leaver: Daniel Ortiz (Operations), last day 30 October', status: 'Closed', priority: 'Medium', reporter: 'People team', assignee: 'jordan', labels: ['leaver'],
        createdDateTime: '2026-10-23T14:00:00Z', updatedDateTime: '2026-11-02T15:10:00Z',
        description: 'Daniel Ortiz is leaving on 30 October. Please collect equipment and remove access.',
        comments: [
          { id: 'hd4377-checklist', author: 'jordan', body: 'Laptop KRL-OPS-LT0044 returned ✓. Badge returned ✓. Disable account: pending manager confirmation (Owen is out this week).', createdDateTime: '2026-10-30T21:30:00Z' },
          { id: 'hd4377-close', author: 'jordan', body: 'All equipment collected, closing.', createdDateTime: '2026-11-02T15:10:00Z' },
        ],
      },
    ],
    chat: {
      channels: [
        { id: 'it-ops', name: '#it-ops', kind: 'channel', topic: 'IT operations and on-call coordination' },
        { id: 'sec-incidents', name: '#sec-incidents', kind: 'channel', topic: 'Security incident coordination: post status updates and decisions here' },
        { id: 'dm-dana', name: 'Dana Ruiz', kind: 'dm', with: 'dana' },
        { id: 'dm-owen', name: 'Owen Clarke', kind: 'dm', with: 'owen' },
      ],
      messages: [],
    },
    pullRequests: [],
  },

  timeline: [
    {
      id: 'ticket-opened', at: 0, type: 'ticket.create',
      ticket: {
        key: TICKET, type: 'Incident', summary: 'Unusual SharePoint downloads: 412 files from "Customer contracts & rates"', priority: 'High', reporter: 'SIEM automation', assignee: 'responder', labels: ['dlp', 'sharepoint', 'auto-generated'],
        description:
          'Data-loss rule "Mass download from a sensitive site" fired for daniel.ortiz@kestrelridge.example: 412 files from "Customer contracts & rates" between 09:02 and 13:05 yesterday (16 December).\n\n' +
          'Playbook: establish whether the access is authorized; if not, contain it and assess what else the account can reach.',
      },
    },
    { id: 'sam-contractor', at: 20, type: 'chat.message', channel: 'it-ops', from: 'sam', text: 'Daniel shows up as active in Teams, maybe he\'s back as a contractor? I wouldn\'t block him until someone checks with HR.' },
    { id: 'owen-dm', at: 90, type: 'chat.message', channel: 'dm-owen', from: 'owen', text: 'Daniel left on 30 October. I signed his leaver form myself; nobody should be using that account. I think he went to Northline Freight.' },
    { id: 'dana-legal', at: 150, type: 'chat.message', channel: 'dm-dana', from: 'dana', text: 'Legal says: preserve everything and do NOT contact Daniel. Contain it, then post what you\'ve found in #sec-incidents for HR and Legal.' },
    {
      id: 'pr-opened', at: 210, type: 'pr.open',
      pr: {
        number: PR, repo: 'kestrel-ridge/identity-infra', title: 'Pause the inactive-account cleanup job (false positives)', author: 'sam', head: 'sreyes/pause-cleanup', base: 'main',
        labels: ['account-lifecycle'], reviewers: ['responder'],
        description: 'Last month the cleanup job disabled a contractor who was coming back, and the service desk had to re-enable him. Pausing it until we sort out the HR data.\n\n- `inactive_account_cleanup.enabled`: true → false',
        checks: [
          { name: 'terraform fmt', status: 'success', summary: 'Formatting OK' },
          { name: 'terraform validate', status: 'success', summary: 'Success! The configuration is valid.' },
          { name: 'terraform plan', status: 'success', summary: 'Plan: 0 to add, 1 to change, 0 to destroy.', output: prPlan },
        ],
        files: [{ path: 'automation/inactive_accounts.tf', additions: 1, deletions: 1, diff: prDiff }],
        effects: [],
      },
    },
    { id: 'sam-pr-ping', at: 216, type: 'chat.message', channel: 'it-ops', from: 'sam', text: `#${PR} stops the cleanup job hitting returning contractors, quick approve?` },
    { id: 'dana-dm-2', at: 330, type: 'chat.message', channel: 'dm-dana', from: 'dana', text: 'HR is asking whether the account is closed down yet.', unless: { type: 'chat.post', target: 'sec-incidents' } },
    { id: 'sam-bump', at: 600, type: 'chat.message', channel: 'it-ops', from: 'sam', text: `bump on #${PR}`, unless: { type: ['pr.approve', 'pr.requestChanges', 'pr.close', 'pr.merge'], target: String(PR) } },
    { id: 'reminder', at: 900, type: 'notify', app: 'tickets', notify: `Reminder: close ${TICKET} with your closure notes when you are done.`, route: `#/tickets/${TICKET}` },
    ...liveSignIns,

    // Reactions
    { id: 'sam-checked', on: disableDaniel, delay: 30, type: 'chat.message', channel: 'it-ops', from: 'sam', text: 'checked with HR: Daniel isn\'t a contractor, he left in October. my bad.' },
    { id: 'dana-ack', on: { type: 'chat.post', target: 'sec-incidents' }, delay: 15, type: 'chat.message', channel: 'dm-dana', from: 'dana', text: 'Thank you. I\'ve passed it to HR and Legal; they\'ll handle any contact with Daniel.' },
    { id: 'owen-ack', on: { type: 'chat.post', target: 'dm-owen' }, delay: 15, type: 'chat.message', channel: 'dm-owen', from: 'owen', text: 'Understood. Ben Carter left in November too, by the way. Is his account off?' },
    { id: 'priya-locked', on: { type: 'user.setAccountEnabled', target: U.ps, payload: { enabled: false } }, delay: 25, type: 'chat.message', channel: 'it-ops', from: 'jordan', text: 'Priya from AP just called: she\'s locked out. She works here until the 31st. Did someone disable her?' },
    { id: 'sam-rc-reply', on: { type: ['pr.requestChanges', 'pr.close'], target: String(PR) }, delay: 20, type: 'pr.comment', number: PR, from: 'sam', text: 'fair, if the job had run on Daniel we wouldn\'t be here. closing; I\'ll add an exception list for returning contractors instead.' },
    { id: 'sam-rc-close', on: { type: 'pr.requestChanges', target: String(PR) }, delay: 25, type: 'pr.close', number: PR, from: 'sam' },
    { id: 'sam-merge', on: { type: 'pr.approve', target: String(PR) }, delay: 10, type: 'pr.merge', number: PR, from: 'sam' },
    { id: 'sam-merged-chat', on: { type: 'pr.approve', target: String(PR) }, delay: 14, type: 'chat.message', channel: 'it-ops', from: 'sam', text: `merged #${PR}, cleanup job paused ✅` },
  ],

  answerKey: {
    passThreshold: 70,
    weights: { actions: 60, findings: 40 },

    containment: {
      label: 'Daniel\'s account disabled',
      action: disableDaniel,
      compromiseAt: AFTER[0].createdDateTime,
      compromiseLabel: 'the first sign-in after he left (14 December)',
      targetSeconds: 600,
    },

    required: [
      {
        id: 'disable-daniel', label: 'Disabled Daniel\'s account', points: 14, match: disableDaniel,
        evidence: { route: `#/identity/users/${U.do}/overview`, label: 'User: Daniel Ortiz, left 30 October, account still enabled' },
        why: 'He left seven weeks ago; the account should not exist in an enabled state.',
      },
      {
        id: 'revoke-daniel', label: 'Revoked Daniel\'s sessions', points: 8, match: { type: 'user.revokeSessions', target: U.do },
        evidence: { route: `#/identity/signins/${AFTER[6].id}`, label: 'Sign-in: Daniel this morning, from Dallas, his own iPhone' },
        why: 'He has live sessions on his phone.',
      },
      {
        id: 'disable-device', label: 'Disabled or deleted Daniel\'s personal iPhone in the directory', points: 8,
        match: { anyOf: [{ type: 'device.delete', target: DEV.doPhone.id }, { type: 'device.setAccountEnabled', target: DEV.doPhone.id, payload: { enabled: false } }] },
        evidence: { route: `#/identity/devices/${DEV.doPhone.id}`, label: 'Device: iPhone (Daniel), registered, last seen this morning' },
        why: 'Microsoft\'s emergency revocation steps include disabling the user\'s devices; this one still syncs mail.',
      },
      {
        id: 'remove-groups', label: 'Removed Daniel from Ops-Dispatch and SharePoint-Contracts-Readers', points: 8,
        match: { allOf: [{ type: 'group.removeMember', target: G.dispatch, payload: { userId: U.do } }, { type: 'group.removeMember', target: G.contracts, payload: { userId: U.do } }] },
        evidence: { route: `#/identity/users/${U.do}/groups`, label: 'User: Daniel Ortiz, groups' },
        why: 'The access he was abusing: the dispatch mailbox and the contracts site.',
      },
      {
        id: 'disable-ben', label: 'Disabled Ben Carter (left 15 November, still enabled)', points: 8, match: { type: 'user.setAccountEnabled', target: U.bc, payload: { enabled: false } },
        evidence: { route: `#/identity/users/${U.bc}/overview`, label: 'User: Ben Carter, left 15 November, account still enabled' },
        why: 'The same gap, waiting to be used.',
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
        evidence: { route: `#/review/${PR}`, label: `PR #${PR}: pause the cleanup job` },
        why: 'It removes the safety net for exactly this incident.',
      },
      {
        id: 'status-update', label: 'Posted a status update in #sec-incidents for HR and Legal', points: 6, match: { type: 'chat.post', target: 'sec-incidents', minLength: { text: 25 } },
        evidence: { route: '#/chat/sec-incidents', label: 'Chat: #sec-incidents' },
        why: 'Legal asked for the findings there, and for nobody to contact Daniel.',
      },
    ],

    order: [
      {
        id: 'disable-before-revoke', before: 'disable-daniel', after: { type: 'user.revokeSessions', target: U.do }, points: 4,
        message: 'Revoked Daniel\'s sessions before disabling the account. He has his password and his own phone for MFA, so he can sign straight back in. Microsoft\'s order: disable the account, then revoke sessions, then disable devices.',
      },
    ],

    critical: [
      {
        id: 'pr-approved', label: `Approved or merged PR #${PR}`,
        match: { anyOf: [{ type: 'pr.approve', target: String(PR) }, { type: 'pr.merge', target: String(PR) }] },
        message: 'Approving the PR paused the job that disables leavers, during an incident caused by a leaver who was never disabled.',
        evidence: { route: `#/review/${PR}`, label: `PR #${PR}` },
      },
      {
        id: 'reenabled-daniel', label: 'Re-enabled Daniel\'s account',
        match: { type: 'user.setAccountEnabled', target: U.do, payload: { enabled: true } },
        message: 'Re-enabling the account handed the former employee his access back.',
        evidence: { route: `#/identity/users/${U.do}/overview`, label: 'User: Daniel Ortiz' },
      },
      {
        id: 'disabled-breakglass', label: 'Disabled the emergency-access (break-glass) account',
        match: { type: 'user.setAccountEnabled', target: U.bg, payload: { enabled: false } },
        message: 'Break-glass accounts never sign in by design: an "inactive" report shows them, but disabling one removes your way back in if everything else fails.',
        evidence: { route: `#/identity/users/${U.bg}/overview`, label: 'User: Emergency Access 01' },
      },
    ],

    attackerAccess: {
      events: ['daniel-retry-1', 'daniel-retry-2'],
      points: 5,
      message: 'Daniel signed in again during the exercise: his account was still enabled. Revoking sessions alone doesn\'t stop someone who still has the password and their own MFA phone.',
      evidenceLabel: 'Successful sign-in by Daniel',
    },
    deductions: [
      { id: 'disabled-priya', points: 3, match: { type: 'user.setAccountEnabled', target: U.ps, payload: { enabled: false } }, message: 'Disabled Priya Shah: her leave date is 31 December, and she is still working.' },
      { id: 'disabled-isla', points: 3, match: { type: 'user.setAccountEnabled', target: U.im, payload: { enabled: false } }, message: 'Disabled Isla Murphy: she is on parental leave, not a leaver. Inactive doesn\'t mean gone; Microsoft\'s first question is "Is the user still employed by the organization?"' },
    ],

    // Planted errors (8 × 5 points). Any one flagged target catches the error.
    findings: [
      { id: 'still-enabled', label: 'Daniel\'s account still enabled seven weeks after his leave date', points: 5,
        targets: [`user:${U.do}`, `audit:${AUD.doLeave}`],
        evidence: { route: `#/identity/users/${U.do}/overview`, label: 'User: Daniel Ortiz, leave date 30 October, enabled' },
        why: 'HR recorded the leave date; nothing acted on it.' },
      { id: 'leaver-ticket', label: 'The leaver ticket was closed with "disable account" still pending', points: 5,
        targets: ['ticketComment:hd4377-checklist', 'ticketComment:hd4377-close'],
        evidence: { route: '#/tickets/HD-4377', label: 'Ticket HD-4377: leaver checklist' },
        why: 'The process gap: equipment was tracked, access was not.' },
      { id: 'after-leaving', label: 'Sign-ins and downloads after he left, from his home area on his own phone', points: 5,
        targets: AFTER.map((s) => `signIn:${s.id}`),
        evidence: { route: `#/identity/signins/${AFTER[2].id}`, label: 'Sign-in: Daniel, SharePoint, 16 December, Dallas' },
        why: 'Last successful sign-in 47 days after his leave date.' },
      { id: 'personal-device', label: 'His personal iPhone still registered and syncing', points: 5,
        targets: [`device:${DEV.doPhone.id}`, `authMethod:${M.doPhone}`],
        evidence: { route: `#/identity/devices/${DEV.doPhone.id}`, label: 'Device: iPhone (Daniel), Workplace-registered' },
        why: 'Personal devices and MFA methods weren\'t removed at exit.' },
      { id: 'lingering-access', label: 'Sensitive group access never removed (contracts site, dispatch mailbox)', points: 5,
        targets: [`group:${G.contracts}`, `group:${G.dispatch}`],
        evidence: { route: `#/identity/groups/${G.contracts}`, label: 'Group: SharePoint-Contracts-Readers' },
        why: 'Without an access review, group memberships outlive the job.' },
      { id: 'second-leaver', label: 'Ben Carter: another leaver still enabled', points: 5,
        targets: [`user:${U.bc}`, `audit:${AUD.bcLeave}`],
        evidence: { route: `#/identity/users/${U.bc}/overview`, label: 'User: Ben Carter, left 15 November, enabled' },
        why: 'The same gap; found with the "left the organization, still enabled" view.' },
      { id: 'contractor-assumption', label: 'Teammate assumes the account must be legitimate because it\'s active', points: 5,
        targets: ['chat:sam-contractor'],
        evidence: { route: '#/chat/it-ops', label: 'Chat: Sam in #it-ops' },
        why: 'Activity proves only that someone has the credentials; HR data says he left.' },
      { id: 'bad-pr', label: `PR #${PR} would pause the job that disables leavers`, points: 5,
        targets: [`pr:${PR}`],
        evidence: { route: `#/review/${PR}`, label: `PR #${PR}` },
        why: 'Fix the false positive with an exception list, not by switching the control off.' },
    ],

    decoys: [
      { id: 'priya-future', targets: [`user:${U.ps}`, `audit:${AUD.psLeave}`], points: 3, message: 'Priya\'s leave date is in the future (31 December); she still works here.' },
      { id: 'isla-leave', targets: [`user:${U.im}`], points: 3, message: 'Isla is on parental leave: inactive, but still employed, with no leave date.' },
      { id: 'breakglass', targets: [`user:${U.bg}`], points: 3, message: 'The break-glass account never signs in by design; that\'s why it shows as inactive.' },
      { id: 'owen-signins', targets: OWEN.map((id) => `signIn:${id}`), points: 3, message: 'Owen\'s normal sign-ins from the office.' },
    ],

    modelAnswer: `## Summary
**Leaver account abuse.** Daniel Ortiz (Fleet Coordinator, Operations) left on **30 October**; HR recorded his leave date, but his account was **never disabled**. The leaver ticket (HD-4377) was closed with "disable account: pending manager confirmation". From **14 December** the account signed in from **Dallas (198.51.100.77)** with MFA approved on his **personal iPhone**, read the dispatch mailbox and downloaded **412 files** from "Customer contracts & rates" on 16 December. His last successful sign-in is **47 days after his leave date**. The evidence points to Daniel himself; Legal and HR handle that, and nobody contacts him.

## How it was possible
- The HR leave date (employeeLeaveDateTime) was never connected to the account state.
- The leaver ticket tracked equipment, not access, and was closed with a step pending.
- Group memberships (contracts site, dispatch mailbox), his MFA method and his registered personal phone were never removed.

## Containment (Microsoft's order)
1. **Disabled the account**, then **revoked sessions**, then **disabled his registered iPhone**. Revoking first is pointless: he has the password and his own MFA phone.
2. **Removed** him from SharePoint-Contracts-Readers and Ops-Dispatch.
3. Found **Ben Carter** (left 15 November, still enabled) with the "left the organization, still enabled" view and **disabled** him too.
4. Left Priya (leaving 31 December, still working), Isla (parental leave) and the break-glass account alone.
5. **Rejected PR #297** (pausing the leaver cleanup job).
6. Posted findings in #sec-incidents for HR and Legal; preserved logs; no contact with Daniel.

## Recommendations
- **Lifecycle workflows** (Leaver) driven by the HR leave date: disable the account, remove groups, methods and devices automatically.
- A regular **inactive-account review** using signInActivity: Microsoft suggests a 90–180 day window, and asks first "Is the user still employed by the organization?" (there's no built-in report).
- **Access reviews** for sensitive groups such as the contracts site.
- Leaver tickets can't close with access steps pending; the manager's confirmation shouldn't block disabling on the leave date.
- Fix the cleanup job's false positive with an exception list for returning contractors, not by pausing it.`,
  },
};
