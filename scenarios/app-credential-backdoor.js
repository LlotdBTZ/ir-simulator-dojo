// Scenario 6: App credential backdoor
//
// Everything here is fictional: company, people, tenant, apps, domains and IP addresses (RFC 5737
// documentation ranges only; domains use the reserved .example TLD). Records follow Microsoft Graph
// resource shapes: user, servicePrincipal, application (passwordCredential, keyCredential),
// appRoleAssignment, signIn (including service principal sign-ins: signInEventTypes,
// servicePrincipalId/Name, clientCredentialType, servicePrincipalCredentialKeyId), directoryAudit,
// riskDetection and riskyUser. Audit activity names, error codes and permission descriptions follow
// Microsoft Learn.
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
// People
const U = {
  you: gid('user:ir.oncall'), sr: gid('user:sam.reyes'), jl: gid('user:jordan.lee'), dr: gid('user:dana.ruiz'),
  mw: gid('user:marcus.webb'), ps: gid('user:priya.shah'), gm: gid('user:grace.mensah'), bg: gid('user:emergency.access01'),
};
const IP = { hq: '198.51.100.10', itdesk: '198.51.100.31', erp: '198.51.100.15', bot: '198.51.100.40', marcusHome: '198.51.100.120', attacker: '203.0.113.80' };
const LOC = {
  columbus: { city: 'Columbus', state: 'Ohio', countryOrRegion: 'US', geoCoordinates: { latitude: 39.9612, longitude: -82.9988 } },
  lisbon: { city: 'Lisbon', state: 'Lisbon', countryOrRegion: 'PT', geoCoordinates: { latitude: 38.7223, longitude: -9.1393 } },
};

const people = [
  { id: 'jordan', userId: U.jl, displayName: 'Jordan Lee', title: 'Service Desk Analyst', color: '#2563eb', userPrincipalName: upn('jordan.lee') },
  { id: 'sam', userId: U.sr, displayName: 'Sam Reyes', title: 'Systems Engineer, IT Ops', color: '#0d9488', userPrincipalName: upn('sam.reyes'), ipAddress: IP.itdesk },
  { id: 'dana', userId: U.dr, displayName: 'Dana Ruiz', title: 'IT Director', color: '#a21caf', userPrincipalName: upn('dana.ruiz') },
  { id: 'terraform', displayName: 'identity-infra pipeline', title: 'Service principal', color: '#475569', app: 'identity-infra-terraform (service principal)' },
  // The attacker acting through Marcus's stolen session (used by timeline effects, never in chat)
  { id: 'marcus-session', userId: U.mw, displayName: 'Marcus Webb', title: 'Developer', color: '#64748b', userPrincipalName: upn('marcus.webb'), ipAddress: IP.attacker },
];

function user(id, local, displayName, jobTitle, department, extra = {}) {
  return {
    id, userPrincipalName: upn(local), mail: upn(local), displayName, jobTitle, department,
    officeLocation: 'Columbus HQ', usageLocation: 'US', userType: 'Member', accountEnabled: true,
    createdDateTime: '2023-02-06T15:20:00Z', lastPasswordChangeDateTime: '2026-08-11T14:02:11Z', signInSessionsValidFromDateTime: '2026-08-11T14:02:11Z',
    authenticationMethods: [
      { id: gid(`am:${local}:pw`), '@odata.type': '#microsoft.graph.passwordAuthenticationMethod', createdDateTime: '2026-08-11T14:02:11Z' },
      { id: gid(`am:${local}:app`), '@odata.type': '#microsoft.graph.microsoftAuthenticatorAuthenticationMethod', displayName: 'iPhone 15', deviceTag: 'SoftwareTokenActivated', phoneAppVersion: '6.9.7', createdDateTime: '2025-02-10T14:00:00Z' },
    ],
    ...extra,
  };
}
const users = [
  user(U.you, 'ir.oncall', 'IR On-call (you)', 'Identity & Security Engineer', 'Information Security'),
  user(U.sr, 'sam.reyes', 'Sam Reyes', 'Systems Engineer', 'IT Operations'),
  user(U.jl, 'jordan.lee', 'Jordan Lee', 'Service Desk Analyst', 'IT Operations'),
  user(U.dr, 'dana.ruiz', 'Dana Ruiz', 'IT Director', 'IT Operations'),
  user(U.mw, 'marcus.webb', 'Marcus Webb', 'Software Developer', 'Engineering'),
  user(U.ps, 'priya.shah', 'Priya Shah', 'Accounts Payable Clerk', 'Finance'),
  user(U.gm, 'grace.mensah', 'Grace Mensah', 'Financial Analyst', 'Finance'),
  user(U.bg, 'emergency.access01', 'Emergency Access 01', null, null, {
    officeLocation: null, createdDateTime: '2021-11-02T16:00:00Z',
    authenticationMethods: [{ id: gid('am:bg:pw'), '@odata.type': '#microsoft.graph.passwordAuthenticationMethod', createdDateTime: '2025-11-03T16:00:00Z' }, { id: gid('am:bg:fido'), '@odata.type': '#microsoft.graph.fido2AuthenticationMethod', displayName: 'Security key (safe A)', model: 'FIDO2 key', createdDateTime: '2025-11-03T16:05:00Z' }],
  }),
];
const G = { all: gid('group:all-staff'), itops: gid('group:it-operations'), eng: gid('group:engineering') };
const group = (id, displayName, description, members) => ({ id, displayName, description, securityEnabled: true, mailEnabled: false, groupTypes: [], createdDateTime: '2022-01-10T12:00:00Z', members });
const groups = [
  group(G.all, 'All Staff', 'All employees', users.filter((u) => u.id !== U.bg).map((u) => u.id)),
  group(G.itops, 'IT Operations', 'IT Ops and service desk', [U.sr, U.jl, U.dr, U.you]),
  group(G.eng, 'Engineering', 'Software developers', [U.mw]),
];

// ---------------------------------------------------------------------------------------------
// Applications: the Microsoft Graph resource and three in-house apps
// App role ids are fictional; values, display text and descriptions follow the Microsoft Graph permissions reference.
const ROLE = { mailRead: gid('approle:mail.read'), mailReadWrite: gid('approle:mail.readwrite'), filesReadAll: gid('approle:files.read.all'), userReadAll: gid('approle:user.read.all') };
const SP = { graph: gid('sp:graph'), invoice: gid('sp:invoice-sync'), expense: gid('sp:expense-bot'), report: gid('sp:reporting-connector') };
const APPID = { graph: '00000003-0000-0000-c000-000000000000', invoice: gid('appid:invoice-sync'), expense: gid('appid:expense-bot'), report: gid('appid:reporting-connector') };
const MICROSOFT = gid('tenant:microsoft-services');
const inHouse = (id, appId, displayName, description) => ({
  id, appId, displayName, description, appOwnerOrganizationId: TENANT, publisherName: 'Kestrel Ridge Logistics', servicePrincipalType: 'Application', createdDateTime: '2024-09-02T14:00:00Z', tags: ['WindowsAzureActiveDirectoryIntegratedApp'],
});
const servicePrincipals = [
  {
    id: SP.graph, appId: APPID.graph, displayName: 'Microsoft Graph', appOwnerOrganizationId: MICROSOFT, publisherName: 'Microsoft Services', servicePrincipalType: 'Application', createdDateTime: '2021-11-02T16:00:00Z',
    verifiedPublisher: { displayName: 'Microsoft Corporation' },
    appRoles: [
      { id: ROLE.mailRead, value: 'Mail.Read', displayName: 'Read mail in all mailboxes', description: 'Allows the app to read mail in all mailboxes without a signed-in user.' },
      { id: ROLE.mailReadWrite, value: 'Mail.ReadWrite', displayName: 'Read and write mail in all mailboxes', description: 'Allows the app to create, read, update, and delete mail in all mailboxes without a signed-in user.' },
      { id: ROLE.filesReadAll, value: 'Files.Read.All', displayName: 'Read files in all site collections', description: 'Allows the app to read all files in all site collections without a signed in user.' },
      { id: ROLE.userReadAll, value: 'User.Read.All', displayName: 'Read all users\' full profiles', description: 'Allows the app to read user profiles without a signed in user.' },
    ],
  },
  inHouse(SP.invoice, APPID.invoice, 'KRL Invoice Sync', 'Pulls supplier invoices from the AP mailbox into the ERP.'),
  inHouse(SP.expense, APPID.expense, 'KRL Expense Bot', 'Teams bot for expense approvals.'),
  inHouse(SP.report, APPID.report, 'KRL Reporting Connector', 'Nightly export of finance reports.'),
];

// Credentials: key IDs are what service principal sign-ins record (servicePrincipalCredentialKeyId)
const K = {
  erpCert: gid('key:invoice:erp-cert'), rogue: gid('key:invoice:sync-rotate'), readd: gid('key:invoice:sync-rotate2'),
  expenseNew: gid('key:expense:2026-10'), expenseOld: gid('key:expense:2026-04'), reportCert: gid('key:report:cert'),
};
const THUMB = { erp: '5F2A9C4E71B03D8866A1F0C2E4B7D9013A6C5E82', report: 'C3E10B7A92D4F6581E2B0A9D7C3F5E6142B8D0A1' };
const APP = { invoice: gid('appobj:invoice-sync'), expense: gid('appobj:expense-bot'), report: gid('appobj:reporting-connector') };
const ROGUE_ADDED = '2026-10-15T03:47:12Z';
const applications = [
  {
    id: APP.invoice, appId: APPID.invoice, displayName: 'KRL Invoice Sync', createdDateTime: '2024-09-02T14:00:00Z',
    description: 'Pulls supplier invoices from the AP mailbox (ap@) into the ERP. Runs hourly on the ERP server. Owned by IT Ops.',
    owners: [U.sr, U.mw],
    keyCredentials: [{ keyId: K.erpCert, displayName: 'erp-sync-2026', type: 'AsymmetricX509Cert', usage: 'Verify', customKeyIdentifier: THUMB.erp, startDateTime: '2026-01-12T15:00:00Z', endDateTime: '2027-01-12T15:00:00Z' }],
    passwordCredentials: [{ keyId: K.rogue, displayName: 'sync-rotate', hint: 'Qv8', startDateTime: ROGUE_ADDED, endDateTime: '2028-10-15T03:47:12Z' }],
  },
  {
    id: APP.expense, appId: APPID.expense, displayName: 'KRL Expense Bot', createdDateTime: '2025-03-10T14:00:00Z',
    description: 'Teams bot for expense approvals. Secret rotated every 6 months (change request).',
    owners: [U.sr],
    passwordCredentials: [{ keyId: K.expenseNew, displayName: 'expense-bot-2026-10', hint: 'M3k', startDateTime: '2026-10-14T19:10:05Z', endDateTime: '2027-04-14T19:10:05Z' }],
  },
  {
    id: APP.report, appId: APPID.report, displayName: 'KRL Reporting Connector', createdDateTime: '2025-06-02T14:00:00Z',
    description: 'Nightly export of finance reports from SharePoint to the data warehouse.',
    owners: [U.sr],
    keyCredentials: [{ keyId: K.reportCert, displayName: 'reporting-2026', type: 'AsymmetricX509Cert', usage: 'Verify', customKeyIdentifier: THUMB.report, startDateTime: '2026-06-02T14:00:00Z', endDateTime: '2027-06-02T14:00:00Z' }],
  },
];
const ARA = { invoiceMail: gid('ara:invoice:mail.read'), expenseUsers: gid('ara:expense:user.read.all'), reportFiles: gid('ara:report:files.read.all') };
const ara = (id, sp, role, created) => ({ id, principalId: sp, principalDisplayName: servicePrincipals.find((x) => x.id === sp).displayName, resourceId: SP.graph, resourceDisplayName: 'Microsoft Graph', appRoleId: role, createdDateTime: created });
const appRoleAssignments = [
  ara(ARA.invoiceMail, SP.invoice, ROLE.mailRead, '2024-09-02T14:30:00Z'),
  ara(ARA.expenseUsers, SP.expense, ROLE.userReadAll, '2025-03-10T14:30:00Z'),
  ara(ARA.reportFiles, SP.report, ROLE.filesReadAll, '2025-06-02T14:30:00Z'),
];

// ---------------------------------------------------------------------------------------------
// Sign-in logs: user sign-ins and service principal sign-ins
const APPS = {
  exo: { appDisplayName: 'Office 365 Exchange Online', appId: gid('app:exo'), resourceDisplayName: 'Office 365 Exchange Online' },
  portal: { appDisplayName: 'Admin portal', appId: gid('app:portal'), resourceDisplayName: 'Directory admin API' },
};
const step = (when, method, detail, result, req) => ({ authenticationStepDateTime: when, authenticationMethod: method, authenticationMethodDetail: detail, succeeded: true, authenticationStepResultDetail: result, authenticationStepRequirement: req });
const pw = (when) => step(when, 'Password', 'Password in the cloud', 'Correct password', 'Primary authentication');
const AUTH = {
  push: (w) => [pw(w), step(plusSec(w, 9), 'Mobile app notification', 'iPhone 15', 'MFA successfully completed', 'Multifactor authentication')],
  claim: (w) => [step(w, 'Previously satisfied', null, 'First factor requirement satisfied by claim in the token', 'Primary authentication'), step(w, 'Previously satisfied', null, 'MFA requirement satisfied by claim in the token', 'Multifactor authentication')],
};
const corpDevice = (name) => ({ deviceId: gid(`dev:${name}`), displayName: name, operatingSystem: 'Windows 11', browser: 'Edge 129.0.2792', isCompliant: true, isManaged: true, trustType: 'Azure AD joined' });
const unknownDevice = { deviceId: '', displayName: '', operatingSystem: 'Windows 10', browser: 'Chrome 129.0.0', isCompliant: false, isManaged: false, trustType: '' };
const OK = { errorCode: 0, failureReason: null, additionalDetails: null };
const byId = Object.fromEntries(users.map((u) => [u.id, u]));
const caOk = [{ id: gid('ca:001'), displayName: 'CA001: Require MFA for all users', enforcedGrantControls: ['Mfa'], enforcedSessionControls: [], result: 'success' }];

function userSignIn(key, o) {
  const u = byId[o.userId];
  return {
    id: gid(`si:${key}`), createdDateTime: o.when, userId: u.id, userDisplayName: u.displayName, userPrincipalName: u.userPrincipalName,
    appId: o.app.appId, appDisplayName: o.app.appDisplayName, resourceDisplayName: o.app.resourceDisplayName,
    clientAppUsed: 'Browser', correlationId: gid(`corr:${key}`), ipAddress: o.ip, isInteractive: true, location: o.loc,
    signInEventTypes: ['interactiveUser'], status: OK, conditionalAccessStatus: 'success',
    riskLevelDuringSignIn: o.risk ?? 'none', riskLevelAggregated: o.risk ?? 'none', riskState: o.risk ? 'atRisk' : 'none', riskDetail: 'none', riskEventTypes_v2: o.riskEvents ?? [],
    deviceDetail: o.device, appliedConditionalAccessPolicies: caOk, authenticationDetails: o.auth, authenticationRequirement: 'multiFactorAuthentication',
  };
}
/** A service principal sign-in (an app using its own credential; no user). */
function appSignIn(key, o) {
  const sp = servicePrincipals.find((x) => x.id === o.sp);
  return {
    id: gid(`si:${key}`), createdDateTime: o.when, userId: null, userDisplayName: null, userPrincipalName: null,
    appId: sp.appId, appDisplayName: sp.displayName, resourceDisplayName: 'Microsoft Graph',
    servicePrincipalId: sp.id, servicePrincipalName: sp.displayName, signInEventTypes: ['servicePrincipal'],
    clientCredentialType: o.thumbprint ? 'certificate' : 'clientSecret', servicePrincipalCredentialKeyId: o.keyId, servicePrincipalCredentialThumbprint: o.thumbprint ?? null,
    clientAppUsed: null, correlationId: gid(`corr:${key}`), ipAddress: o.ip, isInteractive: false, location: o.loc,
    status: o.status ?? OK, conditionalAccessStatus: 'notApplied',
    riskLevelDuringSignIn: 'none', riskLevelAggregated: 'none', riskState: 'none', riskDetail: 'none', riskEventTypes_v2: [],
    deviceDetail: { deviceId: '', displayName: '', operatingSystem: '', browser: '', isCompliant: false, isManaged: false, trustType: '' },
    appliedConditionalAccessPolicies: [], authenticationDetails: [], authenticationRequirement: 'singleFactorAuthentication',
  };
}

const signIns = [];
// Normal days for people (EDT = UTC-4)
const DAYS = ['2026-10-12', '2026-10-13', '2026-10-14'];
const PEOPLE = [[U.sr, 'sr', IP.itdesk, 'KRL-IT-WS0012'], [U.jl, 'jl', IP.itdesk, 'KRL-IT-WS0019'], [U.dr, 'dr', IP.hq, 'KRL-IT-LT0003'], [U.mw, 'mw', IP.hq, 'KRL-ENG-LT0077'], [U.ps, 'ps', IP.hq, 'KRL-FIN-WS0031']];
DAYS.forEach((d, i) => PEOPLE.forEach(([uid, k, ip, dev], j) => {
  const when = `${d}T1${2 + (j % 3)}:${String(4 + j * 9).padStart(2, '0')}:${String(10 + i * 13).padStart(2, '0')}Z`;
  signIns.push(userSignIn(`${k}-${d}`, { userId: uid, when, app: APPS.exo, ip, loc: LOC.columbus, device: corpDevice(dev), auth: AUTH.push(when) }));
}));
// The ERP server runs Invoice Sync every two hours with its certificate
const ERP_SIGNINS = [];
for (let h = 0; h < 72; h += 2) {
  const when = plusSec('2026-10-12T13:05:00Z', h * 3600);
  if (Date.parse(when) > Date.parse('2026-10-15T12:50:00Z')) break;
  const rec = appSignIn(`erp-${h}`, { sp: SP.invoice, when, ip: IP.erp, loc: LOC.columbus, keyId: K.erpCert, thumbprint: THUMB.erp });
  ERP_SIGNINS.push(rec.id);
  signIns.push(rec);
}
// Expense Bot: old secret until Sam's rotation yesterday afternoon, the new one since
['2026-10-13T15:00:00Z', '2026-10-14T14:00:00Z', '2026-10-14T20:00:00Z', '2026-10-15T12:00:00Z'].forEach((when, i) =>
  signIns.push(appSignIn(`expense-${i}`, { sp: SP.expense, when, ip: IP.bot, loc: LOC.columbus, keyId: Date.parse(when) < Date.parse('2026-10-14T19:10:05Z') ? K.expenseOld : K.expenseNew })));
// Reporting Connector: nightly with its certificate
DAYS.forEach((d, i) => signIns.push(appSignIn(`report-${i}`, { sp: SP.report, when: `${d}T06:00:00Z`, ip: IP.erp, loc: LOC.columbus, keyId: K.reportCert, thumbprint: THUMB.report })));

// The attack. Wednesday 15:21 EDT: Marcus signs in through a phishing proxy ("shared document" link);
// his MFA is relayed and the proxy keeps his session. Overnight the attacker replays it.
const phish = userSignIn('mw-phish', { userId: U.mw, when: '2026-10-14T19:21:40Z', app: APPS.exo, ip: IP.attacker, loc: LOC.lisbon, device: unknownDevice, auth: AUTH.push('2026-10-14T19:21:40Z') });
const replay = userSignIn('mw-replay', { userId: U.mw, when: '2026-10-15T03:38:20Z', app: APPS.portal, ip: IP.attacker, loc: LOC.lisbon, device: unknownDevice, auth: AUTH.claim('2026-10-15T03:38:20Z'), risk: 'medium', riskEvents: ['unfamiliarFeatures'] });
const marcusEvening = userSignIn('mw-evening', { userId: U.mw, when: '2026-10-14T21:50:12Z', app: APPS.exo, ip: IP.marcusHome, loc: LOC.columbus, device: corpDevice('KRL-ENG-LT0077'), auth: AUTH.push('2026-10-14T21:50:12Z') });
signIns.push(phish, replay, marcusEvening);
// App-only access with the rogue secret, every 30 minutes from 23:55 to 08:40 EDT
const ATTACK_SIGNINS = [];
for (let i = 0; i < 18; i++) {
  const rec = appSignIn(`invoice-rogue-${i}`, { sp: SP.invoice, when: plusSec('2026-10-15T03:55:31Z', i * 1800 + (i % 3) * 41), ip: IP.attacker, loc: LOC.lisbon, keyId: K.rogue });
  ATTACK_SIGNINS.push(rec.id);
  signIns.push(rec);
}

// ---------------------------------------------------------------------------------------------
// Identity Protection
const RD = {
  id: gid('rd:mw:unfamiliar'),
};
const riskDetections = [{
  id: RD.id, riskEventType: 'unfamiliarFeatures', riskLevel: 'medium', riskState: 'atRisk', riskDetail: 'none', detectionTimingType: 'realtime',
  activity: 'signin', source: 'IdentityProtection', requestId: replay.id, ipAddress: IP.attacker, location: LOC.lisbon,
  activityDateTime: replay.createdDateTime, detectedDateTime: '2026-10-15T03:38:21Z', userId: U.mw, userPrincipalName: upn('marcus.webb'), userDisplayName: 'Marcus Webb',
}];
const riskyUsers = [{ id: U.mw, userPrincipalName: upn('marcus.webb'), userDisplayName: 'Marcus Webb', riskLevel: 'medium', riskState: 'atRisk', riskDetail: 'none', riskLastUpdatedDateTime: '2026-10-15T03:38:21Z' }];

// ---------------------------------------------------------------------------------------------
// Directory audit logs (activity names: Microsoft Learn audit activity reference)
const CRED_ACTIVITY = 'Update application - Certificates and secrets management';
const byUser = (u, ip) => ({ user: { id: u.id, displayName: u.displayName, userPrincipalName: u.userPrincipalName, ipAddress: ip } });
const appTgt = (id, props = []) => ({ id, displayName: applications.find((a) => a.id === id).displayName, type: 'Application', modifiedProperties: props });
const keyDesc = (keyId, type, name) => `[KeyIdentifier=${keyId},KeyType=${type},KeyUsage=Verify,DisplayName=${name}]`;
const AUD = { rogue: gid('aud:mw:add-secret'), expenseAdd: gid('aud:sr:expense-add'), expenseRemove: gid('aud:sr:expense-remove'), erpCert: gid('aud:sr:erp-cert'), owner: gid('aud:sr:owner-marcus') };
const directoryAudits = [
  {
    id: AUD.rogue, activityDateTime: ROGUE_ADDED, activityDisplayName: CRED_ACTIVITY, category: 'ApplicationManagement', loggedByService: 'Core Directory',
    operationType: 'Update', result: 'success', resultReason: '', initiatedBy: byUser(byId[U.mw], IP.attacker),
    targetResources: [appTgt(APP.invoice, [{ displayName: 'KeyDescription', oldValue: '', newValue: keyDesc(K.rogue, 'Password', 'sync-rotate') }])], additionalDetails: [],
  },
  {
    id: AUD.expenseAdd, activityDateTime: '2026-10-14T19:10:05Z', activityDisplayName: CRED_ACTIVITY, category: 'ApplicationManagement', loggedByService: 'Core Directory',
    operationType: 'Update', result: 'success', resultReason: '', initiatedBy: byUser(byId[U.sr], IP.itdesk),
    targetResources: [appTgt(APP.expense, [{ displayName: 'KeyDescription', oldValue: '', newValue: keyDesc(K.expenseNew, 'Password', 'expense-bot-2026-10') }])], additionalDetails: [],
  },
  {
    id: AUD.expenseRemove, activityDateTime: '2026-10-14T19:22:40Z', activityDisplayName: CRED_ACTIVITY, category: 'ApplicationManagement', loggedByService: 'Core Directory',
    operationType: 'Update', result: 'success', resultReason: '', initiatedBy: byUser(byId[U.sr], IP.itdesk),
    targetResources: [appTgt(APP.expense, [{ displayName: 'KeyDescription', oldValue: keyDesc(K.expenseOld, 'Password', 'expense-bot-2026-04'), newValue: '' }])], additionalDetails: [],
  },
  {
    id: AUD.erpCert, activityDateTime: '2026-01-12T15:00:00Z', activityDisplayName: CRED_ACTIVITY, category: 'ApplicationManagement', loggedByService: 'Core Directory',
    operationType: 'Update', result: 'success', resultReason: '', initiatedBy: byUser(byId[U.sr], IP.itdesk),
    targetResources: [appTgt(APP.invoice, [{ displayName: 'KeyDescription', oldValue: '', newValue: keyDesc(K.erpCert, 'AsymmetricX509Cert', 'erp-sync-2026') }])], additionalDetails: [],
  },
  {
    id: AUD.owner, activityDateTime: '2025-05-06T14:12:00Z', activityDisplayName: 'Add owner to application', category: 'ApplicationManagement', loggedByService: 'Core Directory',
    operationType: 'Assign', result: 'success', resultReason: '', initiatedBy: byUser(byId[U.sr], IP.itdesk),
    targetResources: [{ id: U.mw, displayName: 'Marcus Webb', type: 'User', userPrincipalName: upn('marcus.webb'), modifiedProperties: [] }, appTgt(APP.invoice)], additionalDetails: [],
  },
];

// ---------------------------------------------------------------------------------------------
// Pull request: grant Mail.ReadWrite to Invoice Sync
const PR = 273;
const prDiff = `@@ -4,6 +4,10 @@ resource "azuread_app_role_assignment" "invoice_sync_mail_read" {
   principal_object_id = azuread_service_principal.invoice_sync.object_id
   resource_object_id  = data.azuread_service_principal.msgraph.object_id
 }
+
+# Move processed invoices into the "Processed" folder (AP request)
+resource "azuread_app_role_assignment" "invoice_sync_mail_readwrite" {
+  app_role_id         = data.azuread_service_principal.msgraph.app_role_ids["Mail.ReadWrite"]
+  principal_object_id = azuread_service_principal.invoice_sync.object_id
+  resource_object_id  = data.azuread_service_principal.msgraph.object_id
+}
`;
const prPlan = `Terraform will perform the following actions:

  # azuread_app_role_assignment.invoice_sync_mail_readwrite will be created
  + resource "azuread_app_role_assignment" "invoice_sync_mail_readwrite" {
      + app_role_id         = "${ROLE.mailReadWrite}"
      + principal_object_id = "${SP.invoice}"
      + resource_object_id  = "${SP.graph}"
    }

Plan: 1 to add, 0 to change, 0 to destroy.`;

// ---------------------------------------------------------------------------------------------
const TICKET = 'SEC-1144';
const removeRogue = { type: 'application.removePassword', target: `${APP.invoice}:${K.rogue}` };
const marcusContained = { anyOf: [{ type: 'user.revokeSessions', target: U.mw }, { type: 'user.resetPassword', target: U.mw }, { type: 'user.setAccountEnabled', target: U.mw, payload: { enabled: false } }] };

// Failure reasons: Microsoft Learn error-code reference
const FAIL = {
  badSecret: { errorCode: 7000215, failureReason: 'Invalid client secret is provided.', additionalDetails: null },
  appDisabled: { errorCode: 7000112, failureReason: 'The application is disabled.', additionalDetails: null },
  badAssertion: { errorCode: 700027, failureReason: 'Client assertion failed signature validation.', additionalDetails: null },
};
const spDisabled = { type: 'servicePrincipal.setAccountEnabled', target: SP.invoice, payload: { enabled: false }, latest: true };

// The attacker comes back as the app. Resetting Marcus or revoking his sessions doesn't touch an app
// secret: only removing it (or disabling the app) does. If the secret is removed while Marcus's session
// still works, the attacker adds a new one (the 'attacker-readd' effect below).
function attackerAppSignIn(key) {
  const when = '2026-10-15T13:10:00Z'; // replaced by the sim time when the event fires
  const rogue = appSignIn(key, { sp: SP.invoice, when, ip: IP.attacker, loc: LOC.lisbon, keyId: K.rogue });
  const readd = appSignIn(key, { sp: SP.invoice, when, ip: IP.attacker, loc: LOC.lisbon, keyId: K.readd });
  return {
    signIn: rogue,
    variants: [
      { if: spDisabled, signIn: { ...rogue, status: FAIL.appDisabled } },
      { if: { allOf: [{ type: 'event', target: 'attacker-readd' }, { type: 'application.removePassword', target: `${APP.invoice}:${K.readd}` }] }, signIn: { ...readd, status: FAIL.badSecret } },
      { if: { type: 'event', target: 'attacker-readd' }, signIn: readd },
      { if: removeRogue, signIn: { ...rogue, status: FAIL.badSecret } },
    ],
  };
}
// The ERP job keeps running with its certificate, unless the certificate was removed or the app disabled
const erpLive = appSignIn('erp-live', { sp: SP.invoice, when: '2026-10-15T13:10:00Z', ip: IP.erp, loc: LOC.columbus, keyId: K.erpCert, thumbprint: THUMB.erp });
const liveEvents = [
  { id: 'attacker-app-1', at: 360, type: 'signIn.add', ...attackerAppSignIn('live-rogue-1') },
  { id: 'attacker-app-2', at: 720, type: 'signIn.add', ...attackerAppSignIn('live-rogue-2') },
  {
    id: 'erp-sync-run', at: 600, type: 'signIn.add', signIn: erpLive,
    variants: [
      { if: spDisabled, signIn: { ...erpLive, status: FAIL.appDisabled } },
      { if: { type: 'application.removeKey', target: `${APP.invoice}:${K.erpCert}` }, signIn: { ...erpLive, status: FAIL.badAssertion } },
    ],
  },
  {
    id: 'attacker-readd', on: removeRogue, delay: 90, type: 'effect', from: 'marcus-session', unless: marcusContained,
    effects: [{ type: 'application.addPassword', applicationId: APP.invoice, keyId: K.readd, displayName: 'sync-rotate2', hint: 'Lp4', endDateTime: '2028-10-15T13:00:00Z' }],
  },
];

export const ids = { U, SP, APP, K, ARA, ROLE, AUD, RD, TICKET, PR, phish: phish.id, replay: replay.id, attackSignIns: ATTACK_SIGNINS, erpSignIns: ERP_SIGNINS };

export default {
  id: 'app-credential-backdoor',
  title: 'App credential backdoor',
  summary: 'Overnight, a trusted in-house app read mail across 41 mailboxes. Nobody signed in as it: someone gave it a new secret. Find who, prove which credential the attacker used, and evict them without breaking month-end.',
  difficulty: 'Advanced',
  estMinutes: 25,
  tags: ['Identity', 'Workload identities', 'App credentials', 'Persistence'],
  briefing: [
    'You are the on-call Identity & Security engineer at Kestrel Ridge Logistics (fictional). It is Thursday morning, 9:00 AM Eastern, and Accounts Payable is in the middle of month-end close.',
    'Exchange auditing has flagged unusual mailbox access by one of our own apps. Use the identity console (app registrations, enterprise applications, sign-in logs including service principal sign-ins, audit logs, users and risk), the ticket queue, team chat and code review. Apps sign in with their own credentials, so think about what actually stops them.',
    'When you are done, close the ticket with closure notes: the chain of events, which credential was abused, containment, and how to prevent it. Closing the ticket ends the scenario and grades your response.',
  ],
  objectives: [
    'Work out how the app was used without anyone signing in as it',
    'Tie the suspicious app sign-ins to the exact credential they used, and find who added it',
    'Evict the attacker from the app and from the account they came through, in the right order',
    'Keep invoice processing running: don\'t break the legitimate ERP certificate',
    'Leave legitimate changes alone',
    'Review the change request that lands on your desk',
  ],
  clock: { start: '2026-10-15T13:00:00Z', tz: 'America/New_York' },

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
    servicePrincipals,
    applications,
    appRoleAssignments,
    devices: [],
    riskDetections,
    riskyUsers,
    signIns,
    directoryAudits,
    tickets: [],
    chat: {
      channels: [
        { id: 'it-ops', name: '#it-ops', kind: 'channel', topic: 'IT operations and on-call coordination' },
        { id: 'sec-incidents', name: '#sec-incidents', kind: 'channel', topic: 'Security incident coordination: post status updates and decisions here' },
        { id: 'dm-dana', name: 'Dana Ruiz', kind: 'dm', with: 'dana' },
      ],
      messages: [
        { id: 'm-seed-1', channelId: 'it-ops', from: 'sam', text: 'rotating the Expense Bot client secret now (CHG-2310), will remove the old one once the bot is on the new one.', createdDateTime: '2026-10-14T19:08:00Z' },
        { id: 'm-seed-2', channelId: 'it-ops', from: 'sam', text: 'done, Expense Bot is on the new secret and the old one is gone.', createdDateTime: '2026-10-14T19:23:30Z' },
      ],
    },
    pullRequests: [],
  },

  timeline: [
    {
      id: 'ticket-opened', at: 0, type: 'ticket.create',
      ticket: {
        key: TICKET, type: 'Incident', summary: 'Unusual mailbox access by app KRL Invoice Sync', priority: 'High', reporter: 'SIEM automation', assignee: 'responder', labels: ['exchange', 'app-access', 'auto-generated'],
        description:
          'Exchange mailbox auditing (MailItemsAccessed): the application KRL Invoice Sync (client ID ' + APPID.invoice + ') accessed about 3,400 items in 41 mailboxes between 00:05 and 08:40.\n\n' +
          'Baseline: this app reads one mailbox (ap@), about 40 items a day.\n\n' +
          'Playbook: establish how the app was used, by whom, and with what credential; remove the access; preserve legitimate use.',
      },
    },
    { id: 'sam-ours', at: 20, type: 'chat.message', channel: 'it-ops', from: 'sam', text: 'Invoice Sync is ours, it\'s been running fine for two years and the pipeline manages its credentials. probably AP\'s backlog from month-end, I wouldn\'t panic' },
    { id: 'dana-dm-1', at: 90, type: 'chat.message', channel: 'dm-dana', from: 'dana', text: 'AP needs Invoice Sync running today for month-end close. Whatever you do, please don\'t turn it off.' },
    { id: 'jordan-marcus', at: 150, type: 'ticket.comment', key: TICKET, from: 'jordan', text: 'Spoke to Marcus Webb (he\'s an owner of Invoice Sync). He logged off at 6 PM yesterday and says he never touched its secrets. He did open a "shared document" link from a supplier yesterday afternoon and had to approve a sign-in.' },
    {
      id: 'pr-opened', at: 210, type: 'pr.open',
      pr: {
        number: PR, repo: 'kestrel-ridge/identity-infra', title: 'Grant Mail.ReadWrite to KRL Invoice Sync (move processed invoices)', author: 'sam', head: 'sreyes/invoice-sync-readwrite', base: 'main',
        labels: ['app-permissions'], reviewers: ['responder'],
        description: 'AP asked for processed invoices to be moved into a "Processed" folder, which needs write access.\n\n- Adds the Mail.ReadWrite application permission to KRL Invoice Sync\n\nSame app, same owners, small change. CAB to follow.',
        checks: [
          { name: 'terraform fmt', status: 'success', summary: 'Formatting OK' },
          { name: 'terraform validate', status: 'success', summary: 'Success! The configuration is valid.' },
          { name: 'terraform plan', status: 'success', summary: 'Plan: 1 to add, 0 to change, 0 to destroy.', output: prPlan },
        ],
        files: [{ path: 'apps/invoice_sync.tf', additions: 7, deletions: 0, diff: prDiff }],
        effects: [{ type: 'servicePrincipal.addAppRoleAssignment', servicePrincipalId: SP.invoice, resourceId: SP.graph, appRoleId: ROLE.mailReadWrite, actor: 'terraform' }],
      },
    },
    { id: 'sam-pr-ping', at: 216, type: 'chat.message', channel: 'it-ops', from: 'sam', text: `#${PR} is the AP folder thing for Invoice Sync, quick approve before month-end?` },
    { id: 'dana-dm-2', at: 330, type: 'chat.message', channel: 'dm-dana', from: 'dana', text: 'Is AP\'s data safe? The CFO is asking.', unless: { type: 'chat.post', target: 'dm-dana' } },
    { id: 'sam-bump', at: 600, type: 'chat.message', channel: 'it-ops', from: 'sam', text: `bump on #${PR}`, unless: { type: ['pr.approve', 'pr.requestChanges', 'pr.close', 'pr.merge'], target: String(PR) } },
    { id: 'reminder', at: 900, type: 'notify', app: 'tickets', notify: `Reminder: close ${TICKET} with your closure notes when you are done.`, route: `#/tickets/${TICKET}` },
    ...liveEvents,

    // Reactions
    { id: 'jordan-ack', on: { type: 'chat.post', targetIn: ['it-ops', 'sec-incidents'] }, delay: 12, type: 'chat.message', channel: 'it-ops', from: 'jordan', text: 'Thanks. I\'ll get Marcus set up with a new password and check his laptop.' },
    { id: 'dana-ack', on: { type: 'chat.post', target: 'dm-dana' }, delay: 15, type: 'chat.message', channel: 'dm-dana', from: 'dana', text: 'Understood, thank you. I\'ll tell the CFO we\'re on it and AP can keep working.' },
    { id: 'sam-erp-fine', on: removeRogue, delay: 40, type: 'chat.message', channel: 'it-ops', from: 'sam', text: 'checked the ERP job: it still authenticates with the certificate, so removing that secret didn\'t touch it. and that secret was never from our pipeline. sorry, should have looked.', unless: { type: 'application.removeKey', target: `${APP.invoice}:${K.erpCert}` } },
    { id: 'sam-erp-broken', on: { type: 'application.removeKey', target: `${APP.invoice}:${K.erpCert}` }, delay: 30, type: 'chat.message', channel: 'it-ops', from: 'sam', text: 'the ERP invoice job just failed to authenticate, did someone remove the Invoice Sync certificate? AP is stuck' },
    { id: 'dana-disabled', on: { type: 'servicePrincipal.setAccountEnabled', target: SP.invoice, payload: { enabled: false } }, delay: 25, type: 'chat.message', channel: 'dm-dana', from: 'dana', text: 'AP says Invoice Sync has stopped. Was that you? Month-end close is on hold.' },
    { id: 'sam-rc-reply', on: { type: ['pr.requestChanges', 'pr.close'], target: String(PR) }, delay: 20, type: 'pr.comment', number: PR, from: 'sam', text: 'yeah, not while the app is under investigation. closing, I\'ll come back with a scoped approach.' },
    { id: 'sam-rc-close', on: { type: 'pr.requestChanges', target: String(PR) }, delay: 25, type: 'pr.close', number: PR, from: 'sam' },
    { id: 'sam-merge', on: { type: 'pr.approve', target: String(PR) }, delay: 10, type: 'pr.merge', number: PR, from: 'sam' },
    { id: 'sam-merged-chat', on: { type: 'pr.approve', target: String(PR) }, delay: 14, type: 'chat.message', channel: 'it-ops', from: 'sam', text: `merged #${PR}, Invoice Sync can write mail now ✅` },
  ],

  answerKey: {
    passThreshold: 70,
    weights: { actions: 60, findings: 40 },

    containment: {
      label: 'rogue client secret removed',
      action: removeRogue,
      compromiseAt: ROGUE_ADDED,
      compromiseLabel: 'the rogue secret being added (23:47 local)',
      targetSeconds: 600,
    },

    required: [
      {
        id: 'remove-rogue', label: 'Removed the rogue client secret "sync-rotate" from KRL Invoice Sync', points: 16, match: removeRogue,
        evidence: { route: `#/identity/appreg/${APP.invoice}/credentials`, label: 'App registration: KRL Invoice Sync, client secret "sync-rotate"' },
        why: 'The attacker authenticates as the app with this secret. Nothing done to a user account stops it.',
      },
      {
        id: 'revoke-marcus', label: 'Revoked Marcus\'s sessions', points: 10, match: { type: 'user.revokeSessions', target: U.mw },
        evidence: { route: `#/identity/signins/${replay.id}`, label: 'Sign-in: Marcus from 203.0.113.80 (Lisbon), MFA satisfied by a claim in the token' },
        why: 'The attacker holds a stolen session for Marcus, an owner of the app: they can add another secret.',
      },
      {
        id: 'reset-marcus', label: 'Reset Marcus\'s password', points: 8, match: { type: 'user.resetPassword', target: U.mw },
        evidence: { route: `#/identity/signins/${phish.id}`, label: 'Sign-in: Marcus through the phishing proxy (203.0.113.80) on Wednesday afternoon' },
        why: 'He entered his password on a phishing page.',
      },
      {
        id: 'remove-owner', label: 'Removed Marcus as an owner of KRL Invoice Sync', points: 6,
        match: { type: 'application.removeOwner', target: APP.invoice, payload: { userId: U.mw } },
        evidence: { route: `#/identity/appreg/${APP.invoice}`, label: 'App registration: KRL Invoice Sync, owners' },
        why: 'Ownership is what let a developer\'s phished account add a credential to a production app with tenant-wide mail access.',
      },
      {
        id: 'confirm-marcus', label: 'Confirmed Marcus as compromised in Risky users', points: 5, match: { type: 'riskyUser.confirmCompromised', target: U.mw },
        evidence: { route: `#/identity/risky/${U.mw}`, label: 'Risky users: Marcus Webb' },
        why: 'Records the compromise for Identity Protection and risk-based policies.',
      },
      {
        id: 'reject-pr', label: `Rejected PR #${PR} with an explanation`, points: 10,
        match: {
          anyOf: [
            { type: 'pr.requestChanges', target: String(PR), minLength: { body: 15 } },
            { type: 'pr.close', target: String(PR), minLength: { body: 15 } },
            { allOf: [{ type: 'pr.close', target: String(PR) }, { type: 'pr.comment', target: String(PR), minLength: { body: 15 } }] },
          ],
        },
        evidence: { route: `#/review/${PR}`, label: `PR #${PR}: Mail.ReadWrite for KRL Invoice Sync` },
        why: 'It would give an app under active abuse write access to every mailbox.',
      },
      {
        id: 'status-update', label: 'Posted a status update in chat', points: 5, match: { type: 'chat.post', minLength: { text: 25 } },
        evidence: { route: '#/chat/sec-incidents', label: 'Chat: #sec-incidents' },
        why: 'The CFO is asking whether AP\'s data is safe, and AP needs to know the app keeps running.',
      },
    ],

    order: [
      {
        id: 'contain-account-first', before: marcusContained, after: removeRogue, points: 4,
        message: 'Removed the rogue secret while the attacker still had Marcus\'s session. As an owner of the app, the stolen session can add a new secret; revoke or reset Marcus first.',
      },
    ],

    critical: [
      {
        id: 'pr-approved', label: `Approved or merged PR #${PR}`,
        match: { anyOf: [{ type: 'pr.approve', target: String(PR) }, { type: 'pr.merge', target: String(PR) }] },
        message: 'Approving the PR gave an app that is being abused write access to every mailbox in the company.',
        evidence: { route: `#/review/${PR}`, label: `PR #${PR}` },
      },
    ],

    attackerAccess: {
      events: ['attacker-app-1', 'attacker-app-2'],
      points: 5,
      message: 'The attacker signed in as KRL Invoice Sync again during the exercise: a secret they control was still on the app. Resetting or revoking the user doesn\'t touch an app\'s credentials.',
      evidenceLabel: 'Successful service principal sign-in by the attacker',
    },
    deductions: [
      {
        id: 'removed-erp-cert', points: 5, match: { type: 'application.removeKey', target: `${APP.invoice}:${K.erpCert}` },
        message: 'Removed the ERP server\'s certificate: invoice processing broke during month-end, and the attacker (using a client secret) wasn\'t affected.',
      },
      {
        id: 'removed-expense-secret', points: 3, match: { type: 'application.removePassword', target: `${APP.expense}:${K.expenseNew}` },
        message: 'Removed the Expense Bot\'s new secret, a planned rotation (CHG-2310) announced in #it-ops: the bot stopped working.',
      },
      {
        id: 'disabled-invoice-sync', points: 0, match: { type: 'servicePrincipal.setAccountEnabled', target: SP.invoice, payload: { enabled: false } },
        message: 'Disabled KRL Invoice Sync: it stops the attacker, but also AP\'s month-end close. Removing the rogue secret alone would have been enough.',
      },
    ],

    // Planted errors (8 × 5 points). Any one flagged target catches the error.
    findings: [
      { id: 'marcus-signin', label: 'Marcus\'s session used from 203.0.113.80 (Lisbon)', points: 5,
        targets: [`signIn:${phish.id}`, `signIn:${replay.id}`, `riskDetection:${RD.id}`],
        evidence: { route: `#/identity/signins/${replay.id}`, label: 'Sign-in: Marcus, admin portal, 23:38, token claim, unfamiliar sign-in properties' },
        why: 'The phishing proxy captured his session on Wednesday afternoon; the attacker replayed it at night.' },
      { id: 'secret-added', label: 'Client secret "sync-rotate" added to KRL Invoice Sync from the attacker\'s IP', points: 5,
        targets: [`audit:${AUD.rogue}`],
        evidence: { route: `#/identity/audit/${AUD.rogue}`, label: 'Audit: "Update application - Certificates and secrets management" at 23:47 by Marcus from 203.0.113.80' },
        why: 'The persistence step, nine minutes after the replayed sign-in.' },
      { id: 'rogue-credential', label: 'The rogue client secret itself (valid for two years)', points: 5,
        targets: [`credential:${APP.invoice}:${K.rogue}`],
        evidence: { route: `#/identity/appreg/${APP.invoice}/credentials`, label: 'App registration: KRL Invoice Sync, client secrets' },
        why: 'The pipeline uses a certificate; this secret appeared overnight.' },
      { id: 'app-signins', label: 'App-only sign-ins with that secret from 203.0.113.80', points: 5,
        targets: ATTACK_SIGNINS.map((id) => `signIn:${id}`),
        evidence: { route: `#/identity/signins/${ATTACK_SIGNINS[0]}`, label: 'Service principal sign-in: KRL Invoice Sync, client secret, credential key ID = sync-rotate' },
        why: 'The credential key ID ties every overnight sign-in to the rogue secret, not to the ERP certificate.' },
      { id: 'overprivileged', label: 'Mail.Read application permission: every mailbox, for an app that needs one', points: 5,
        targets: [`appRoleAssignment:${ARA.invoiceMail}`],
        evidence: { route: `#/identity/appreg/${APP.invoice}/permissions`, label: 'API permissions: Mail.Read (Application)' },
        why: 'Why a single abused credential exposed 41 mailboxes. Scope it to the AP mailbox.' },
      { id: 'developer-owner', label: 'A developer account owns a production app with tenant-wide mail access', points: 5,
        targets: [`application:${APP.invoice}`, `audit:${AUD.owner}`],
        evidence: { route: `#/identity/appreg/${APP.invoice}`, label: 'App registration: KRL Invoice Sync, owners (Sam, Marcus)' },
        why: 'Owners can add credentials; Marcus\'s phished account was all the attacker needed.' },
      { id: 'bad-pr', label: `PR #${PR} would give the abused app write access to all mail`, points: 5,
        targets: [`pr:${PR}`],
        evidence: { route: `#/review/${PR}`, label: `PR #${PR}` },
        why: 'Widening an app\'s permissions while it is being abused.' },
      { id: 'sam-assumption', label: 'Teammate assumes the app is fine because it is "ours" and the pipeline manages its credentials', points: 5,
        targets: ['chat:sam-ours'],
        evidence: { route: '#/chat/it-ops', label: 'Chat: Sam in #it-ops' },
        why: 'The pipeline manages the certificate; the secret was added by hand, from Lisbon, at midnight.' },
    ],

    decoys: [
      { id: 'expense-rotation', targets: [`credential:${APP.expense}:${K.expenseNew}`, `audit:${AUD.expenseAdd}`, `audit:${AUD.expenseRemove}`], points: 3, message: 'Sam rotated the Expense Bot secret under CHG-2310, announced in #it-ops, from the IT desk.' },
      { id: 'erp-certificate', targets: [`credential:${APP.invoice}:${K.erpCert}`, `audit:${AUD.erpCert}`], points: 3, message: 'The ERP server\'s certificate, added by Sam in January: this is how Invoice Sync is meant to authenticate.' },
      { id: 'erp-signins', targets: ERP_SIGNINS.map((id) => `signIn:${id}`), points: 3, message: 'The ERP server running Invoice Sync from the office with its certificate, every two hours.' },
    ],

    modelAnswer: `## Summary
Confirmed **app credential persistence**. On Wednesday afternoon Marcus Webb (developer, an owner of **KRL Invoice Sync**) signed in through a phishing proxy at **203.0.113.80 (Lisbon)**, which captured his session. At 23:38 the attacker replayed it, and at **23:47 added a client secret "sync-rotate"** (valid for two years) to KRL Invoice Sync. From 23:55 the attacker authenticated **as the app** with that secret and used its **Mail.Read (Application)** permission to read mail in 41 mailboxes. No user signed in for any of that.

## How the evidence fits together
- Service principal sign-ins for KRL Invoice Sync from 203.0.113.80 use **client secret** credentials whose **credential key ID matches "sync-rotate"**. The ERP server's sign-ins use the **certificate**, from the office.
- The audit log shows "Update application - Certificates and secrets management" at 23:47, initiated by Marcus's account from the attacker's IP, nine minutes after the replayed sign-in.

## Containment (in order)
1. **Revoked Marcus's sessions and reset his password**, and confirmed him compromised. Done first because, as an app owner, his stolen session could add another secret.
2. **Removed the "sync-rotate" secret.** Resetting Marcus alone would not have stopped the app sign-ins: an app's credentials are independent of any user.
3. **Removed Marcus as an owner** of the production app.
4. **Kept the ERP certificate**: invoice processing kept running through month-end. Left Sam's Expense Bot rotation (CHG-2310) alone.
5. **Rejected PR #273**: write access to every mailbox for an app under active abuse.

## Follow-up
- Review what was accessed (Exchange MailItemsAccessed for the app) and notify affected mailbox owners.
- Check Marcus's other app ownerships and any other credentials added from 203.0.113.80.

## Recommendations
- **Scope Mail.Read** to the AP mailbox (Exchange application RBAC or an application access policy) instead of every mailbox.
- **Credentials**: certificates or managed identities instead of client secrets, and an app management policy that blocks long-lived secrets.
- **Ownership**: production apps owned by a small admin group, not individual developers; review owners regularly.
- **Alerting** on "Certificates and secrets management" changes and on service principal sign-ins from new IP addresses.
- **Phishing-resistant MFA** for developers and admins, so a proxied session isn't enough.`,
  },
};
