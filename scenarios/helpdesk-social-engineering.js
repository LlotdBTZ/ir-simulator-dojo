// Scenario 7: Help desk social engineering
//
// Everything here is fictional: company, people, tenant, devices, domains and IP addresses (RFC 5737
// documentation ranges only; domains use the reserved .example TLD). Records follow Microsoft Graph
// resource shapes: user (with authentication methods, including temporaryAccessPassAuthenticationMethod:
// startDateTime, lifetimeInMinutes, isUsableOnce), signIn, directoryAudit, riskDetection and riskyUser.
// Audit activity names ("Admin deleted security info", "Admin registered security info", "User
// registered security info", "Reset password (by admin)") and error codes follow Microsoft Learn.
// The sign-in method string "Temporary Access Pass" is Learn's display name for the method.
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
// People and their authentication methods (EST = UTC-5 on this date)
const U = {
  you: gid('user:ir.oncall'), sr: gid('user:sam.reyes'), jl: gid('user:jordan.lee'), dr: gid('user:dana.ruiz'),
  ev: gid('user:elena.vasquez'), rh: gid('user:richard.hale'), ps: gid('user:priya.shah'), np: gid('user:nina.patel'), bg: gid('user:emergency.access01'),
};
const IP = { hq: '198.51.100.10', itdesk: '198.51.100.31', attacker: '203.0.113.140' };
const LOC = {
  columbus: { city: 'Columbus', state: 'Ohio', countryOrRegion: 'US', geoCoordinates: { latitude: 39.9612, longitude: -82.9988 } },
  vilnius: { city: 'Vilnius', state: 'Vilnius County', countryOrRegion: 'LT', geoCoordinates: { latitude: 54.6872, longitude: 25.2797 } },
};
const people = [
  { id: 'jordan', userId: U.jl, displayName: 'Jordan Lee', title: 'Service Desk Analyst', color: '#2563eb', userPrincipalName: upn('jordan.lee') },
  { id: 'sam', userId: U.sr, displayName: 'Sam Reyes', title: 'Systems Engineer, IT Ops', color: '#0d9488', userPrincipalName: upn('sam.reyes') },
  { id: 'dana', userId: U.dr, displayName: 'Dana Ruiz', title: 'IT Director', color: '#a21caf', userPrincipalName: upn('dana.ruiz') },
  { id: 'priya', userId: U.ps, displayName: 'Priya Shah', title: 'Accounts Payable', color: '#c2410c', userPrincipalName: upn('priya.shah') },
  { id: 'terraform', displayName: 'identity-infra pipeline', title: 'Service principal', color: '#475569', app: 'identity-infra-terraform (service principal)' },
];

const M = {
  evTap: gid('am:elena:tap'), evPixel: gid('am:elena:pixel'), evPw: gid('am:elena:pw'),
  npTap: gid('am:nina:tap'), srPhone: gid('am:sam:iphone16'),
};
const pwMethod = (local, created, id = gid(`am:${local}:pw`)) => ({ id, '@odata.type': '#microsoft.graph.passwordAuthenticationMethod', createdDateTime: created });
const authApp = (id, phone, created, version = '6.9.8') => ({ id, '@odata.type': '#microsoft.graph.microsoftAuthenticatorAuthenticationMethod', displayName: phone, deviceTag: 'SoftwareTokenActivated', phoneAppVersion: version, createdDateTime: created });
const tap = (id, start, lifetimeInMinutes, isUsableOnce) => ({ id, '@odata.type': '#microsoft.graph.temporaryAccessPassAuthenticationMethod', createdDateTime: start, startDateTime: start, lifetimeInMinutes, isUsableOnce, isUsable: true, methodUsabilityReason: 'EnabledByPolicy' });

const ATTACK = { reset: '2026-11-09T13:12:05Z', tap: '2026-11-09T13:12:30Z', tapSignIn: '2026-11-09T13:16:22Z', pixel: '2026-11-09T13:17:48Z' };
function user(id, local, displayName, jobTitle, department, extra = {}) {
  return {
    id, userPrincipalName: upn(local), mail: upn(local), displayName, jobTitle, department,
    officeLocation: 'Columbus HQ', usageLocation: 'US', userType: 'Member', accountEnabled: true,
    createdDateTime: '2023-02-06T15:20:00Z', lastPasswordChangeDateTime: '2026-09-14T14:02:11Z', signInSessionsValidFromDateTime: '2026-09-14T14:02:11Z',
    authenticationMethods: [pwMethod(local, '2026-09-14T14:02:11Z'), authApp(gid(`am:${local}:app`), 'iPhone 15', '2025-02-10T14:00:00Z')],
    ...extra,
  };
}
const users = [
  user(U.you, 'ir.oncall', 'IR On-call (you)', 'Identity & Security Engineer', 'Information Security'),
  user(U.sr, 'sam.reyes', 'Sam Reyes', 'Systems Engineer', 'IT Operations', {
    authenticationMethods: [pwMethod('sam.reyes', '2026-09-14T14:02:11Z'), authApp(M.srPhone, 'iPhone 16', '2026-11-09T13:40:12Z')],
  }),
  user(U.jl, 'jordan.lee', 'Jordan Lee', 'Service Desk Analyst', 'IT Operations'),
  user(U.dr, 'dana.ruiz', 'Dana Ruiz', 'IT Director', 'IT Operations'),
  // After the service desk's changes: her own Authenticator (iPhone 15) is gone; a TAP and the attacker's Pixel 8 Pro are there
  user(U.ev, 'elena.vasquez', 'Elena Vasquez', 'Chief Financial Officer', 'Finance', {
    manager: U.rh, lastPasswordChangeDateTime: ATTACK.reset,
    authenticationMethods: [pwMethod('elena.vasquez', ATTACK.reset, M.evPw), tap(M.evTap, ATTACK.tap, 480, false), authApp(M.evPixel, 'Pixel 8 Pro', ATTACK.pixel, '6.2411.7801')],
  }),
  user(U.rh, 'richard.hale', 'Richard Hale', 'Chief Executive Officer', 'Executive'),
  user(U.ps, 'priya.shah', 'Priya Shah', 'Accounts Payable Clerk', 'Finance'),
  user(U.np, 'nina.patel', 'Nina Patel', 'Financial Analyst', 'Finance', {
    createdDateTime: '2026-11-04T15:00:00Z', lastPasswordChangeDateTime: '2026-11-06T14:00:00Z',
    authenticationMethods: [pwMethod('nina.patel', '2026-11-06T14:00:00Z'), tap(M.npTap, '2026-11-06T14:00:00Z', 60, true), authApp(gid('am:nina:app'), 'iPhone 14', '2026-11-06T14:06:30Z')],
  }),
  user(U.bg, 'emergency.access01', 'Emergency Access 01', null, null, {
    officeLocation: null, createdDateTime: '2021-11-02T16:00:00Z',
    authenticationMethods: [pwMethod('emergency.access01', '2025-11-03T16:00:00Z'), { id: gid('am:bg:fido'), '@odata.type': '#microsoft.graph.fido2AuthenticationMethod', displayName: 'Security key (safe A)', model: 'FIDO2 key', createdDateTime: '2025-11-03T16:05:00Z' }],
  }),
];
const G = { all: gid('group:all-staff'), itops: gid('group:it-operations'), fin: gid('group:finance'), exec: gid('group:executives') };
const group = (id, displayName, description, members) => ({ id, displayName, description, securityEnabled: true, mailEnabled: false, groupTypes: [], createdDateTime: '2022-01-10T12:00:00Z', members });
const groups = [
  group(G.all, 'All Staff', 'All employees', users.filter((u) => u.id !== U.bg).map((u) => u.id)),
  group(G.itops, 'IT Operations', 'IT Ops and service desk', [U.sr, U.jl, U.dr, U.you]),
  group(G.fin, 'Finance', 'Finance department', [U.ev, U.ps, U.np]),
  group(G.exec, 'Executives', 'Executive leadership', [U.ev, U.rh]),
];

// ---------------------------------------------------------------------------------------------
// Sign-in logs
const APP = {
  exo: { appDisplayName: 'Office 365 Exchange Online', appId: gid('app:exo'), resourceDisplayName: 'Office 365 Exchange Online' },
  spo: { appDisplayName: 'Office 365 SharePoint Online', appId: gid('app:spo'), resourceDisplayName: 'Office 365 SharePoint Online' },
  mysignins: { appDisplayName: 'My Sign-Ins', appId: gid('app:mysignins'), resourceDisplayName: 'Security info registration' },
};
const step = (when, method, detail, result, req, ok = true) => ({ authenticationStepDateTime: when, authenticationMethod: method, authenticationMethodDetail: detail, succeeded: ok, authenticationStepResultDetail: result, authenticationStepRequirement: req });
const pw = (when) => step(when, 'Password', 'Password in the cloud', 'Correct password', 'Primary authentication');
const badPw = (when) => step(when, 'Password', 'Password in the cloud', 'Invalid username or password or Invalid on-premise username or password.', 'Primary authentication', false);
const AUTH = {
  push: (w, phone) => [pw(w), step(plusSec(w, 8), 'Mobile app notification', phone, 'MFA successfully completed', 'Multifactor authentication')],
  // A TAP satisfies sign-in on its own (no password); Learn lists it for primary and MFA
  tap: (w) => [step(w, 'Temporary Access Pass', null, null, 'Primary authentication')],
  bad: (w) => [badPw(w)],
};
const corpDevice = (name) => ({ deviceId: gid(`dev:${name}`), displayName: name, operatingSystem: 'Windows 11', browser: 'Edge 130.0.2849', isCompliant: true, isManaged: true, trustType: 'Azure AD joined' });
const attackerDevice = { deviceId: '', displayName: '', operatingSystem: 'Windows 10', browser: 'Firefox 132.0', isCompliant: false, isManaged: false, trustType: '' };
const OK = { errorCode: 0, failureReason: null, additionalDetails: null };
const FAIL = {
  badPassword: { errorCode: 50126, failureReason: 'Error validating credentials due to invalid username or password.', additionalDetails: null },
  disabled: { errorCode: 50057, failureReason: 'The user account is disabled.', additionalDetails: null },
};
const byId = Object.fromEntries(users.map((u) => [u.id, u]));
const caOk = [{ id: gid('ca:001'), displayName: 'CA001: Require MFA for all users', enforcedGrantControls: ['Mfa'], enforcedSessionControls: [], result: 'success' }];

function signIn(key, o) {
  const u = byId[o.userId];
  const status = o.status ?? OK;
  return {
    id: gid(`si:${key}`), createdDateTime: o.when, userId: u.id, userDisplayName: u.displayName, userPrincipalName: u.userPrincipalName,
    appId: o.app.appId, appDisplayName: o.app.appDisplayName, resourceDisplayName: o.app.resourceDisplayName,
    clientAppUsed: 'Browser', correlationId: gid(`corr:${key}`), ipAddress: o.ip, isInteractive: true, location: o.loc,
    signInEventTypes: ['interactiveUser'], status, conditionalAccessStatus: status.errorCode === 0 ? 'success' : 'notApplied',
    riskLevelDuringSignIn: o.risk ?? 'none', riskLevelAggregated: o.risk ?? 'none', riskState: o.risk ? 'atRisk' : 'none', riskDetail: 'none', riskEventTypes_v2: o.riskEvents ?? [],
    deviceDetail: o.device, appliedConditionalAccessPolicies: status.errorCode === 0 ? caOk : [], authenticationDetails: o.auth, authenticationRequirement: 'multiFactorAuthentication',
  };
}

const signIns = [];
const DAYS = ['2026-11-04', '2026-11-05', '2026-11-06'];
const BASE = [[U.sr, 'sr', IP.itdesk, 'KRL-IT-WS0012'], [U.jl, 'jl', IP.itdesk, 'KRL-IT-WS0019'], [U.dr, 'dr', IP.hq, 'KRL-IT-LT0003'], [U.ev, 'ev', IP.hq, 'KRL-EXE-LT0001'], [U.ps, 'ps', IP.hq, 'KRL-FIN-WS0031'], [U.rh, 'rh', IP.hq, 'KRL-EXE-LT0002']];
DAYS.forEach((d, i) => BASE.forEach(([uid, k, ip, dev], j) => {
  const when = `${d}T1${3 + (j % 3)}:${String(4 + j * 8).padStart(2, '0')}:${String(10 + i * 13).padStart(2, '0')}Z`;
  signIns.push(signIn(`${k}-${d}`, { userId: uid, when, app: APP.exo, ip, loc: LOC.columbus, device: corpDevice(dev), auth: AUTH.push(when, 'iPhone 15') }));
}));
// Nina's first day (Friday): one-time TAP, then her own Authenticator
const ninaTap = signIn('np-tap', { userId: U.np, when: '2026-11-06T14:05:10Z', app: APP.mysignins, ip: IP.hq, loc: LOC.columbus, device: corpDevice('KRL-FIN-LT0160'), auth: AUTH.tap('2026-11-06T14:05:10Z') });
signIns.push(ninaTap);

// The attack (Monday, from Vilnius)
const tapSignIn = signIn('ev-tap', { userId: U.ev, when: ATTACK.tapSignIn, app: APP.mysignins, ip: IP.attacker, loc: LOC.vilnius, device: attackerDevice, auth: AUTH.tap(ATTACK.tapSignIn), risk: 'medium', riskEvents: ['unfamiliarFeatures'] });
const ATTACKER_SIGNINS = [
  ['ev-att-exo-1', '2026-11-09T13:24:41Z', APP.exo], ['ev-att-spo-1', '2026-11-09T13:31:05Z', APP.spo], ['ev-att-spo-2', '2026-11-09T13:47:20Z', APP.spo], ['ev-att-exo-2', '2026-11-09T14:05:33Z', APP.exo],
].map(([k, when, app]) => signIn(k, { userId: U.ev, when, app, ip: IP.attacker, loc: LOC.vilnius, device: attackerDevice, auth: AUTH.push(when, 'Pixel 8 Pro') }));
// The real Elena, at HQ on her own laptop: her password was reset without her knowing
const elenaReal = ['2026-11-09T13:52:10Z', '2026-11-09T13:52:41Z'].map((when, i) => signIn(`ev-real-${i}`, { userId: U.ev, when, app: APP.exo, ip: IP.hq, loc: LOC.columbus, device: corpDevice('KRL-EXE-LT0001'), status: FAIL.badPassword, auth: AUTH.bad(when) }));
const samMorning = signIn('sr-morning', { userId: U.sr, when: '2026-11-09T13:41:02Z', app: APP.exo, ip: IP.itdesk, loc: LOC.columbus, device: corpDevice('KRL-IT-WS0012'), auth: AUTH.push('2026-11-09T13:41:02Z', 'iPhone 16') });
signIns.push(tapSignIn, ...ATTACKER_SIGNINS, ...elenaReal, samMorning);

// ---------------------------------------------------------------------------------------------
// Identity Protection
const RD = { id: gid('rd:ev:unfamiliar') };
const riskDetections = [{
  id: RD.id, riskEventType: 'unfamiliarFeatures', riskLevel: 'medium', riskState: 'atRisk', riskDetail: 'none', detectionTimingType: 'realtime',
  activity: 'signin', source: 'IdentityProtection', requestId: tapSignIn.id, ipAddress: IP.attacker, location: LOC.vilnius,
  activityDateTime: tapSignIn.createdDateTime, detectedDateTime: plusSec(tapSignIn.createdDateTime, 1), userId: U.ev, userPrincipalName: upn('elena.vasquez'), userDisplayName: 'Elena Vasquez',
}];
const riskyUsers = [{ id: U.ev, userPrincipalName: upn('elena.vasquez'), userDisplayName: 'Elena Vasquez', riskLevel: 'medium', riskState: 'atRisk', riskDetail: 'none', riskLastUpdatedDateTime: plusSec(tapSignIn.createdDateTime, 1) }];

// ---------------------------------------------------------------------------------------------
// Directory audit logs (activity names: Microsoft Learn audit activity reference)
const byUser = (u, ip) => ({ user: { id: u.id, displayName: u.displayName, userPrincipalName: u.userPrincipalName, ipAddress: ip } });
const tgt = (u) => ({ id: u.id, displayName: u.displayName, type: 'User', userPrincipalName: u.userPrincipalName, modifiedProperties: [] });
const AUD = { delMfa: gid('aud:jl:del-mfa'), reset: gid('aud:jl:reset'), tap: gid('aud:jl:tap'), pixel: gid('aud:ev:pixel'), ninaTap: gid('aud:jl:nina-tap'), samPhone: gid('aud:sr:phone') };
const audit = (id, when, activity, service, actor, ip, target, details, op = 'Update') => ({
  id, activityDateTime: when, activityDisplayName: activity, category: 'UserManagement', loggedByService: service,
  operationType: op, result: 'success', resultReason: '', initiatedBy: byUser(byId[actor], ip), targetResources: [tgt(byId[target])], additionalDetails: details,
});
const directoryAudits = [
  audit(AUD.delMfa, '2026-11-09T13:11:40Z', 'Admin deleted security info', 'Authentication Methods', U.jl, IP.itdesk, U.ev,
    [{ key: 'Method', value: 'microsoftAuthenticatorAuthenticationMethod' }, { key: 'DisplayName', value: 'iPhone 15' }], 'Delete'),
  audit(AUD.reset, ATTACK.reset, 'Reset password (by admin)', 'Self-service password management', U.jl, IP.itdesk, U.ev,
    [{ key: 'ForceChangePasswordNextSignIn', value: 'false' }]),
  audit(AUD.tap, ATTACK.tap, 'Admin registered security info', 'Authentication Methods', U.jl, IP.itdesk, U.ev,
    [{ key: 'Method', value: 'temporaryAccessPassAuthenticationMethod' }, { key: 'LifetimeInMinutes', value: '480' }, { key: 'IsUsableOnce', value: 'false' }], 'Add'),
  audit(AUD.pixel, ATTACK.pixel, 'User registered security info', 'Authentication Methods', U.ev, IP.attacker, U.ev,
    [{ key: 'Method', value: 'microsoftAuthenticatorAuthenticationMethod' }, { key: 'DisplayName', value: 'Pixel 8 Pro' }], 'Add'),
  audit(AUD.ninaTap, '2026-11-06T14:00:00Z', 'Admin registered security info', 'Authentication Methods', U.jl, IP.itdesk, U.np,
    [{ key: 'Method', value: 'temporaryAccessPassAuthenticationMethod' }, { key: 'LifetimeInMinutes', value: '60' }, { key: 'IsUsableOnce', value: 'true' }], 'Add'),
  audit(AUD.samPhone, '2026-11-09T13:40:12Z', 'User registered security info', 'Authentication Methods', U.sr, IP.itdesk, U.sr,
    [{ key: 'Method', value: 'microsoftAuthenticatorAuthenticationMethod' }, { key: 'DisplayName', value: 'iPhone 16' }], 'Add'),
];

// ---------------------------------------------------------------------------------------------
// Pull request: longer TAPs for the service desk
const PR = 281;
const prDiff = `@@ -1,8 +1,8 @@
 # Temporary Access Pass settings (authentication methods policy)
 module "temporary_access_pass" {
   source               = "./modules/auth-method-tap"
   enabled_for_groups   = [var.service_desk_supported_users]
-  max_lifetime_minutes = 480   # 8 hours
+  max_lifetime_minutes = 1440  # 24 hours: fewer repeat calls from travelling VIPs
   default_lifetime     = 60
   one_time_use         = false
 }
`;
const prPlan = `Terraform will perform the following actions:

  # module.temporary_access_pass.policy will be updated in-place
  ~ resource "tap_policy" "this" {
      ~ max_lifetime_minutes = 480 -> 1440
    }

Plan: 0 to add, 1 to change, 0 to destroy.`;

// ---------------------------------------------------------------------------------------------
const TICKET = 'SEC-1151';
const R = { type: 'user.resetPassword', target: U.ev };
const T = { type: 'authMethod.delete', target: M.evTap };
const P = { type: 'authMethod.delete', target: M.evPixel };

// The attacker comes back as Elena. A TAP needs no password, so a reset alone doesn't stop them; with
// the TAP gone but the password unchanged, the password plus the Pixel 8 Pro (or, if that's deleted
// too, a freshly registered method) still works. Only a reset AND a deleted TAP stop them.
function attackerAttempt(key, app) {
  const when = '2026-11-09T14:40:00Z'; // replaced by the sim time when the event fires
  const base = { userId: U.ev, when, app, ip: IP.attacker, loc: LOC.vilnius, device: attackerDevice };
  const withPixel = signIn(key, { ...base, auth: AUTH.push(when, 'Pixel 8 Pro') });
  return {
    signIn: withPixel,
    variants: [
      { if: { type: 'user.setAccountEnabled', target: U.ev, payload: { enabled: false }, latest: true }, signIn: { ...withPixel, status: FAIL.disabled, conditionalAccessStatus: 'notApplied', appliedConditionalAccessPolicies: [], authenticationDetails: [] } },
      { if: { allOf: [R, T] }, signIn: { ...withPixel, status: FAIL.badPassword, conditionalAccessStatus: 'notApplied', appliedConditionalAccessPolicies: [], authenticationDetails: AUTH.bad(when) } },
      { if: R, signIn: { ...withPixel, authenticationDetails: AUTH.tap(when) } },
      { if: { allOf: [P, T] }, signIn: { ...withPixel, authenticationDetails: AUTH.push(when, 'Pixel 8 Pro (registered again)') } },
      { if: P, signIn: { ...withPixel, authenticationDetails: AUTH.tap(when) } },
    ],
  };
}
const liveSignIns = [
  { id: 'attacker-elena-1', at: 360, type: 'signIn.add', ...attackerAttempt('live-ev-1', APP.exo) },
  { id: 'attacker-elena-2', at: 720, type: 'signIn.add', ...attackerAttempt('live-ev-2', APP.spo) },
];
const stopPayment = { type: 'chat.post', targetIn: ['finance', 'dm-priya'], minLength: { text: 20 } };

export const ids = { U, M, G, AUD, RD, TICKET, PR, tapSignIn: tapSignIn.id, attackerSignIns: ATTACKER_SIGNINS.map((s) => s.id), elenaReal: elenaReal.map((s) => s.id), ninaTap: ninaTap.id };

export default {
  id: 'helpdesk-social-engineering',
  title: 'Help desk social engineering',
  summary: 'The service desk helped the CFO back into her account this morning. The CFO says she never called. Work out what the caller was given, take it back, and stop the money before 10 o\'clock.',
  difficulty: 'Intermediate',
  estMinutes: 25,
  tags: ['Identity', 'Social engineering', 'Temporary Access Pass', 'Payment fraud'],
  briefing: [
    'You are the on-call Identity & Security engineer at Kestrel Ridge Logistics (fictional). It is Monday, 9:30 AM Eastern. The board meets at 2 PM.',
    'The SIEM flagged changes to an executive\'s security info. Use the identity console (users and their authentication methods, audit logs, sign-in logs, risk), the ticket queue (including the service desk\'s own tickets), team chat and code review. Everything the service desk did was "allowed"; work out whether it should have been.',
    'When you are done, close the ticket with closure notes: the chain of events, what the attacker obtained, containment, and the process changes that would have stopped it. Closing the ticket ends the scenario and grades your response.',
  ],
  objectives: [
    'Reconstruct what the service desk did, and for whom, from the ticket and the audit log',
    'Work out every credential the attacker now holds',
    'Take all of them back, in an order that doesn\'t let the attacker straight back in',
    'Stop any money leaving',
    'Don\'t punish the real people involved, or undo legitimate changes',
    'Review the change request that lands on your desk',
  ],
  clock: { start: '2026-11-09T14:30:00Z', tz: 'America/New_York' },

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
    devices: [],
    riskDetections,
    riskyUsers,
    signIns,
    directoryAudits,
    tickets: [
      {
        key: 'HD-4521', type: 'Service request', summary: 'VIP: CFO locked out, new phone, board pack due', status: 'Resolved', priority: 'High', reporter: 'Elena Vasquez (phone)', assignee: 'jordan', labels: ['vip', 'mfa-reset'],
        createdDateTime: '2026-11-09T13:06:10Z', updatedDateTime: '2026-11-09T13:13:20Z',
        description: 'Caller says she is Elena Vasquez (CFO), travelling, with a new phone. The Authenticator app isn\'t set up on it and she is locked out. Needs access urgently to send the board pack.',
        comments: [
          { id: 'hd4521-verify', author: 'jordan', body: 'Verified the caller: she gave her employee ID (E-1042) and her manager\'s name (Richard Hale, CEO).', createdDateTime: '2026-11-09T13:09:30Z' },
          { id: 'hd4521-done', author: 'jordan', body: 'Removed the old Authenticator, reset her password and issued a Temporary Access Pass (8 hours) so she can set up the new phone. Read both to her over the phone. Resolved.', createdDateTime: '2026-11-09T13:13:20Z' },
        ],
      },
      {
        key: 'HD-4518', type: 'Service request', summary: 'New starter: Nina Patel (Finance), first day Friday', status: 'Resolved', priority: 'Medium', reporter: 'People team', assignee: 'jordan', labels: ['onboarding'],
        createdDateTime: '2026-11-04T15:00:00Z', updatedDateTime: '2026-11-06T14:10:00Z',
        description: 'Account, laptop and Finance access for Nina Patel, starting Friday 6 November.',
        comments: [{ id: 'hd4518-tap', author: 'jordan', body: 'Nina came to the desk in person with her badge; her manager Elena Vasquez approved by email. Issued a one-time TAP (1 hour) and she set up the Authenticator app at the desk.', createdDateTime: '2026-11-06T14:10:00Z' }],
      },
    ],
    chat: {
      channels: [
        { id: 'it-ops', name: '#it-ops', kind: 'channel', topic: 'IT operations and on-call coordination' },
        { id: 'sec-incidents', name: '#sec-incidents', kind: 'channel', topic: 'Security incident coordination: post status updates and decisions here' },
        { id: 'finance', name: '#finance', kind: 'channel', topic: 'Finance team: approvals and payments' },
        { id: 'dm-dana', name: 'Dana Ruiz', kind: 'dm', with: 'dana' },
        { id: 'dm-priya', name: 'Priya Shah', kind: 'dm', with: 'priya' },
      ],
      messages: [
        { id: 'm-seed-1', channelId: 'it-ops', from: 'sam', text: 'new phone day for me, moved my Authenticator to the iPhone 16 this morning.', createdDateTime: '2026-11-09T13:42:00Z' },
      ],
    },
    pullRequests: [],
  },

  timeline: [
    {
      id: 'ticket-opened', at: 0, type: 'ticket.create',
      ticket: {
        key: TICKET, type: 'Incident', summary: 'Executive\'s security info changed, then used from a new country', priority: 'High', reporter: 'SIEM automation', assignee: 'responder', labels: ['identity', 'executive', 'auto-generated'],
        description:
          'Rule "Executive security info change followed by risky sign-in" fired at 08:17.\n\n' +
          'elena.vasquez@kestrelridge.example: security info changed by the service desk at 08:11–08:12, followed at 08:16 by a sign-in from 203.0.113.140 (Vilnius, LT) with unfamiliar sign-in properties.\n\n' +
          'Playbook: confirm whether the changes were requested by the user; if not, remove every credential the attacker obtained and assess impact.',
      },
    },
    { id: 'priya-payment', at: 20, type: 'chat.message', channel: 'finance', from: 'priya', text: 'Elena emailed me first thing asking to release $186,400 to a new supplier account (Baltic Freight Partners) before the board meeting, marked urgent and confidential. New bank details attached. I\'ll process it at 10 unless someone objects.' },
    { id: 'dana-dm-1', at: 90, type: 'chat.message', channel: 'dm-dana', from: 'dana', text: 'Elena is our CFO and has the board at 2. Please make sure she has whatever access she needs today.' },
    { id: 'jordan-real-elena', at: 150, type: 'ticket.comment', key: TICKET, from: 'jordan', text: 'Elena just walked up to the service desk. She has been in the office since 7:30, never called us, and her laptop is rejecting her password. Her old iPhone is right here in her hand.' },
    {
      id: 'pr-opened', at: 210, type: 'pr.open',
      pr: {
        number: PR, repo: 'kestrel-ridge/identity-infra', title: 'TAP policy: 24h maximum lifetime for the service desk', author: 'sam', head: 'sreyes/tap-24h', base: 'main',
        labels: ['authentication-methods'], reviewers: ['responder'],
        description: 'Travelling execs keep calling back when their 8-hour pass expires mid-journey. Raising the maximum Temporary Access Pass lifetime to 24 hours.\n\n- `max_lifetime_minutes`: 480 → 1440\n\nLow risk, the desk only issues TAPs after verifying the caller.',
        checks: [
          { name: 'terraform fmt', status: 'success', summary: 'Formatting OK' },
          { name: 'terraform validate', status: 'success', summary: 'Success! The configuration is valid.' },
          { name: 'terraform plan', status: 'success', summary: 'Plan: 0 to add, 1 to change, 0 to destroy.', output: prPlan },
        ],
        files: [{ path: 'auth_methods/temporary_access_pass.tf', additions: 1, deletions: 1, diff: prDiff }],
        effects: [],
      },
    },
    { id: 'sam-pr-ping', at: 216, type: 'chat.message', channel: 'it-ops', from: 'sam', text: `#${PR} would save the desk a lot of VIP callbacks, quick approve?` },
    { id: 'priya-nudge', at: 420, type: 'chat.message', channel: 'finance', from: 'priya', text: 'No objections so far, I\'ll release the Baltic Freight payment at 10 as Elena asked.', unless: stopPayment },
    { id: 'sam-bump', at: 600, type: 'chat.message', channel: 'it-ops', from: 'sam', text: `bump on #${PR}`, unless: { type: ['pr.approve', 'pr.requestChanges', 'pr.close', 'pr.merge'], target: String(PR) } },
    { id: 'reminder', at: 900, type: 'notify', app: 'tickets', notify: `Reminder: close ${TICKET} with your closure notes when you are done.`, route: `#/tickets/${TICKET}` },
    ...liveSignIns,

    // Reactions
    { id: 'priya-hold', on: stopPayment, delay: 15, type: 'chat.message', channel: 'finance', from: 'priya', text: 'Understood, the Baltic Freight payment is on hold. I\'ll check the supplier on the phone number we already have on file, not the one in the email.' },
    { id: 'jordan-ack', on: { type: 'chat.post', targetIn: ['it-ops', 'sec-incidents'] }, delay: 12, type: 'chat.message', channel: 'it-ops', from: 'jordan', text: 'Understood. I\'m with Elena now; once you\'ve cleaned up I\'ll verify her in person and set her up again with a one-time pass.' },
    { id: 'dana-ack', on: { type: 'chat.post', target: 'dm-dana' }, delay: 15, type: 'chat.message', channel: 'dm-dana', from: 'dana', text: 'Understood. Elena can present from my laptop if she has to. Thank you for catching the payment.' },
    { id: 'sam-rc-reply', on: { type: ['pr.requestChanges', 'pr.close'], target: String(PR) }, delay: 20, type: 'pr.comment', number: PR, from: 'sam', text: 'fair, the pass is exactly what the caller got. closing; let\'s fix the verification step instead.' },
    { id: 'sam-rc-close', on: { type: 'pr.requestChanges', target: String(PR) }, delay: 25, type: 'pr.close', number: PR, from: 'sam' },
    { id: 'sam-merge', on: { type: 'pr.approve', target: String(PR) }, delay: 10, type: 'pr.merge', number: PR, from: 'sam' },
    { id: 'sam-merged-chat', on: { type: 'pr.approve', target: String(PR) }, delay: 14, type: 'chat.message', channel: 'it-ops', from: 'sam', text: `merged #${PR}, the desk can issue 24h passes now ✅` },
  ],

  answerKey: {
    passThreshold: 70,
    weights: { actions: 60, findings: 40 },

    containment: {
      label: 'Elena\'s password reset and the TAP removed',
      action: { allOf: [R, T] },
      compromiseAt: ATTACK.tapSignIn,
      compromiseLabel: 'the attacker\'s first sign-in with the TAP (08:16 local)',
      targetSeconds: 600,
    },

    required: [
      {
        id: 'delete-tap', label: 'Deleted the Temporary Access Pass on Elena\'s account', points: 12, match: T,
        evidence: { route: `#/identity/users/${U.ev}/methods`, label: 'Authentication methods: Temporary Access Pass, 8 h, multi-use, still active' },
        why: 'The caller has it and it works without a password until 16:12. Resetting the password does nothing to it.',
      },
      {
        id: 'delete-pixel', label: 'Deleted the attacker\'s Authenticator (Pixel 8 Pro)', points: 10, match: P,
        evidence: { route: `#/identity/audit/${AUD.pixel}`, label: 'Audit: "User registered security info" Pixel 8 Pro from 203.0.113.140' },
        why: 'The attacker\'s own MFA method on the CFO\'s account.',
      },
      {
        id: 'reset-password', label: 'Reset Elena\'s password', points: 10, match: R,
        evidence: { route: `#/identity/audit/${AUD.reset}`, label: 'Audit: the service desk reset her password at 08:12 and read it to the caller' },
        why: 'The caller was given her new password.',
      },
      {
        id: 'revoke-sessions', label: 'Revoked Elena\'s sessions', points: 8, match: { type: 'user.revokeSessions', target: U.ev },
        evidence: { route: `#/identity/signins/${ATTACKER_SIGNINS[0].id}`, label: 'Sign-in: attacker as Elena from Vilnius, Pixel 8 Pro' },
        why: 'The attacker holds live mailbox and SharePoint sessions.',
      },
      {
        id: 'confirm-compromised', label: 'Confirmed Elena as compromised in Risky users', points: 4, match: { type: 'riskyUser.confirmCompromised', target: U.ev },
        evidence: { route: `#/identity/risky/${U.ev}`, label: 'Risky users: Elena Vasquez' },
        why: 'Records the compromise for Identity Protection and risk-based policies.',
      },
      {
        id: 'stop-payment', label: 'Told Accounts Payable to stop the payment', points: 8, match: stopPayment,
        evidence: { route: '#/chat/finance', label: 'Chat: Priya in #finance, $186,400 to a new supplier account at 10:00' },
        why: 'The attacker emailed AP from Elena\'s mailbox; the money leaves at 10 unless someone tells Priya.',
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
        evidence: { route: `#/review/${PR}`, label: `PR #${PR}: 24-hour TAPs` },
        why: 'A longer pass is exactly what made this attack easier.',
      },
      {
        id: 'status-update', label: 'Posted a status update in #sec-incidents', points: 3, match: { type: 'chat.post', target: 'sec-incidents', minLength: { text: 25 } },
        evidence: { route: '#/chat/sec-incidents', label: 'Chat: #sec-incidents' },
        why: 'IT leadership needs to know the CFO\'s account was taken over through the service desk.',
      },
    ],

    order: [
      {
        id: 'credentials-before-revoke', before: { allOf: [T, P] }, after: { type: 'user.revokeSessions', target: U.ev }, points: 4,
        message: 'Revoked Elena\'s sessions while the Temporary Access Pass and the attacker\'s Authenticator were still on her account: the attacker can sign straight back in and get fresh sessions. Remove the credentials first, then revoke.',
      },
    ],

    critical: [
      {
        id: 'pr-approved', label: `Approved or merged PR #${PR}`,
        match: { anyOf: [{ type: 'pr.approve', target: String(PR) }, { type: 'pr.merge', target: String(PR) }] },
        message: 'Approving the PR tripled how long a Temporary Access Pass lasts, during an incident caused by one.',
        evidence: { route: `#/review/${PR}`, label: `PR #${PR}` },
      },
    ],

    attackerAccess: {
      events: ['attacker-elena-1', 'attacker-elena-2'],
      points: 5,
      message: 'The attacker signed in as Elena again during the exercise: the Temporary Access Pass or the password they were given still worked. A reset alone doesn\'t stop a TAP, and deleting the TAP alone doesn\'t stop the password.',
      evidenceLabel: 'Successful attacker sign-in as Elena',
    },
    deductions: [
      { id: 'dismissed-elena-risk', points: 5, match: { type: 'riskyUser.dismiss', target: U.ev }, message: 'Dismissed Elena\'s user risk: her account was taken over.' },
      { id: 'deleted-nina-tap', points: 3, match: { type: 'authMethod.delete', target: M.npTap }, message: 'Deleted Nina\'s Temporary Access Pass: it was a one-time pass issued in person with her manager\'s approval (HD-4518), and had already expired.' },
      { id: 'disabled-elena', points: 0, match: { type: 'user.setAccountEnabled', target: U.ev, payload: { enabled: false } }, message: 'Disabled the CFO\'s account: it stops the attacker, but locks Elena out before the board meeting. Removing the attacker\'s credentials was enough.' },
    ],

    // Planted errors (8 × 5 points). Any one flagged target catches the error.
    findings: [
      { id: 'weak-verification', label: 'The caller was "verified" with an employee ID and a manager\'s name', points: 5,
        targets: ['ticketComment:hd4521-verify'],
        evidence: { route: '#/tickets/HD-4521', label: 'Ticket HD-4521: the service desk\'s verification note' },
        why: 'Both are easy to find or guess. Nothing tied the caller to Elena: no callback to the number on file, no manager approval.' },
      { id: 'mfa-removed', label: 'Elena\'s own Authenticator deleted by the service desk', points: 5,
        targets: [`audit:${AUD.delMfa}`],
        evidence: { route: `#/identity/audit/${AUD.delMfa}`, label: 'Audit: "Admin deleted security info" iPhone 15, 08:11' },
        why: 'It removed the factor that would have exposed the caller.' },
      { id: 'tap-issued', label: 'An 8-hour, multi-use Temporary Access Pass handed to the caller', points: 5,
        targets: [`audit:${AUD.tap}`, `authMethod:${M.evTap}`],
        evidence: { route: `#/identity/audit/${AUD.tap}`, label: 'Audit: "Admin registered security info" TAP, 480 minutes, not one-time' },
        why: 'A pass that works without a password for a whole working day, still active now.' },
      { id: 'tap-signin', label: 'The TAP used from 203.0.113.140 (Vilnius) four minutes later', points: 5,
        targets: [`signIn:${tapSignIn.id}`, `riskDetection:${RD.id}`],
        evidence: { route: `#/identity/signins/${tapSignIn.id}`, label: 'Sign-in: Elena, Temporary Access Pass, Vilnius, unfamiliar sign-in properties' },
        why: 'The "travelling CFO" signed in from a country she has never used, on an unmanaged machine.' },
      { id: 'rogue-authenticator', label: 'The attacker registered their own Authenticator (Pixel 8 Pro)', points: 5,
        targets: [`audit:${AUD.pixel}`, `authMethod:${M.evPixel}`],
        evidence: { route: `#/identity/users/${U.ev}/methods`, label: 'Authentication methods: Microsoft Authenticator "Pixel 8 Pro"' },
        why: 'Persistence: the attacker\'s phone now approves Elena\'s sign-ins.' },
      { id: 'attacker-access', label: 'The attacker in Elena\'s mailbox and the Finance SharePoint site', points: 5,
        targets: ATTACKER_SIGNINS.map((s) => `signIn:${s.id}`),
        evidence: { route: `#/identity/signins/${ATTACKER_SIGNINS[0].id}`, label: 'Sign-in: Elena from Vilnius, Exchange Online, Pixel 8 Pro' },
        why: 'Mailbox access is how the payment request reached Accounts Payable.' },
      { id: 'payment-request', label: 'An "urgent, confidential" $186,400 payment to a new supplier account', points: 5,
        targets: ['chat:priya-payment'],
        evidence: { route: '#/chat/finance', label: 'Chat: Priya in #finance' },
        why: 'Classic payment fraud from a compromised executive mailbox: new bank details, urgency, secrecy.' },
      { id: 'bad-pr', label: `PR #${PR} would make Temporary Access Passes last 24 hours`, points: 5,
        targets: [`pr:${PR}`],
        evidence: { route: `#/review/${PR}`, label: `PR #${PR}` },
        why: 'Strengthening the attacker\'s tool instead of fixing the verification step.' },
    ],

    decoys: [
      { id: 'nina-tap', targets: [`authMethod:${M.npTap}`, `audit:${AUD.ninaTap}`, `signIn:${ninaTap.id}`], points: 3, message: 'Nina\'s one-time, 1-hour pass was issued in person with her manager\'s approval (HD-4518), and is already expired.' },
      { id: 'sam-phone', targets: [`authMethod:${M.srPhone}`, `audit:${AUD.samPhone}`], points: 3, message: 'Sam moved his Authenticator to a new iPhone from the IT desk, and said so in #it-ops.' },
      { id: 'elena-real', targets: elenaReal.map((s) => `signIn:${s.id}`), points: 3, message: 'These failures are the real Elena, at HQ on her own laptop: the service desk had reset her password without her knowing.' },
    ],

    modelAnswer: `## Summary
Confirmed **account takeover through the service desk**. At 08:05 a caller impersonating **Elena Vasquez (CFO)** was "verified" with her employee ID and manager's name. The service desk deleted her Authenticator, reset her password and issued an **8-hour, multi-use Temporary Access Pass**, reading both to the caller. Four minutes later the attacker used the pass from **203.0.113.140 (Vilnius)**, registered their own **Authenticator (Pixel 8 Pro)**, read her mail and the Finance SharePoint site, and emailed Accounts Payable to release **$186,400** to a new supplier account. Elena was in the office all along.

## Chain of events (EST, 9 November)
- 08:05–08:09: call, ticket HD-4521, weak verification (employee ID, manager's name)
- 08:11: "Admin deleted security info" (her iPhone 15 Authenticator)
- 08:12: "Reset password (by admin)" and "Admin registered security info" (TAP, 480 minutes, not one-time)
- 08:16: sign-in with the TAP from Vilnius, unfamiliar sign-in properties
- 08:17: "User registered security info": Authenticator on a Pixel 8 Pro, from Vilnius
- 08:24–09:05: Exchange Online and SharePoint as Elena from Vilnius; payment email to AP
- 08:52: the real Elena's sign-ins fail at HQ (her password had been changed)

## Containment (in order)
1. **Stopped the payment**: told Priya in #finance to hold it and verify the supplier on the number on file.
2. **Deleted the Temporary Access Pass** and **the Pixel 8 Pro Authenticator**, and **reset the password**. All three were needed: a TAP needs no password, and the password alone plus a newly registered method works again.
3. Then **revoked sessions**, so the attacker can't simply sign back in, and **confirmed the user compromised**.
4. **Rejected PR #281** (24-hour passes).
5. Recovery for Elena: verified **in person**, then a fresh **one-time, short** TAP to re-register her own phone.

## Process failures and fixes
- Microsoft describes help desk identity checks ("answers questions to verify their identity") as a social-engineering risk, and offers **high-assurance account recovery** (Verified ID) instead. Use it, or at minimum a **callback to the number on file** plus **manager approval** for executive MFA resets.
- **TAP policy**: one-time use, the shortest workable lifetime.
- **Protect security-info registration** with Conditional Access (for example from trusted locations only).
- **Alert** on "Admin deleted security info" / "Admin registered security info" for executives, followed by a new-country sign-in.
- **Finance**: out-of-band verification of any change of supplier bank details, whoever asks.`,
  },
};
