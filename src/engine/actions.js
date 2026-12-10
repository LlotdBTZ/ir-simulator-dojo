// Action handlers: the only code that mutates world state on the responder's behalf.
// Each handler validates its payload, mutates the world, writes a directory audit entry where the
// real service would, and returns { target } so the action log records what was acted on.
// Scenarios never add handlers. They compose these generic actions through data.

import { CONSENT_POLICIES } from './state.js';

export class ActionError extends Error {}

/** Maximum length of a flag's one-line reason. */
export const REASON_MAX = 160;

/** Evidence types that can be flagged as findings; answer-key targets are written as `kind:id`. */
export const FLAG_KINDS = ['signIn', 'audit', 'user', 'authMethod', 'group', 'caPolicy', 'servicePrincipal', 'grant', 'device', 'riskDetection', 'consentSettings', 'roleAssignment', 'roleEligibility', 'application', 'credential', 'appRoleAssignment', 'pr', 'chat', 'ticketComment'];

const need = (cond, msg) => {
  if (!cond) throw new ActionError(msg);
};

function getUser(world, id) {
  const u = world.users.find((x) => x.id === id);
  need(u, `Unknown user: ${id}`);
  return u;
}
function getGroup(world, id) {
  const g = world.groups.find((x) => x.id === id);
  need(g, `Unknown group: ${id}`);
  return g;
}
function getPolicy(world, id) {
  const p = world.conditionalAccessPolicies.find((x) => x.id === id);
  need(p, `Unknown policy: ${id}`);
  return p;
}
function getTicket(world, key) {
  const t = world.tickets.find((x) => x.key === key);
  need(t, `Unknown ticket: ${key}`);
  return t;
}
function getPr(world, number) {
  const p = world.pullRequests.find((x) => String(x.number) === String(number));
  need(p, `Unknown pull request: #${number}`);
  return p;
}
function getSp(world, id) {
  const sp = world.servicePrincipals.find((x) => x.id === id);
  need(sp, `Unknown enterprise application: ${id}`);
  return sp;
}
function getApp(world, id) {
  const a = world.applications.find((x) => x.id === id || x.appId === id);
  need(a, `Unknown app registration: ${id}`);
  return a;
}

function getRiskyUser(world, id) {
  const ru = world.riskyUsers.find((x) => x.id === id);
  need(ru, `User ${id} has no Identity Protection risk record`);
  return ru;
}
function getDevice(world, id) {
  const d = world.devices.find((x) => x.id === id);
  need(d, `Unknown device: ${id}`);
  return d;
}
const deviceTarget = (d, modifiedProperties = []) => ({ id: d.id, displayName: d.displayName, type: 'Device', modifiedProperties });
const CA_STATES = ['enabled', 'disabled', 'enabledForReportingButNotEnforced'];
/** Audit targets for a role assignment or eligibility: the principal and the role. */
function roleTargets(world, a) {
  const user = world.users.find((u) => u.id === a.principalId);
  const role = world.roleDefinitions.find((r) => r.id === a.roleDefinitionId);
  return [
    user ? userTarget(user) : { id: a.principalId, displayName: a.principalId, type: 'User', modifiedProperties: [] },
    { id: a.roleDefinitionId, displayName: role?.displayName ?? a.roleDefinitionId, type: 'Role', modifiedProperties: [] },
  ];
}
function getChannel(world, id) {
  const c = world.chat.channels.find((x) => x.id === id);
  need(c, `Unknown channel: ${id}`);
  return c;
}

const userTarget = (u, modifiedProperties = []) => ({
  id: u.id, displayName: u.displayName, type: 'User', userPrincipalName: u.userPrincipalName, modifiedProperties,
});
const groupTarget = (g) => ({ id: g.id, displayName: g.displayName, type: 'Group', modifiedProperties: [] });
const spTarget = (sp, modifiedProperties = []) => ({ id: sp.id, displayName: sp.displayName, type: 'ServicePrincipal', modifiedProperties });
const policyTarget = (p, modifiedProperties = []) => ({ id: p.id, displayName: p.displayName, type: 'Policy', modifiedProperties });
const appTarget = (a, modifiedProperties = []) => ({ id: a.id, displayName: a.displayName, type: 'Application', modifiedProperties });
/** How a credential appears in the audit log's KeyDescription property. */
const keyDescription = (c, type) => `[KeyIdentifier=${c.keyId},KeyType=${type},KeyUsage=Verify,DisplayName=${c.displayName ?? ''}]`;
// Microsoft Learn audit activity reference (Core Directory, ApplicationManagement)
const CREDENTIALS_ACTIVITY = 'Update application - Certificates and secrets management';

function ensureExclusions(policy) {
  policy.conditions ??= {};
  policy.conditions.users ??= {};
  policy.conditions.users.excludeUsers ??= [];
  policy.conditions.users.excludeGroups ??= [];
  return policy.conditions.users;
}

export const handlers = {
  // ---------------- Identity ----------------
  'user.setAccountEnabled'(world, p, ctx) {
    const u = getUser(world, p.userId);
    need(typeof p.enabled === 'boolean', 'enabled must be true or false');
    const old = u.accountEnabled;
    u.accountEnabled = p.enabled;
    ctx.audit({
      activityDisplayName: p.enabled ? 'Enable account' : 'Disable account',
      category: 'UserManagement',
      operationType: 'Update',
      targetResources: [userTarget(u, [{ displayName: 'AccountEnabled', oldValue: `[${old}]`, newValue: `[${p.enabled}]` }])],
    });
    return { target: u.id };
  },

  'user.resetPassword'(world, p, ctx) {
    const u = getUser(world, p.userId);
    u.lastPasswordChangeDateTime = ctx.now;
    u.passwordProfile = { forceChangePasswordNextSignIn: !!p.forceChangePasswordNextSignIn };
    ctx.audit({
      activityDisplayName: 'Reset password (by admin)',
      category: 'UserManagement',
      operationType: 'Update',
      loggedByService: 'Self-service password management',
      targetResources: [userTarget(u)],
      additionalDetails: [{ key: 'ForceChangePasswordNextSignIn', value: String(!!p.forceChangePasswordNextSignIn) }],
    });
    return { target: u.id };
  },

  'user.revokeSessions'(world, p, ctx) {
    const u = getUser(world, p.userId);
    const old = u.signInSessionsValidFromDateTime;
    u.signInSessionsValidFromDateTime = ctx.now;
    ctx.audit({
      activityDisplayName: 'Update StsRefreshTokenValidFrom Timestamp',
      category: 'UserManagement',
      operationType: 'Update',
      targetResources: [userTarget(u, [{ displayName: 'StsRefreshTokensValidFrom', oldValue: `["${old ?? ''}"]`, newValue: `["${ctx.now}"]` }])],
    });
    return { target: u.id };
  },

  'authMethod.delete'(world, p, ctx) {
    const u = getUser(world, p.userId);
    const m = u.authenticationMethods.find((x) => x.id === p.methodId);
    need(m, `Unknown authentication method: ${p.methodId}`);
    need(!m['@odata.type']?.endsWith('passwordAuthenticationMethod'), 'The password method cannot be deleted. Reset the password instead.');
    u.authenticationMethods = u.authenticationMethods.filter((x) => x.id !== m.id);
    ctx.audit({
      activityDisplayName: 'Admin deleted security info',
      category: 'UserManagement',
      operationType: 'Delete',
      loggedByService: 'Authentication Methods',
      targetResources: [userTarget(u)],
      additionalDetails: [
        { key: 'Method', value: m['@odata.type']?.replace('#microsoft.graph.', '') },
        { key: 'DisplayName', value: m.displayName ?? m.phoneNumber ?? m.emailAddress ?? '' },
      ],
    });
    return { target: m.id };
  },

  'group.addMember'(world, p, ctx) {
    const g = getGroup(world, p.groupId);
    const u = getUser(world, p.userId);
    need(!g.members.includes(u.id), `${u.displayName} is already a member of ${g.displayName}`);
    g.members.push(u.id);
    ctx.audit({
      activityDisplayName: 'Add member to group',
      category: 'GroupManagement',
      operationType: 'Assign',
      targetResources: [userTarget(u), groupTarget(g)],
    });
    return { target: g.id };
  },

  'group.removeMember'(world, p, ctx) {
    const g = getGroup(world, p.groupId);
    const u = getUser(world, p.userId);
    need(g.members.includes(u.id), `${u.displayName} is not a member of ${g.displayName}`);
    g.members = g.members.filter((id) => id !== u.id);
    ctx.audit({
      activityDisplayName: 'Remove member from group',
      category: 'GroupManagement',
      operationType: 'Unassign',
      targetResources: [userTarget(u), groupTarget(g)],
    });
    return { target: g.id };
  },

  'ca.addExclusion'(world, p, ctx) {
    const pol = getPolicy(world, p.policyId);
    const ex = ensureExclusions(pol);
    if (p.userId) {
      getUser(world, p.userId);
      need(!ex.excludeUsers.includes(p.userId), 'Already excluded');
      ex.excludeUsers.push(p.userId);
    } else {
      need(p.groupId, 'userId or groupId required');
      getGroup(world, p.groupId);
      need(!ex.excludeGroups.includes(p.groupId), 'Already excluded');
      ex.excludeGroups.push(p.groupId);
    }
    pol.modifiedDateTime = ctx.now;
    ctx.audit({
      activityDisplayName: 'Update Conditional Access policy',
      category: 'Policy',
      operationType: 'Update',
      loggedByService: 'Conditional Access',
      targetResources: [policyTarget(pol, [{ displayName: 'ConditionalAccessPolicy', oldValue: '', newValue: `exclude ${p.userId ? 'user' : 'group'} ${p.userId ?? p.groupId}` }])],
    });
    return { target: pol.id };
  },

  'ca.removeExclusion'(world, p, ctx) {
    const pol = getPolicy(world, p.policyId);
    const ex = ensureExclusions(pol);
    if (p.userId) {
      need(ex.excludeUsers.includes(p.userId), 'Not excluded');
      ex.excludeUsers = ex.excludeUsers.filter((x) => x !== p.userId);
    } else {
      need(ex.excludeGroups.includes(p.groupId), 'Not excluded');
      ex.excludeGroups = ex.excludeGroups.filter((x) => x !== p.groupId);
    }
    pol.modifiedDateTime = ctx.now;
    ctx.audit({
      activityDisplayName: 'Update Conditional Access policy',
      category: 'Policy',
      operationType: 'Update',
      loggedByService: 'Conditional Access',
      targetResources: [policyTarget(pol, [{ displayName: 'ConditionalAccessPolicy', oldValue: `exclude ${p.userId ? 'user' : 'group'} ${p.userId ?? p.groupId}`, newValue: '' }])],
    });
    return { target: pol.id };
  },

  // ---------------- Enterprise applications and consent ----------------
  'servicePrincipal.setAccountEnabled'(world, p, ctx) {
    const sp = getSp(world, p.servicePrincipalId);
    need(typeof p.enabled === 'boolean', 'enabled must be true or false');
    const old = sp.accountEnabled;
    sp.accountEnabled = p.enabled;
    ctx.audit({
      activityDisplayName: 'Update service principal',
      category: 'ApplicationManagement',
      operationType: 'Update',
      targetResources: [spTarget(sp, [{ displayName: 'AccountEnabled', oldValue: `[${old}]`, newValue: `[${p.enabled}]` }])],
    });
    return { target: sp.id };
  },

  'servicePrincipal.delete'(world, p, ctx) {
    const sp = getSp(world, p.servicePrincipalId);
    world.servicePrincipals = world.servicePrincipals.filter((x) => x.id !== sp.id);
    // Deleting the service principal removes the delegated grants issued to it.
    world.oauth2PermissionGrants = world.oauth2PermissionGrants.filter((g) => g.clientId !== sp.id);
    (world.deletedServicePrincipals ??= []).push(sp);
    ctx.audit({
      activityDisplayName: 'Remove service principal',
      category: 'ApplicationManagement',
      operationType: 'Delete',
      targetResources: [spTarget(sp)],
    });
    return { target: sp.id };
  },

  'servicePrincipal.grantAdminConsent'(world, p, ctx) {
    const sp = getSp(world, p.servicePrincipalId);
    need(!world.oauth2PermissionGrants.some((g) => g.clientId === sp.id && g.consentType === 'AllPrincipals'), 'Admin consent has already been granted for this application');
    const existing = world.oauth2PermissionGrants.filter((g) => g.clientId === sp.id);
    const scope = [...new Set([...(sp.requestedScopes ?? []), ...existing.flatMap((g) => g.scope.split(' '))])].join(' ');
    const resourceId = existing[0]?.resourceId ?? p.resourceId ?? null;
    world.oauth2PermissionGrants.push({ id: ctx.nextId('grant'), clientId: sp.id, consentType: 'AllPrincipals', principalId: null, resourceId, scope });
    ctx.audit({
      activityDisplayName: 'Consent to application',
      category: 'ApplicationManagement',
      operationType: 'Assign',
      targetResources: [spTarget(sp, [{ displayName: 'ConsentAction.Permissions', oldValue: '', newValue: `[ConsentType: AllPrincipals, Scope: ${scope}]` }])],
      additionalDetails: [{ key: 'ConsentType', value: 'AllPrincipals' }],
    });
    return { target: sp.id };
  },

  'oauth2Grant.delete'(world, p, ctx) {
    const g = world.oauth2PermissionGrants.find((x) => x.id === p.grantId);
    need(g, `Unknown permission grant: ${p.grantId}`);
    world.oauth2PermissionGrants = world.oauth2PermissionGrants.filter((x) => x.id !== g.id);
    const sp = world.servicePrincipals.find((x) => x.id === g.clientId);
    const user = world.users.find((u) => u.id === g.principalId);
    ctx.audit({
      activityDisplayName: 'Remove delegated permission grant',
      category: 'ApplicationManagement',
      operationType: 'Unassign',
      targetResources: [
        sp ? spTarget(sp, [{ displayName: 'DelegatedPermissionGrant.Scope', oldValue: g.scope, newValue: '' }]) : { id: g.clientId, displayName: g.clientId, type: 'ServicePrincipal', modifiedProperties: [] },
        ...(user ? [userTarget(user)] : []),
      ],
      additionalDetails: [{ key: 'ConsentType', value: g.consentType }],
    });
    return { target: g.id };
  },

  // ---------------- App registrations: credentials, owners, application permissions ----------------
  /** Remove a client secret (passwordCredential). */
  'application.removePassword'(world, p, ctx) {
    const app = getApp(world, p.applicationId);
    const cred = app.passwordCredentials.find((c) => c.keyId === p.keyId);
    need(cred, `No client secret with key ID ${p.keyId} on ${app.displayName}`);
    app.passwordCredentials = app.passwordCredentials.filter((c) => c !== cred);
    ctx.audit({
      activityDisplayName: CREDENTIALS_ACTIVITY, category: 'ApplicationManagement', operationType: 'Update',
      targetResources: [appTarget(app, [{ displayName: 'KeyDescription', oldValue: keyDescription(cred, 'Password'), newValue: '' }])],
    });
    return { target: `${app.id}:${cred.keyId}` };
  },

  /** Remove a certificate (keyCredential). */
  'application.removeKey'(world, p, ctx) {
    const app = getApp(world, p.applicationId);
    const cred = app.keyCredentials.find((c) => c.keyId === p.keyId);
    need(cred, `No certificate with key ID ${p.keyId} on ${app.displayName}`);
    app.keyCredentials = app.keyCredentials.filter((c) => c !== cred);
    ctx.audit({
      activityDisplayName: CREDENTIALS_ACTIVITY, category: 'ApplicationManagement', operationType: 'Update',
      targetResources: [appTarget(app, [{ displayName: 'KeyDescription', oldValue: keyDescription(cred, 'AsymmetricX509Cert'), newValue: '' }])],
    });
    return { target: `${app.id}:${cred.keyId}` };
  },

  /** Add a client secret. Used by timeline effects (an attacker or a pipeline), not offered to the responder. */
  'application.addPassword'(world, p, ctx) {
    const app = getApp(world, p.applicationId);
    need(p.keyId && !app.passwordCredentials.some((c) => c.keyId === p.keyId), 'A new, unique keyId is required');
    const cred = { keyId: p.keyId, displayName: p.displayName ?? null, hint: p.hint ?? null, startDateTime: p.startDateTime ?? ctx.now, endDateTime: p.endDateTime ?? null };
    app.passwordCredentials.push(cred);
    ctx.audit({
      activityDisplayName: CREDENTIALS_ACTIVITY, category: 'ApplicationManagement', operationType: 'Update',
      targetResources: [appTarget(app, [{ displayName: 'KeyDescription', oldValue: '', newValue: keyDescription(cred, 'Password') }])],
    });
    return { target: `${app.id}:${cred.keyId}` };
  },

  'application.removeOwner'(world, p, ctx) {
    const app = getApp(world, p.applicationId);
    const user = getUser(world, p.userId);
    need(app.owners.includes(user.id), `${user.displayName} is not an owner of ${app.displayName}`);
    app.owners = app.owners.filter((id) => id !== user.id);
    ctx.audit({
      activityDisplayName: 'Remove owner from application', category: 'ApplicationManagement', operationType: 'Unassign',
      targetResources: [userTarget(user), appTarget(app)],
    });
    return { target: app.id };
  },

  'servicePrincipal.removeAppRoleAssignment'(world, p, ctx) {
    const a = world.appRoleAssignments.find((x) => x.id === p.assignmentId);
    need(a, `Unknown app role assignment: ${p.assignmentId}`);
    world.appRoleAssignments = world.appRoleAssignments.filter((x) => x !== a);
    const sp = world.servicePrincipals.find((x) => x.id === a.principalId);
    const resource = world.servicePrincipals.find((x) => x.id === a.resourceId);
    const role = (resource?.appRoles ?? []).find((r) => r.id === a.appRoleId);
    ctx.audit({
      activityDisplayName: 'Remove app role assignment from service principal', category: 'ApplicationManagement', operationType: 'Unassign',
      targetResources: [
        sp ? spTarget(sp, [{ displayName: 'AppRole.Value', oldValue: role?.value ?? a.appRoleId, newValue: '' }]) : { id: a.principalId, displayName: a.principalId, type: 'ServicePrincipal', modifiedProperties: [] },
        ...(resource ? [spTarget(resource)] : []),
      ],
    });
    return { target: a.id };
  },

  /** Grant an application permission. Used by timeline effects (for example a merged PR). */
  'servicePrincipal.addAppRoleAssignment'(world, p, ctx) {
    const sp = getSp(world, p.servicePrincipalId);
    const resource = getSp(world, p.resourceId);
    const role = (resource.appRoles ?? []).find((r) => r.id === p.appRoleId);
    need(role, `Unknown app role ${p.appRoleId} on ${resource.displayName}`);
    need(!world.appRoleAssignments.some((a) => a.principalId === sp.id && a.resourceId === resource.id && a.appRoleId === role.id), `${sp.displayName} already has ${role.value}`);
    const a = { id: p.id ?? ctx.nextId('ara'), principalId: sp.id, principalDisplayName: sp.displayName, resourceId: resource.id, resourceDisplayName: resource.displayName, appRoleId: role.id, createdDateTime: ctx.now };
    world.appRoleAssignments.push(a);
    ctx.audit({
      activityDisplayName: 'Add app role assignment to service principal', category: 'ApplicationManagement', operationType: 'Assign',
      targetResources: [spTarget(sp, [{ displayName: 'AppRole.Value', oldValue: '', newValue: role.value }]), spTarget(resource)],
    });
    return { target: a.id };
  },

  'tenant.setUserConsent'(world, p, ctx) {
    need(p.policy in CONSENT_POLICIES, `Unknown consent policy: ${p.policy}`);
    const perms = world.authorizationPolicy.defaultUserRolePermissions;
    const old = perms.permissionGrantPoliciesAssigned;
    perms.permissionGrantPoliciesAssigned = [...CONSENT_POLICIES[p.policy]];
    ctx.audit({
      activityDisplayName: 'Update authorization policy',
      category: 'AuthorizationPolicy',
      operationType: 'Update',
      targetResources: [{
        id: world.authorizationPolicy.id, displayName: world.authorizationPolicy.displayName, type: 'Policy',
        modifiedProperties: [{ displayName: 'PermissionGrantPoliciesAssigned', oldValue: JSON.stringify(old), newValue: JSON.stringify(perms.permissionGrantPoliciesAssigned) }],
      }],
    });
    return { target: world.authorizationPolicy.id };
  },

  // ---------------- Identity Protection ----------------
  'riskyUser.confirmCompromised'(world, p, ctx) {
    const ru = getRiskyUser(world, p.userId);
    ru.riskState = 'confirmedCompromised';
    ru.riskLevel = 'high';
    ru.riskDetail = 'adminConfirmedUserCompromised';
    ru.riskLastUpdatedDateTime = ctx.now;
    ctx.audit({
      activityDisplayName: 'ConfirmAccountCompromised',
      category: 'Other',
      operationType: 'Update',
      loggedByService: 'Microsoft Entra ID Protection',
      targetResources: [userTarget(getUser(world, ru.id))],
    });
    return { target: ru.id };
  },

  'riskyUser.dismiss'(world, p, ctx) {
    const ru = getRiskyUser(world, p.userId);
    ru.riskState = 'dismissed';
    ru.riskLevel = 'none';
    ru.riskDetail = 'adminDismissedAllRiskForUser';
    ru.riskLastUpdatedDateTime = ctx.now;
    for (const d of world.riskDetections) {
      if (d.userId === ru.id && d.riskState === 'atRisk') {
        d.riskState = 'dismissed';
        d.riskDetail = 'adminDismissedAllRiskForUser';
        d.lastUpdatedDateTime = ctx.now;
      }
    }
    ctx.audit({
      activityDisplayName: 'DismissUser',
      category: 'Other',
      operationType: 'Update',
      loggedByService: 'Microsoft Entra ID Protection',
      targetResources: [userTarget(getUser(world, ru.id))],
    });
    return { target: ru.id };
  },

  // ---------------- Devices ----------------
  'device.setAccountEnabled'(world, p, ctx) {
    const d = getDevice(world, p.deviceObjectId);
    need(typeof p.enabled === 'boolean', 'enabled must be true or false');
    const old = d.accountEnabled;
    d.accountEnabled = p.enabled;
    ctx.audit({
      activityDisplayName: 'Update device',
      category: 'Device',
      operationType: 'Update',
      targetResources: [deviceTarget(d, [{ displayName: 'AccountEnabled', oldValue: `[${old}]`, newValue: `[${p.enabled}]` }])],
    });
    return { target: d.id };
  },

  'device.delete'(world, p, ctx) {
    const d = getDevice(world, p.deviceObjectId);
    world.devices = world.devices.filter((x) => x.id !== d.id);
    (world.deletedDevices ??= []).push(d);
    ctx.audit({
      activityDisplayName: 'Delete device',
      category: 'Device',
      operationType: 'Delete',
      targetResources: [deviceTarget(d)],
    });
    return { target: d.id };
  },

  // ---------------- Directory roles and Conditional Access state ----------------
  'role.removeAssignment'(world, p, ctx) {
    const a = world.roleAssignments.find((x) => x.id === p.assignmentId);
    need(a, `Unknown role assignment: ${p.assignmentId}`);
    world.roleAssignments = world.roleAssignments.filter((x) => x.id !== a.id);
    ctx.audit({
      activityDisplayName: 'Remove member from role',
      category: 'RoleManagement',
      operationType: 'Unassign',
      targetResources: roleTargets(world, a),
      additionalDetails: [{ key: 'AssignmentType', value: a.assignmentType }],
    });
    return { target: a.id };
  },

  'role.removeEligibility'(world, p, ctx) {
    const e = world.roleEligibilities.find((x) => x.id === p.eligibilityId);
    need(e, `Unknown role eligibility: ${p.eligibilityId}`);
    world.roleEligibilities = world.roleEligibilities.filter((x) => x.id !== e.id);
    ctx.audit({
      activityDisplayName: 'Remove eligible member from role in PIM completed (permanent)',
      category: 'RoleManagement',
      operationType: 'Unassign',
      loggedByService: 'PIM',
      targetResources: roleTargets(world, e),
    });
    return { target: e.id };
  },

  'ca.setState'(world, p, ctx) {
    const pol = getPolicy(world, p.policyId);
    need(CA_STATES.includes(p.state), `Unknown policy state: ${p.state}`);
    need(pol.state !== p.state, `Policy is already ${p.state}`);
    const old = pol.state;
    pol.state = p.state;
    pol.modifiedDateTime = ctx.now;
    ctx.audit({
      activityDisplayName: 'Update Conditional Access policy',
      category: 'Policy',
      operationType: 'Update',
      loggedByService: 'Conditional Access',
      targetResources: [policyTarget(pol, [{ displayName: 'State', oldValue: `"${old}"`, newValue: `"${p.state}"` }])],
    });
    return { target: pol.id };
  },

  // ---------------- Findings (flagged evidence) ----------------
  'finding.flag'(world, p, ctx) {
    need(FLAG_KINDS.includes(p.kind), `Unknown finding kind: ${p.kind}`);
    need(p.id !== undefined && p.id !== null && String(p.id) !== '', 'Finding id required');
    const key = `${p.kind}:${p.id}`;
    need(!world.flags.some((f) => f.key === key), 'Already flagged');
    world.flags.push({ key, kind: p.kind, id: String(p.id), label: p.label ?? key, flaggedAt: ctx.now });
    return { target: key };
  },

  /** Record (or clear) the responder's one-line reason for a flag. Not scored; shown in the debrief. */
  'finding.note'(world, p, ctx) {
    const key = `${p.kind}:${p.id}`;
    const f = world.flags.find((x) => x.key === key);
    need(f, 'Flag the evidence before adding a reason');
    const reason = String(p.reason ?? '').trim().slice(0, REASON_MAX);
    need(reason !== (f.reason ?? ''), 'Reason unchanged');
    f.reason = reason;
    return { target: key };
  },

  'finding.unflag'(world, p, ctx) {
    const key = `${p.kind}:${p.id}`;
    need(world.flags.some((f) => f.key === key), 'Not flagged');
    world.flags = world.flags.filter((f) => f.key !== key);
    return { target: key };
  },

  // ---------------- Tickets ----------------
  'ticket.comment'(world, p, ctx) {
    const t = getTicket(world, p.key);
    need(String(p.body ?? '').trim(), 'Comment cannot be empty');
    t.comments.push({ id: ctx.nextId('c'), author: ctx.actorId, body: p.body, createdDateTime: ctx.now });
    t.updatedDateTime = ctx.now;
    return { target: t.key };
  },

  'ticket.setStatus'(world, p, ctx) {
    const t = getTicket(world, p.key);
    need(t.status !== 'Closed', 'Ticket is closed');
    t.status = p.status;
    t.updatedDateTime = ctx.now;
    return { target: t.key };
  },

  'ticket.close'(world, p, ctx) {
    const t = getTicket(world, p.key);
    need(t.status !== 'Closed', 'Ticket is already closed');
    t.status = 'Closed';
    t.resolution = p.resolution ?? 'Resolved';
    t.closureNotes = p.notes ?? '';
    t.updatedDateTime = ctx.now;
    t.closedDateTime = ctx.now;
    return { target: t.key };
  },

  // ---------------- Chat ----------------
  'chat.post'(world, p, ctx) {
    const c = getChannel(world, p.channelId);
    need(String(p.text ?? '').trim(), 'Message cannot be empty');
    world.chat.messages.push({ id: ctx.nextId('m'), channelId: c.id, from: ctx.actorId, text: p.text, createdDateTime: ctx.now });
    return { target: c.id };
  },

  // ---------------- Code review ----------------
  'pr.comment'(world, p, ctx) {
    const pr = getPr(world, p.number);
    need(String(p.body ?? '').trim(), 'Comment cannot be empty');
    pr.comments.push({ id: ctx.nextId('prc'), author: ctx.actorId, body: p.body, createdDateTime: ctx.now });
    return { target: String(pr.number) };
  },

  'pr.approve'(world, p, ctx) {
    const pr = getPr(world, p.number);
    need(pr.state === 'open', `PR #${pr.number} is ${pr.state}`);
    pr.reviews.push({ id: ctx.nextId('rv'), author: ctx.actorId, state: 'APPROVED', body: p.body ?? '', createdDateTime: ctx.now });
    return { target: String(pr.number) };
  },

  'pr.requestChanges'(world, p, ctx) {
    const pr = getPr(world, p.number);
    need(pr.state === 'open', `PR #${pr.number} is ${pr.state}`);
    need(String(p.body ?? '').trim(), 'Explain what needs to change');
    pr.reviews.push({ id: ctx.nextId('rv'), author: ctx.actorId, state: 'CHANGES_REQUESTED', body: p.body, createdDateTime: ctx.now });
    return { target: String(pr.number) };
  },

  'pr.merge'(world, p, ctx) {
    const pr = getPr(world, p.number);
    need(pr.state === 'open', `PR #${pr.number} is ${pr.state}`);
    pr.state = 'merged';
    pr.mergedBy = ctx.actorId;
    pr.mergedDateTime = ctx.now;
    pr.effectErrors = (pr.effects ?? []).map((effect) => ctx.applyEffect(effect)).filter(Boolean);
    return { target: String(pr.number) };
  },

  'pr.close'(world, p, ctx) {
    const pr = getPr(world, p.number);
    need(pr.state === 'open', `PR #${pr.number} is ${pr.state}`);
    if (String(p.body ?? '').trim()) {
      pr.comments.push({ id: ctx.nextId('prc'), author: ctx.actorId, body: p.body, createdDateTime: ctx.now });
    }
    pr.state = 'closed';
    pr.closedBy = ctx.actorId;
    pr.closedDateTime = ctx.now;
    return { target: String(pr.number) };
  },
};

/** Investigative "view" actions don't change state but are logged so the grader can see what was reviewed. */
export function isViewAction(type) {
  return type.startsWith('view.');
}
