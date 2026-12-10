// World state: a deep clone of the scenario seed that only action handlers and timeline events mutate.
// Apps read it through the selectors below, which hand out copies, so an app cannot mutate state by accident.

const byTimeDesc = (field) => (a, b) => String(b[field]).localeCompare(String(a[field]));

export function createWorld(seed) {
  const s = structuredClone(seed);
  return {
    org: s.org ?? { displayName: 'Fictional Org', domain: 'example.test' },
    responder: s.responder ?? { id: 'responder', displayName: 'You', userPrincipalName: 'responder@example.test' },
    people: s.people ?? [],
    users: (s.users ?? []).map((u) => ({ authenticationMethods: [], ...u })),
    groups: (s.groups ?? []).map((g) => ({ members: [], ...g })),
    conditionalAccessPolicies: s.conditionalAccessPolicies ?? [],
    signIns: (s.signIns ?? []).slice().sort(byTimeDesc('createdDateTime')),
    directoryAudits: (s.directoryAudits ?? []).slice().sort(byTimeDesc('activityDateTime')),
    tickets: (s.tickets ?? []).map((t) => ({ comments: [], ...t })),
    chat: {
      channels: s.chat?.channels ?? [],
      messages: s.chat?.messages ?? [],
    },
    pullRequests: (s.pullRequests ?? []).map((p) => ({ comments: [], reviews: [], ...p })),
    // Enterprise applications (microsoft.graph.servicePrincipal) and delegated consent
    // (microsoft.graph.oAuth2PermissionGrant), plus the tenant's user-consent setting
    // (microsoft.graph.authorizationPolicy).
    servicePrincipals: (s.servicePrincipals ?? []).map((sp) => ({ accountEnabled: true, replyUrls: [], tags: [], ...sp })),
    oauth2PermissionGrants: s.oauth2PermissionGrants ?? [],
    // App registrations (microsoft.graph.application) with their owners and credentials
    // (passwordCredential = client secret, keyCredential = certificate), and application permissions
    // granted to service principals (microsoft.graph.appRoleAssignment, resolved against the resource
    // service principal's appRoles).
    applications: (s.applications ?? []).map((a) => ({ owners: [], passwordCredentials: [], keyCredentials: [], ...a })),
    appRoleAssignments: s.appRoleAssignments ?? [],
    // Identity Protection (microsoft.graph.riskDetection, microsoft.graph.riskyUser) and
    // registered/joined devices (microsoft.graph.device).
    riskDetections: (s.riskDetections ?? []).slice().sort(byTimeDesc('detectedDateTime')),
    riskyUsers: s.riskyUsers ?? [],
    devices: (s.devices ?? []).map((d) => ({ accountEnabled: true, registeredOwners: [], ...d })),
    // Evidence the responder has flagged as a finding ({ key: 'kind:id', kind, id, label, flaggedAt }).
    flags: [],
    // Directory roles (microsoft.graph.unifiedRoleDefinition), active assignments
    // (unifiedRoleAssignment / PIM-activated instances) and PIM eligibilities (unifiedRoleEligibilitySchedule).
    roleDefinitions: s.roleDefinitions ?? [],
    roleAssignments: s.roleAssignments ?? [],
    roleEligibilities: s.roleEligibilities ?? [],
    authorizationPolicy: s.authorizationPolicy ?? {
      id: 'authorizationPolicy',
      displayName: 'Authorization Policy',
      defaultUserRolePermissions: { permissionGrantPoliciesAssigned: ['managePermissionGrantsForSelf.microsoft-user-default-legacy'] },
    },
  };
}

/** Graph permission grant policy ids for each user-consent option in the console. */
export const CONSENT_POLICIES = {
  all: ['managePermissionGrantsForSelf.microsoft-user-default-legacy'],
  verifiedLow: ['managePermissionGrantsForSelf.microsoft-user-default-low'],
  none: [],
};
export function consentPolicyKey(policy) {
  const assigned = policy?.defaultUserRolePermissions?.permissionGrantPoliciesAssigned ?? [];
  if (assigned.some((p) => p.endsWith('microsoft-user-default-legacy'))) return 'all';
  if (assigned.some((p) => p.endsWith('microsoft-user-default-low'))) return 'verifiedLow';
  return 'none';
}

const copy = (v) => (v === undefined ? undefined : structuredClone(v));

export function createSelectors(world) {
  const findUser = (id) => world.users.find((u) => u.id === id);
  const findGroup = (id) => world.groups.find((g) => g.id === id);
  const findPerson = (id) => world.people.find((p) => p.id === id);
  const findSp = (id) => world.servicePrincipals.find((sp) => sp.id === id || sp.appId === id);

  return {
    org: () => copy(world.org),
    responder: () => copy(world.responder),
    people: () => copy(world.people),
    person: (id) => copy(findPerson(id)),

    users: () => copy(world.users),
    user: (id) => copy(findUser(id)),
    groups: () => copy(world.groups),
    group: (id) => copy(findGroup(id)),
    groupsForUser: (userId) => copy(world.groups.filter((g) => g.members.includes(userId))),

    policies: () => copy(world.conditionalAccessPolicies),
    policy: (id) => copy(world.conditionalAccessPolicies.find((p) => p.id === id)),

    signIns: () => copy(world.signIns),
    signIn: (id) => copy(world.signIns.find((s) => s.id === id)),
    signInsForUser: (userId) => copy(world.signIns.filter((s) => s.userId === userId)),
    /**
     * Graph user.signInActivity: last interactive, non-interactive and successful sign-in. Computed from
     * the sign-in log (so it follows live activity) and combined with an optional seeded
     * user.signInActivity for history older than the seeded logs.
     */
    signInActivity(userId) {
      const seeded = findUser(userId)?.signInActivity ?? {};
      const mine = world.signIns.filter((s) => s.userId === userId);
      const latest = (rows, seed) => [...rows.map((s) => s.createdDateTime), seed].filter(Boolean)
        .reduce((m, iso) => (!m || Date.parse(iso) > Date.parse(m) ? iso : m), null);
      return {
        lastSignInDateTime: latest(mine.filter((s) => s.isInteractive !== false), seeded.lastSignInDateTime),
        lastNonInteractiveSignInDateTime: latest(mine.filter((s) => s.isInteractive === false), seeded.lastNonInteractiveSignInDateTime),
        lastSuccessfulSignInDateTime: latest(mine.filter((s) => s.status?.errorCode === 0), seeded.lastSuccessfulSignInDateTime),
      };
    },

    audits: () => copy(world.directoryAudits),
    audit: (id) => copy(world.directoryAudits.find((a) => a.id === id)),

    tickets: () => copy(world.tickets),
    ticket: (key) => copy(world.tickets.find((t) => t.key === key)),

    channels: () => copy(world.chat.channels),
    messages: (channelId) => copy(world.chat.messages.filter((m) => m.channelId === channelId)),
    allMessages: () => copy(world.chat.messages),

    pullRequests: () => copy(world.pullRequests),
    pullRequest: (number) => copy(world.pullRequests.find((p) => String(p.number) === String(number))),

    servicePrincipals: () => copy(world.servicePrincipals),
    servicePrincipal: (id) => copy(findSp(id)),
    grants: () => copy(world.oauth2PermissionGrants),
    grantsFor: (spId) => copy(world.oauth2PermissionGrants.filter((g) => g.clientId === spId)),
    grantsForUser: (userId) => copy(world.oauth2PermissionGrants.filter((g) => g.principalId === userId)),
    authorizationPolicy: () => copy(world.authorizationPolicy),

    applications: () => copy(world.applications),
    application: (id) => copy(world.applications.find((a) => a.id === id || a.appId === id)),
    appRoleAssignments: () => copy(world.appRoleAssignments),
    appRoleAssignmentsFor: (spId) => copy(world.appRoleAssignments.filter((a) => a.principalId === spId)),
    /** The app role (application permission) an assignment refers to, from the resource's appRoles. */
    appRole: (resourceId, appRoleId) => copy((findSp(resourceId)?.appRoles ?? []).find((r) => r.id === appRoleId)),

    riskDetections: () => copy(world.riskDetections),
    riskDetection: (id) => copy(world.riskDetections.find((r) => r.id === id)),
    riskDetectionsForUser: (userId) => copy(world.riskDetections.filter((r) => r.userId === userId)),
    riskDetectionsForSignIn: (signInId) => copy(world.riskDetections.filter((r) => r.requestId === signInId)),
    riskyUsers: () => copy(world.riskyUsers),
    riskyUser: (id) => copy(world.riskyUsers.find((r) => r.id === id)),
    devices: () => copy(world.devices),
    device: (id) => copy(world.devices.find((d) => d.id === id)),
    devicesForUser: (userId) => copy(world.devices.filter((d) => d.registeredOwners.includes(userId))),
    flags: () => copy(world.flags),
    isFlagged: (kind, id) => world.flags.some((f) => f.key === `${kind}:${id}`),

    roles: () => copy(world.roleDefinitions),
    role: (id) => copy(world.roleDefinitions.find((r) => r.id === id)),
    roleAssignments: () => copy(world.roleAssignments),
    roleEligibilities: () => copy(world.roleEligibilities),
    assignmentsFor: (roleId) => copy(world.roleAssignments.filter((a) => a.roleDefinitionId === roleId)),
    eligibilitiesFor: (roleId) => copy(world.roleEligibilities.filter((e) => e.roleDefinitionId === roleId)),
    assignmentsForPrincipal: (principalId) => copy(world.roleAssignments.filter((a) => a.principalId === principalId)),
    eligibilitiesForPrincipal: (principalId) => copy(world.roleEligibilities.filter((e) => e.principalId === principalId)),
    consentPolicy: () => consentPolicyKey(world.authorizationPolicy),

    /** Resolve any directory object or persona id to a display name. */
    nameOf(id) {
      if (id === world.responder.id || id === 'responder') return world.responder.displayName;
      if (id === 'All') return 'All users';
      return findUser(id)?.displayName ?? findGroup(id)?.displayName ?? findSp(id)?.displayName
        ?? world.devices.find((d) => d.id === id)?.displayName ?? findPerson(id)?.displayName ?? id;
    },
  };
}
