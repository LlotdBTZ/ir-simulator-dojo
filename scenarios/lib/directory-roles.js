// Shared helper for scenario authors: a standard set of directory role definitions
// (microsoft.graph.unifiedRoleDefinition) and builders for active role assignments and PIM
// eligibilities. Pure data helpers: scenario default exports stay plain data.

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

/** Role definition ids by short key (deterministic, fictional ids). */
export const ROLE = {
  globalAdmin: gid('role:global-administrator'),
  privilegedRoleAdmin: gid('role:privileged-role-administrator'),
  securityAdmin: gid('role:security-administrator'),
  userAdmin: gid('role:user-administrator'),
  helpdeskAdmin: gid('role:helpdesk-administrator'),
  exchangeAdmin: gid('role:exchange-administrator'),
  directorySync: gid('role:directory-synchronization-accounts'),
};

export const roleDefinitions = [
  { id: ROLE.globalAdmin, displayName: 'Global Administrator', description: 'Can manage all aspects of the directory and the services that use directory identities.', isBuiltIn: true, isPrivileged: true },
  { id: ROLE.privilegedRoleAdmin, displayName: 'Privileged Role Administrator', description: 'Can manage role assignments and all aspects of Privileged Identity Management, including assigning Global Administrator.', isBuiltIn: true, isPrivileged: true },
  { id: ROLE.securityAdmin, displayName: 'Security Administrator', description: 'Can read security information and reports, and manage security configuration.', isBuiltIn: true, isPrivileged: true },
  { id: ROLE.userAdmin, displayName: 'User Administrator', description: 'Can manage all aspects of users and groups, including resetting passwords for limited admins.', isBuiltIn: true, isPrivileged: true },
  { id: ROLE.helpdeskAdmin, displayName: 'Helpdesk Administrator', description: 'Can reset passwords for non-administrators and Helpdesk Administrators.', isBuiltIn: true, isPrivileged: true },
  { id: ROLE.exchangeAdmin, displayName: 'Exchange Administrator', description: 'Can manage all aspects of the mail service.', isBuiltIn: true, isPrivileged: false },
  { id: ROLE.directorySync, displayName: 'Directory Synchronization Accounts', description: 'Only used by the directory synchronization service.', isBuiltIn: true, isPrivileged: true },
];

/** An active role assignment. type: 'Assigned' (standing) or 'Activated' (PIM, time-bound). */
export function assignment(key, principalId, roleId, { type = 'Assigned', start = '2025-01-06T15:00:00Z', end = null } = {}) {
  return { id: gid(`ra:${key}`), principalId, roleDefinitionId: roleId, directoryScopeId: '/', assignmentType: type, startDateTime: start, endDateTime: end };
}

/** A PIM eligibility (the principal can activate the role on demand). */
export function eligibility(key, principalId, roleId, { start = '2025-01-06T15:00:00Z', end = null } = {}) {
  return { id: gid(`re:${key}`), principalId, roleDefinitionId: roleId, directoryScopeId: '/', startDateTime: start, endDateTime: end };
}

/** Baseline roles most scenarios share: break-glass GA, the responder's Security Administrator, helpdesk and messaging roles. */
export function baselineRoles({ breakGlass, responder, sam, jordan }) {
  return {
    roleDefinitions,
    roleAssignments: [
      assignment('baseline:bg-ga', breakGlass, ROLE.globalAdmin, { start: '2021-11-02T16:00:00Z' }),
      assignment('baseline:you-secadmin', responder, ROLE.securityAdmin),
      assignment('baseline:jordan-helpdesk', jordan, ROLE.helpdeskAdmin),
    ],
    roleEligibilities: [
      eligibility('baseline:sam-exchange', sam, ROLE.exchangeAdmin, { end: '2026-12-31T23:59:59Z' }),
      eligibility('baseline:sam-useradmin', sam, ROLE.userAdmin, { end: '2026-12-31T23:59:59Z' }),
    ],
  };
}
