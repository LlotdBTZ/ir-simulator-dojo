# Scenario authoring guide

A scenario is a single ES module in `/scenarios` whose **default export is plain data**: no functions, because the loader `structuredClone`s it. The module itself may use helper code to *build* that data (generate a week of sign-ins, deterministic GUIDs, and so on). `scenarios/mfa-fatigue.js`, `scenarios/oauth-consent-phishing.js`, `scenarios/token-theft.js` and `scenarios/privilege-escalation.js` are the reference implementations. Shared data helpers live in `scenarios/lib/` (for example `directory-roles.js`, which provides standard role definitions and builders for role assignments and PIM eligibilities).

Adding a scenario never requires engine changes. The engine provides a fixed vocabulary of **actions** (what the responder can do), **events** (what the world does to the responder), and **matchers** (how the timeline and grader recognize actions). A scenario composes those.

```
scenarios/
  index.js          registry: { id, title, summary, difficulty, estMinutes, tags, load: () => import('./x.js') }
  mfa-fatigue.js    export default { id, title, briefing, objectives, clock, seed, timeline, answerKey }
```

## Top-level shape

```js
export default {
  id: 'mfa-fatigue',                       // unique, URL-safe
  title: 'MFA fatigue → compromised account',
  summary: '…',                            // one or two sentences for the landing card
  difficulty: 'Intermediate',
  estMinutes: 20,
  tags: ['Identity', 'MFA fatigue'],
  briefing: ['paragraph', 'paragraph'],    // shown before the start; don't give the answer away
  objectives: ['Triage the ticket…', '…'], // neutral goals, not the required actions
  clock: {
    start: '2026-04-14T12:02:00Z',         // sim t = 0 (ISO 8601)
    tz: 'America/New_York',                // display time zone for every timestamp
  },
  seed: { … },                             // initial world state (below)
  timeline: [ … ],                         // events (below)
  answerKey: { … },                        // grading (below)
};
```

## `seed`: the world at t = 0

Identity objects use **Microsoft Graph resource shapes and field names**. Only `id` is strictly required on each object, but the apps display the fields shown here.

```js
seed: {
  org: { displayName: 'Kestrel Ridge Logistics', domain: 'kestrelridge.example', tenantId: '…' },

  // Who "you" are. Actions you take are attributed to this identity in audit logs.
  responder: { id: 'responder', displayName: 'IR On-call (you)', userPrincipalName: 'ir.oncall@…', ipAddress: '192.0.2.25' },

  // Chat/ticket personas. `id` is what timeline events use in `from`.
  // An optional `app` makes audit entries show an application actor instead of a user (e.g. a CI pipeline).
  people: [{ id: 'sam', displayName: 'Sam Reyes', title: 'Systems Engineer', color: '#0d9488', userId: '<user id>' }],

  // microsoft.graph.user + an embedded authenticationMethods[] array
  users: [{
    id, userPrincipalName, displayName, jobTitle, department, accountEnabled,
    lastPasswordChangeDateTime, signInSessionsValidFromDateTime, manager,
    authenticationMethods: [
      { id, '@odata.type': '#microsoft.graph.passwordAuthenticationMethod' },              // cannot be deleted
      { id, '@odata.type': '#microsoft.graph.microsoftAuthenticatorAuthenticationMethod',
        displayName: 'Pixel 7', deviceTag, phoneAppVersion, createdDateTime },
      { id, '@odata.type': '#microsoft.graph.phoneAuthenticationMethod', phoneNumber, phoneType },
    ],
  }],

  // microsoft.graph.group + members[] (user ids). isManagedByCode shows an IaC warning in the UI.
  groups: [{ id, displayName, description, securityEnabled: true, members: [], isManagedByCode: true }],

  // microsoft.graph.conditionalAccessPolicy
  conditionalAccessPolicies: [{
    id, displayName, state: 'enabled' | 'disabled' | 'enabledForReportingButNotEnforced',
    conditions: {
      users: { includeUsers: ['All'], excludeUsers: [], includeGroups: [], excludeGroups: ['<group id>'] },
      applications: { includeApplications: ['All'] },
      clientAppTypes: ['all'], signInRiskLevels: [], userRiskLevels: [], locations: null,
    },
    grantControls: { operator: 'OR', builtInControls: ['mfa'] },
  }],

  // microsoft.graph.signIn (sorted newest-first automatically)
  signIns: [{
    id, createdDateTime, userId, userDisplayName, userPrincipalName,
    appDisplayName, resourceDisplayName, clientAppUsed, ipAddress, isInteractive,
    location: { city, state, countryOrRegion, geoCoordinates: { latitude, longitude } },
    status: { errorCode: 500121, failureReason, additionalDetails },
    riskLevelDuringSignIn: 'none' | 'low' | 'medium' | 'high', riskState, riskEventTypes_v2: ['unlikelyTravel'],
    conditionalAccessStatus: 'success' | 'failure' | 'notApplied',
    deviceDetail: { deviceId, displayName, operatingSystem, browser, isCompliant, isManaged, trustType },
    appliedConditionalAccessPolicies: [{ id, displayName, enforcedGrantControls: ['Mfa'], result: 'reportOnlyFailure' }],
    authenticationDetails: [{ authenticationStepDateTime, authenticationMethod, authenticationMethodDetail, succeeded, authenticationStepResultDetail }],
    authenticationRequirement: 'multiFactorAuthentication',
  }],
  // Service principal sign-ins (an app using its own credential, no user; beta signIn properties):
  //   { ..., userId: null, userDisplayName: null, signInEventTypes: ['servicePrincipal'], servicePrincipalId, servicePrincipalName,
  //     clientCredentialType: 'clientSecret' | 'certificate', servicePrincipalCredentialKeyId: '<keyId>', servicePrincipalCredentialThumbprint,
  //     isInteractive: false, authenticationDetails: [], appliedConditionalAccessPolicies: [] }
  // The sign-in log offers a "Service principal" sign-in type, and links the credential key ID to the app's credentials.
  // Optional beta properties: authenticationProtocol ('deviceCode', 'ropc', ...) and originalTransferMethod ('deviceCodeFlow'):
  // shown in the details, and the log offers an Authentication protocol filter when any record has one.

  // Authentication methods live on the user (authenticationMethods). A Temporary Access Pass is
  //   { id, '@odata.type': '#microsoft.graph.temporaryAccessPassAuthenticationMethod', createdDateTime, startDateTime,
  //     lifetimeInMinutes /* 10–43200 */, isUsableOnce, isUsable: true, methodUsabilityReason: 'EnabledByPolicy' }
  // The console shows its lifetime and use, and whether it is active (until when) at the sim time. Delete it with authMethod.delete.

  // Users may carry lifecycle fields: employeeType, employeeHireDate, employeeLeaveDateTime (past = left, future = leaving),
  // and a seeded signInActivity: { lastSignInDateTime, lastSuccessfulSignInDateTime, ... } for history older than the
  // seeded sign-ins. The console computes signInActivity from the log and keeps the later of the two.

  // microsoft.graph.directoryAudit
  directoryAudits: [{
    id, activityDateTime, activityDisplayName: 'User registered security info', category, loggedByService,
    operationType, result: 'success', resultReason,
    initiatedBy: { user: { displayName, userPrincipalName, ipAddress } },   // or { app: { displayName } }
    targetResources: [{ id, displayName, type: 'User', userPrincipalName, modifiedProperties: [{ displayName, oldValue, newValue }] }],
    additionalDetails: [{ key, value }],
  }],

  tickets: [{ key: 'HD-4119', type, summary, description, status, priority, reporter, assignee: 'jordan' | 'responder', labels, createdDateTime, updatedDateTime, comments: [] }],

  chat: {
    channels: [
      { id: 'it-ops', name: '#it-ops', kind: 'channel', topic: '…' },
      { id: 'dm-dev', name: 'Dev Kapoor', kind: 'dm', with: 'dev' },   // `with` = persona id
    ],
    messages: [{ id, channelId, from: '<persona id>', text, createdDateTime }],  // history before t = 0
  },

  pullRequests: [],   // usually opened by a timeline event instead

  // microsoft.graph.servicePrincipal (enterprise applications). requestedScopes is a simulator
  // convenience: the delegated permissions the app asks for (shown in the console and used by admin consent).
  servicePrincipals: [{
    id, appId, displayName, publisherName, verifiedPublisher: { displayName } | null,
    appOwnerOrganizationId,            // different from org.tenantId = "External tenant"
    accountEnabled: true, signInAudience: 'AzureADMultipleOrgs', homepage, replyUrls: [], requestedScopes: ['Mail.Read'],
  }],

  // microsoft.graph.oAuth2PermissionGrant (delegated consent)
  oauth2PermissionGrants: [{ id, clientId: '<app service principal id>', consentType: 'Principal' | 'AllPrincipals',
                             principalId: '<user id>' | null, resourceId: '<resource service principal id>', scope: 'User.Read Mail.Read' }],

  // microsoft.graph.authorizationPolicy: the tenant user-consent setting. Omit for the default (users may consent to any app).
  // Conditional Access policies may set conditions.authenticationFlows: { transferMethods: 'deviceCodeFlow' | 'authenticationTransfer' }
  // (conditionalAccessAuthenticationFlows); appliedConditionalAccessPolicies results can be 'reportOnlyFailure' etc.
  // microsoft.graph.riskDetection (Identity Protection). requestId links a detection to the sign-in that triggered it;
  // additionalInfo is a simulator convenience shown as a note in the detection detail.
  riskDetections: [{ id, riskEventType: 'unlikelyTravel' | 'anomalousToken' | 'unfamiliarFeatures', riskLevel, riskState: 'atRisk',
                     detectionTimingType: 'realtime' | 'offline', activity: 'signin', ipAddress, location, activityDateTime, detectedDateTime,
                     userId, userPrincipalName, userDisplayName, requestId: '<signIn id>', source: 'IdentityProtection', additionalInfo }],

  // microsoft.graph.riskyUser: id is the user's id
  riskyUsers: [{ id: '<user id>', userPrincipalName, userDisplayName, riskLevel, riskState: 'atRisk', riskDetail: 'none', riskLastUpdatedDateTime }],

  // microsoft.graph.device: trustType 'AzureAd' (joined) | 'ServerAd' (hybrid joined) | 'Workplace' (registered)
  devices: [{ id, deviceId, displayName, operatingSystem, operatingSystemVersion, trustType, accountEnabled, isCompliant, isManaged,
              registrationDateTime, approximateLastSignInDateTime, registeredOwners: ['<user id>'] }],

  // App registrations (microsoft.graph.application). keyId is what service principal sign-ins record.
  applications: [{ id, appId: '<matches a servicePrincipal.appId>', displayName, description, createdDateTime, owners: ['<user id>'],
    passwordCredentials: [{ keyId, displayName, hint: 'Qv8' /* first 3 characters */, startDateTime, endDateTime }],   // client secrets
    keyCredentials: [{ keyId, displayName, type: 'AsymmetricX509Cert', usage: 'Verify', customKeyIdentifier: '<thumbprint>', startDateTime, endDateTime }] }],
  // Application permissions (microsoft.graph.appRoleAssignment), resolved against the resource service
  // principal's appRoles: give the resource (e.g. Microsoft Graph) appRoles: [{ id, value: 'Mail.Read', displayName, description }].
  appRoleAssignments: [{ id, principalId: '<app service principal id>', resourceId: '<resource service principal id>', appRoleId, createdDateTime }],

  // Directory roles: definitions (unifiedRoleDefinition), active assignments (standing 'Assigned' or
  // PIM 'Activated' with an end time) and PIM eligibilities. scenarios/lib/directory-roles.js has builders.
  roleDefinitions: [{ id, displayName, description, isBuiltIn: true, isPrivileged: true }],
  roleAssignments: [{ id, principalId: '<user id>', roleDefinitionId, directoryScopeId: '/', assignmentType: 'Assigned' | 'Activated', startDateTime, endDateTime: null }],
  roleEligibilities: [{ id, principalId, roleDefinitionId, directoryScopeId: '/', startDateTime, endDateTime: null }],

  authorizationPolicy: { id: 'authorizationPolicy', displayName: 'Authorization Policy',
    defaultUserRolePermissions: { permissionGrantPoliciesAssigned: ['managePermissionGrantsForSelf.microsoft-user-default-legacy'] } },
}
```

**Fiction rules:** use only RFC 5737 documentation IPs (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), a `.example` domain, invented people and companies, and phone numbers in the `555-01xx` range.

**Determinism:** don't use `Math.random()` or `Date.now()` when building the seed. Tests and deep links rely on identical ids every load. `mfa-fatigue.js` shows a tiny deterministic `gid(label)` GUID helper.

## `timeline`: what happens to the responder

Two kinds of events:

```js
timeline: [
  // Scheduled: fires when sim time reaches `at` (seconds after clock.start)
  { id: 'ticket-opened', at: 0, type: 'ticket.create', ticket: { key: 'HD-4127', summary, description, priority, reporter, assignee: 'responder', labels } },
  { id: 'dev-dm-1', at: 50, type: 'chat.message', channel: 'dm-dev', from: 'dev', text: 'Can you turn her back on?' },

  // `unless`: dropped at fire time if the responder already did something matching
  { id: 'dev-dm-2', at: 330, type: 'chat.message', channel: 'dm-dev', from: 'dev', text: 'Any update?',
    unless: { type: 'chat.post', target: 'dm-dev' } },

  // Triggered: scheduled `delay` seconds after a responder action matching `on` (once by default)
  { id: 'sam-merge', on: { type: 'pr.approve' }, delay: 10, type: 'pr.merge', number: 214, from: 'sam' },
]
```

| Event `type` | Fields | Effect |
|---|---|---|
| `ticket.create` | `ticket` | Adds a ticket (status defaults to `Open`) |
| `ticket.comment` | `key`, `from`, `text` | Persona comments on a ticket |
| `chat.message` | `channel`, `from`, `text` | Persona posts in a channel or DM |
| `pr.open` | `pr` (see below) | Opens a pull request |
| `pr.comment` | `number`, `from`, `text` | Persona comments on a PR |
| `pr.merge` / `pr.close` | `number`, `from` | Persona merges (applies `pr.effects`) or closes an open PR |
| `notify` | `notify`, `app`, `route` | Toast only (reminders) |
| `signIn.add` | `signIn`, `variants` | Adds a sign-in to the log at the current sim time, quietly (no toast) |
| `effect` | `from`, `effects` | Someone other than the responder changes the world, quietly: each effect is `{ type: '<action type>', ...payload }` run as `from` (a person in `seed.people`), writing the same audit entries. Typical use: the attacker re-adding a credential, `on` a responder action, with `unless` |

Every event may also set `notify` (toast title override), `app` (which badge to bump) and `route` (where the toast links).

### Background sign-ins that react to the response

The attacker doesn't stop when the ticket opens. A `signIn.add` event logs another attempt, and its outcome depends on what the responder has done by the time it fires:

```js
{ id: 'attacker-retry-1', at: 360, type: 'signIn.add',
  signIn: failedRecord,                       // base outcome: no variant matched
  variants: [                                 // first match wins
    { if: enabledUser, unless: sessionsRevoked, signIn: tokenReplaySuccess },
    { if: enabledUser, signIn: wrongPassword },
    { if: deviceDeleted, skip: true },        // the attempt never happens
  ] }
```

- `if` and `unless` are ordinary matchers over the action log so far. Use `latest: true` for anything the responder can undo (enabling or disabling an account, app or device), so the variant follows the current state.
- Variants also see timeline events that have already fired, as `{ type: 'event', target: '<event id>' }`. Use this when a persona changes the world, for example `unless: { type: 'event', target: 'sam-merge' }` when a merged PR puts the user back in an MFA exclusion. PR effects don't appear in the responder's action log, so an action matcher can't see them. The loader only allows `event` matchers in variants, and checks that the id exists.
- Cover every real containment step. If a required action, such as turning a CA policy back on or resetting a password, would stop the attacker in reality, give it a variant. Otherwise a correct response still loses attacker-access points.
- Model token revocation the way Microsoft Entra does. Revoking sessions revokes every refresh token. An admin password reset revokes tokens issued to public clients (browser sessions, device tokens), but not tokens held by a confidential client such as a malicious web app. Microsoft Learn's "Refresh tokens in the Microsoft identity platform" page has the full table. Every variant needs an `if`; the base `signIn` is the fallback.
- A variant's `signIn` is deep-merged over the base record, so it only needs the fields that differ (usually `status`, `conditionalAccessStatus` and `authenticationDetails`).
- `createdDateTime` and every `authenticationStepDateTime` are set to the moment the event fires. The id defaults to `si-live-<event id>`.
- Use real Entra error codes for failures. The bundled scenarios use 50057 (account disabled), 50126 (bad password), 50074 (MFA required), 50173 (grant revoked), 65001 (no consent), 7000112 (app disabled) and 135011 (device disabled).
- These records are not in the scenario's evidence up front, so flagging one is neutral: it scores nothing and costs nothing.
- To make a successful attempt cost points, list the event ids in `answerKey.attackerAccess` (below). Pick outcomes so that a complete response makes every later attempt fail, and time the first attempt so a player who investigates before containing still has a fair window (the bundled scenarios use 6 and 12 sim-minutes).

A pull request declares what merging it *does* to the world through `effects`, using the same action handlers as the responder:

```js
pr: {
  number: 214, repo: 'kestrel-ridge/identity-infra', title, author: 'sam', head, base: 'main',
  labels, reviewers: ['responder'], description /* markdown */,
  checks: [{ name: 'terraform plan', status: 'success', summary, output }],
  files: [{ path, additions, deletions, diff /* unified diff text */ }],
  effects: [{ type: 'group.addMember', groupId: '<CA-Exclude-MFA>', userId: '<victim>', actor: 'terraform' }],
}
```

If an effect can't apply when the PR merges (for example, its target was already deleted), the world is left unchanged and the reason is recorded in the PR's `effectErrors`; it never crashes the run.

## Actions (the responder's vocabulary)

Every responder action is logged as `{ seq, t, at, wall, type, target, payload }`. The `target` is what matchers compare against.

| Action `type` | Payload | `target` |
|---|---|---|
| `user.setAccountEnabled` | `userId, enabled` | user id |
| `servicePrincipal.setAccountEnabled` | `servicePrincipalId, enabled` | service principal id |
| `servicePrincipal.delete` | `servicePrincipalId` (also removes its grants) | service principal id |
| `servicePrincipal.grantAdminConsent` | `servicePrincipalId` (creates an `AllPrincipals` grant) | service principal id |
| `oauth2Grant.delete` | `grantId` | grant id |
| `tenant.setUserConsent` | `policy: 'all' \| 'verifiedLow' \| 'none'` | `authorizationPolicy` |
| `riskyUser.confirmCompromised` | `userId` | user id |
| `riskyUser.dismiss` | `userId` (also dismisses the user's open detections) | user id |
| `device.setAccountEnabled` | `deviceObjectId, enabled` | device object id |
| `device.delete` | `deviceObjectId` | device object id |
| `role.removeAssignment` | `assignmentId` | role assignment id |
| `application.removePassword` / `application.removeKey` | `applicationId, keyId` (client secret / certificate) | `<application id>:<keyId>` |
| `application.removeOwner` | `applicationId, userId` | application id |
| `servicePrincipal.removeAppRoleAssignment` | `assignmentId` | app role assignment id |
| `application.addPassword`, `servicePrincipal.addAppRoleAssignment` | for `effect` events and PR `effects` only (not offered in the UI) | `<application id>:<keyId>` / assignment id |
| `role.removeEligibility` | `eligibilityId` | role eligibility id |
| `ca.setState` | `policyId, state: 'enabled' \| 'disabled' \| 'enabledForReportingButNotEnforced'` | policy id |
| `user.resetPassword` | `userId, forceChangePasswordNextSignIn` | user id |
| `user.revokeSessions` | `userId` | user id |
| `authMethod.delete` | `userId, methodId` | method id |
| `group.addMember` / `group.removeMember` | `groupId, userId` | group id |
| `ca.addExclusion` / `ca.removeExclusion` | `policyId, userId` or `groupId` | policy id |
| `finding.flag` / `finding.unflag` | `kind, id, label` | `kind:id` (matched against `answerKey.findings[].targets` and `decoys`) |
| `finding.note` | `kind, id, reason` (one line, max 160 chars; not scored) | `kind:id` |
| `ticket.comment` | `key, body` | ticket key |
| `ticket.setStatus` | `key, status` | ticket key |
| `ticket.close` | `key, resolution, notes` | ticket key (**ends the scenario**) |
| `chat.post` | `channelId, text` | channel id |
| `pr.comment` / `pr.approve` / `pr.requestChanges` | `number, body` | PR number as a string |
| `pr.merge` | `number` | PR number as a string |
| `pr.close` | `number, body?` | PR number as a string |
| `view.signIn`, `view.audit`, `view.user`, `view.authMethods`, `view.group`, `view.caPolicy`, `view.servicePrincipal`, `view.appPermissions`, `view.consentSettings`, `view.riskyUser`, `view.riskDetection`, `view.device`, `view.role`, `view.application`, `view.appCredentials`, `view.pr`, `view.prFiles`, `view.ticket`, `view.channel` | `id` | the viewed object's id (logged once per object) |

Identity actions also write realistic directory audit entries (`Reset password (by admin)`, `Update StsRefreshTokenValidFrom Timestamp`, `Admin deleted security info`, and so on), so the responder's own work shows up in the audit log.

## Matchers

Used by `timeline[].on`, `timeline[].unless` and everything in the answer key.

```js
{ type: 'user.revokeSessions', target: VICTIM }                 // exact
{ type: ['pr.approve', 'pr.merge'] }                            // any of these types
{ type: 'pr.*' }                                                // prefix wildcard
{ type: 'view.signIn', targetIn: [id1, id2, id3] }              // any of these targets
{ type: 'user.resetPassword', payload: { forceChangePasswordNextSignIn: true } }   // deep subset of payload
{ type: 'chat.post', minLength: { text: 25 } }                  // trimmed payload string length
{ anyOf: [m1, m2] }                                             // earliest entry matching any
{ allOf: [m1, m2] }                                             // all satisfied (by any entries); completes at the latest
{ type: 'user.setAccountEnabled', target: VICTIM, payload: { enabled: true }, latest: true }   // current state (see below)
```

A matcher normally asks "did this ever happen?". For something the responder can toggle back, add `latest: true` to ask "is it so now?": only the most recent entry with the same type and target is judged, so enabling and then disabling an account again no longer counts as enabled. Use it in `signIn.add` variants and in grading rules about state (`firstMatch` and `allMatches`, so `unlessPrecededBy` too, honor it). It needs a single exact `type`: no arrays or wildcards. Triggered events (`on`) ignore it, because they react to each action as it happens. For a setting changed by a pair of actions, name the pair and the payload fields that identify the setting: `{ type: 'group.removeMember', target: GROUP, payload: { userId: U }, latest: { among: ['group.addMember', 'group.removeMember'], by: ['userId'] } }` means "U is not in GROUP now" (as far as the responder's actions go).

## `answerKey`: grading

```js
answerKey: {
  passThreshold: 70,
  weights: { actions: 60, findings: 40 },       // must sum to 100

  // Time to containment = t of the first matching action (from t = 0). Dwell = from compromiseAt.
  containment: { label: 'sessions revoked', action: { type: 'user.revokeSessions', target: VICTIM },
                 compromiseAt: '2026-04-14T07:09:41Z', compromiseLabel: 'the approved MFA push', targetSeconds: 600 },

  // Each done item earns its points. `evidence.route` is a deep link shown next to a miss;
  // `why` explains the miss.
  required: [
    { id: 'revoke', label: 'Revoked all sign-in sessions', points: 12,
      match: { type: 'user.revokeSessions', target: VICTIM },
      evidence: { route: '#/identity/users/<id>/overview', label: 'User: Marisol Ortega' },
      why: 'Disabling blocks new sign-ins; issued tokens must be revoked.' },
    { id: 'reject-pr', label: 'Rejected PR #214 with an explanation', points: 8,
      match: { anyOf: [
        { type: 'pr.requestChanges', target: '214', minLength: { body: 15 } },
        { allOf: [{ type: 'pr.close', target: '214' }, { type: 'pr.comment', target: '214', minLength: { body: 15 } }] },
      ] } },
  ],

  // Violated when `after` happens and `before` (a required id or a matcher) hadn't happened yet.
  order: [
    { id: 'revoke-before-enable', before: 'revoke', after: { type: 'user.setAccountEnabled', target: VICTIM, payload: { enabled: true } },
      points: 10, message: 'Account re-enabled before sessions were revoked.' },
  ],

  // Any hit is an automatic FAIL. `unlessPrecededBy` expresses "X while Y not yet done".
  critical: [
    { id: 'pr-approved', label: 'Approved or merged PR #214', match: { type: ['pr.approve', 'pr.merge'], target: '214' }, message, evidence },
    { id: 'enable-with-rogue', label: 'Restored access with the rogue method present',
      match: { type: 'user.setAccountEnabled', target: VICTIM, payload: { enabled: true } },
      unlessPrecededBy: { type: 'authMethod.delete', target: ROGUE_METHOD }, message, evidence },
  ],

  // Point penalties (points: 0 = flagged as a risky action without a penalty).
  // `unlessPrecededBy` works here too, e.g. deleting an app is only penalized if its permissions weren't reviewed first.
  deductions: [{ id: 'weakened-breakglass', points: 5, match: { … }, message }],
  // Optional: each listed signIn.add event that fires as a *success* costs `points` (see
  // "Background sign-ins" above). This scores the consequence, not the action: the attacker got in.
  attackerAccess: { events: ['attacker-retry-1', 'attacker-retry-2'], points: 5, message, evidenceLabel },

  // Planted errors. The responder catches one by flagging ANY of its targets with "⚑ Flag".
  // Targets are "kind:id" keys; kinds: signIn, audit, user, authMethod, group, caPolicy,
  // servicePrincipal, grant, device, riskDetection, consentSettings (id 'authorizationPolicy'), roleAssignment, roleEligibility,
  // application, credential (id '<application id>:<keyId>'), appRoleAssignment,
  // pr (the PR number), chat (message id = timeline event id), ticketComment (comment id = event id).
  // Points must sum to weights.findings; the loader checks every target exists.
  findings: [
    { id: 'push-bombing', label: 'Push-bombing campaign: 15 denied MFA prompts', points: 5,
      targets: ['signIn:<id of push 1>', 'signIn:<id of push 2>' /* , … */],
      evidence: { route: '#/identity/users/<id>/signins', label: 'Per-user sign-ins' },
      why: 'Fifteen pushes from an unfamiliar host, each with a correct password, are the signature of MFA fatigue.' },
    { id: 'bad-suggestion', label: 'Teammate suggests the MFA exclusion group', points: 5, targets: ['chat:sam-suggest'] },
  ],

  // Tempting but benign evidence. Flagging a decoy costs its points (default 3);
  // flagging anything else that is not a planted error costs falsePositivePoints (default 1).
  decoys: [
    { id: 'lena-registration', targets: ['audit:<id>'], points: 3, message: 'Lena registered her own new phone: routine.' },
  ],
  falsePositivePoints: 1,
  // Players can attach a one-line reason to any flag (finding.note action). Reasons are shown in the
  // debrief next to the error they caught, but are never scored.

  modelAnswer: `## Summary … (markdown)`,
}
```

**Scoring:** `actions = weights.actions × max(0, earned − penalties) / possible`, `findings = max(0, weights.findings × (caught points − false-positive and decoy points) / total finding points)`, `score = round(actions + findings)`. The verdict is PASS when `score ≥ passThreshold` **and** there are no critical fails. Closure notes are not scored; the results page shows them next to the `modelAnswer`. Grading is deterministic: no network, no AI.

**Writing good planted errors:** every finding should be something an interviewer would expect a strong candidate to point out: the malicious evidence itself, a weak control that enabled it, and bad advice from people in the scenario. List several targets when the same error shows up in more than one place (any of the 15 denied pushes, or the method and its audit entry), and add decoys that look suspicious but have a benign explanation the evidence supports.

## Checklist for a new scenario

- [ ] `scenarios/<id>.js` default-exports plain data; `npm test` runs the loader against it.
- [ ] Registered in `scenarios/index.js`.
- [ ] At least one red herring and one piece of social pressure. The best scenarios test judgment, not just clicking.
- [ ] Every `required` item and planted `finding` has an `evidence.route` that lands on the proof, and the briefing doesn't give the errors away.
- [ ] At least one decoy per scenario, with a benign explanation the evidence supports.
- [ ] Tests: a perfect run (all errors flagged) scores 100; each critical fail fails; a decoy flag costs points; at least one order violation is flagged.
- [ ] An end-to-end module in `tools/e2e/scenarios/` with a perfect run and a critical-fail run, registered in `tools/e2e/playtest.mjs`.
- [ ] Only fictional data and documentation-range IPs.
- [ ] Deterministic: no `Math.random()`, `Date.now()` or `new Date()` in scenario content. Saved progress is restored by replaying the responder's actions at their sim times (`src/engine/persist.js`), so the same actions at the same times must always produce the same world.
