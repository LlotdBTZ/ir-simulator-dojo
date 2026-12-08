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
  };
}

const copy = (v) => (v === undefined ? undefined : structuredClone(v));

export function createSelectors(world) {
  const findUser = (id) => world.users.find((u) => u.id === id);
  const findGroup = (id) => world.groups.find((g) => g.id === id);
  const findPerson = (id) => world.people.find((p) => p.id === id);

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

    audits: () => copy(world.directoryAudits),
    audit: (id) => copy(world.directoryAudits.find((a) => a.id === id)),

    tickets: () => copy(world.tickets),
    ticket: (key) => copy(world.tickets.find((t) => t.key === key)),

    channels: () => copy(world.chat.channels),
    messages: (channelId) => copy(world.chat.messages.filter((m) => m.channelId === channelId)),
    allMessages: () => copy(world.chat.messages),

    pullRequests: () => copy(world.pullRequests),
    pullRequest: (number) => copy(world.pullRequests.find((p) => String(p.number) === String(number))),

    /** Resolve any directory object or persona id to a display name. */
    nameOf(id) {
      if (id === world.responder.id || id === 'responder') return world.responder.displayName;
      if (id === 'All') return 'All users';
      return findUser(id)?.displayName ?? findGroup(id)?.displayName ?? findPerson(id)?.displayName ?? id;
    },
  };
}
