// Scenario registry. To add a scenario: create a module in this folder and add one entry here.
// `load` is lazy so the landing page stays fast as the catalogue grows; the metadata here is
// only what the landing page shows before a scenario is loaded.
export const scenarios = [
  {
    id: 'mfa-fatigue',
    title: 'MFA fatigue → compromised account',
    summary: 'A finance user was bombarded with MFA push prompts overnight. Her manager wants her back online before the payment run. Find out what really happened and respond.',
    difficulty: 'Intermediate',
    estMinutes: 20,
    tags: ['Identity', 'MFA fatigue', 'Persistence', 'Change control'],
    load: () => import('./mfa-fatigue.js'),
  },
  {
    id: 'oauth-consent-phishing',
    title: 'OAuth consent phishing',
    summary: 'A sales rep clicked "Accept" on a document app from a partner email. Sales says the app is a partner tool and must not be blocked. Find out what the app really has access to, and who else let it in.',
    difficulty: 'Intermediate',
    estMinutes: 20,
    tags: ['Identity', 'Consent phishing', 'Enterprise apps', 'Change control'],
    load: () => import('./oauth-consent-phishing.js'),
  },
  {
    id: 'token-theft',
    title: 'Token theft / impossible travel',
    summary: 'Two "impossible travel" alerts land in your queue. One is a finance controller on a business trip. The other is a stolen session being replayed without an MFA prompt. Tell them apart, and evict the attacker.',
    difficulty: 'Advanced',
    estMinutes: 25,
    tags: ['Identity', 'Token theft', 'AiTM', 'Alert triage'],
    load: () => import('./token-theft.js'),
  },
  {
    id: 'privilege-escalation',
    title: 'Privilege escalation',
    summary: 'PIM alerts: a helpdesk analyst activated Privileged Role Administrator over lunch, and a new Global Administrator appeared. Is it a sync account, or a backdoor? Find out what changed and take the tenant back.',
    difficulty: 'Advanced',
    estMinutes: 25,
    tags: ['Identity', 'Privileged roles', 'PIM', 'Persistence'],
    load: () => import('./privilege-escalation.js'),
  },
  {
    id: 'password-spray',
    title: 'Password spray',
    summary: 'Overnight, someone tried one password against almost every account in the company. Most attempts failed. Work out which ones didn\'t, why MFA didn\'t stop them, and close the gap before the attacker comes back.',
    difficulty: 'Intermediate',
    estMinutes: 25,
    tags: ['Identity', 'Password spray', 'MFA gaps', 'Pattern analysis'],
    load: () => import('./password-spray.js'),
  },
  {
    id: 'app-credential-backdoor',
    title: 'App credential backdoor',
    summary: 'Overnight, a trusted in-house app read mail across 41 mailboxes. Nobody signed in as it: someone gave it a new secret. Find who, prove which credential the attacker used, and evict them without breaking month-end.',
    difficulty: 'Advanced',
    estMinutes: 25,
    tags: ['Identity', 'Workload identities', 'App credentials', 'Persistence'],
    load: () => import('./app-credential-backdoor.js'),
  },
  {
    id: 'helpdesk-social-engineering',
    title: 'Help desk social engineering',
    summary: 'The service desk helped the CFO back into her account this morning. The CFO says she never called. Work out what the caller was given, take it back, and stop the money before 10 o\'clock.',
    difficulty: 'Intermediate',
    estMinutes: 25,
    tags: ['Identity', 'Social engineering', 'Temporary Access Pass', 'Payment fraud'],
    load: () => import('./helpdesk-social-engineering.js'),
  },
  {
    id: 'device-code-phishing',
    title: 'Device code phishing',
    summary: 'A meeting invite asked staff to "verify their device" by entering a code on the company sign-in page. MFA was enforced, so nobody worried. Find who entered the code, what the attacker got, and close the door that let them in.',
    difficulty: 'Advanced',
    estMinutes: 25,
    tags: ['Identity', 'Device code phishing', 'Token theft', 'Conditional Access'],
    load: () => import('./device-code-phishing.js'),
  },
  {
    id: 'leaver-account-abuse',
    title: 'Leaver account abuse',
    summary: 'Someone downloaded 412 customer contracts overnight using the account of an employee who left in October. Nobody broke in: the account was never switched off. Find out what else was missed, and close it down properly.',
    difficulty: 'Intermediate',
    estMinutes: 20,
    tags: ['Identity', 'Account lifecycle', 'Insider risk', 'Offboarding'],
    load: () => import('./leaver-account-abuse.js'),
  },
];

/** Placeholders shown on the landing page (see the roadmap in README.md). */
export const comingSoon = [
];
