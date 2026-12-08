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
];

/** Placeholders shown on the landing page (see the roadmap in README.md). */
export const comingSoon = [
  { title: 'Token theft / impossible travel', summary: 'A session token replayed from another continent without an MFA prompt. Is it a VPN, or an adversary-in-the-middle?' },
];
