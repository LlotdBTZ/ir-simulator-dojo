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
];

/** Placeholders shown on the landing page (see the roadmap in README.md). */
export const comingSoon = [
  { title: 'OAuth consent phishing', summary: 'A malicious multi-tenant app was granted mail access by several users. Find it, revoke it, and scope the damage.' },
  { title: 'Token theft / impossible travel', summary: 'A session token replayed from another continent without an MFA prompt. Is it a VPN, or an adversary-in-the-middle?' },
];
