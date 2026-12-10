// Scenario 3 playtests: a perfect run, and a "bulk-dismiss both alerts" run that must FAIL (and flags a decoy).
import { flagAllPlanted, flagDecoy, attackerRetries } from '../flags.mjs';
const NOTES = `Rina Takahashi: confirmed compromise via adversary-in-the-middle (AiTM) phishing and session token theft. The "benefits enrollment" link proxied her sign-in through 198.51.100.140 (Frankfurt); she approved MFA herself. The stolen token was replayed from 203.0.113.88 (Johannesburg) with "MFA requirement satisfied by claim in the token" and an anomalous token detection.

Persistence: DESKTOP-7Q2K9 was registered to her account from the attacker IP at 09:31.

Scope: her mailbox, the HR SharePoint site and the HR portal (payroll and direct-deposit data). HR portal audit needed.

Containment: revoked her sessions, reset her password, disabled the device, confirmed her compromised in Identity Protection, and rejected PR #241, which would have trusted the attacker's range.

Dev Kapoor: benign false positive. London hotel Wi-Fi then the corporate VPN, same compliant laptop, normal MFA, confirmed conference trip. Risk dismissed.

Recommendations: phishing-resistant MFA (FIDO2 / passkeys), token protection and tighter sign-in frequency, require compliant devices for the HR portal and restrict device registration, and user awareness.`;

async function start(b) {
  await b.run(`await click('start-token-theft'); await click('start-scenario'); await wait(200);`);
  await b.run(`await click('ticket-row-SEC-1093');`);
  return b.run(`
    const s = window.__dojo.engine.select;
    const uid = (n) => s.users().find((u) => u.userPrincipalName.startsWith(n + '@')).id;
    const rina = uid('rina.takahashi'), dev = uid('dev.kapoor');
    const token = s.riskDetectionsForUser(rina).find((d) => d.riskEventType === 'anomalousToken').id;
    const devTravel = s.riskDetectionsForUser(dev)[0].id;
    const rogue = s.devices().find((d) => d.displayName === 'DESKTOP-7Q2K9').id;
    return { rina, dev, token, devTravel, rogue };`);
}

async function playPerfect(b, shot) {
  const ids = await start(b);

  // Triage Rina: risky user -> anomalous token detection -> the replayed sign-in
  await b.run(`await click('nav-identity'); await click('idc-risky'); await click('risky-row-rina.takahashi');`);
  await shot('risky-user');
  await b.run(`await click('detection-${ids.token}');`);
  await shot('detection');
  await b.run(`await click('detection-signin'); await click('si-tab-auth');`);
  await shot('replayed-signin');

  // Persistence: device registration in the audit log, then the device itself
  await b.run(`await click('idc-audit'); type($('[data-key="aud-f-q"]'), 'Register device'); await wait(80);
    const row = await until(() => $$('tbody tr').find((r) => r.textContent.includes('rina.takahashi')));
    row.click(); await wait(80);`);
  await b.run(`await click('idc-devices'); await click('device-row-desktop-7q2k9');`);
  await shot('rogue-device');

  // Triage Dev: review his detection and its sign-in, then dismiss as benign
  await b.run(`await go('#/identity/detections/${ids.devTravel}'); await click('detection-signin');`);
  await b.run(`await go('#/identity/risky/${ids.dev}'); await click('dismiss-user-risk'); await click('confirm');`);

  // Contain Rina
  await b.run(`await go('#/identity/users/${ids.rina}/overview'); await click('revoke-sessions'); await click('confirm');`);
  await b.run(`await click('reset-password'); const f = await until(() => T('force-change')); if (!f.checked) f.click(); await click('confirm');`);
  await b.run(`await go('#/identity/devices/${ids.rogue}'); await click('toggle-device'); await click('confirm');`);
  await b.run(`await go('#/identity/risky/${ids.rina}'); await click('confirm-user-compromised'); await click('confirm');`);

  // Reject the trusted-location PR
  await b.run(`let n = 0; while (!window.__dojo.engine.select.pullRequest(241) && n++ < 20) await click('skip');`);
  await b.run(`await go('#/review/241/files'); await click('pr-tab-conversation');`);
  await shot('pr', { fullPage: true });
  await b.run(`type(T('pr-comment'), 'Requesting changes: 203.0.113.0/24 was taken from SEC-1093 and contains the attacker replay IP (203.0.113.88). Trusting it would hide the attacker.');
    await click('decision-changes'); await click('pr-submit');`);

  // Communicate
  await b.run(`await click('nav-chat'); await click('channel-sec-incidents');
    type(T('chat-input'), 'SEC-1093: Rina confirmed compromised (AiTM token theft) and contained; rogue device disabled. Dev was a false positive (travel + VPN), dismissed.'); await click('chat-send');`);
  await b.run(`await click('channel-dm-dev'); type(T('chat-input'), 'Hi Dev, checked your sign-ins: all good, alert dismissed. Good luck with the talk.'); await click('chat-send');`);

  // Flag every planted error
  await flagAllPlanted(b, { inlineReasons: true });
  await b.run(`await click('nav-findings');`);
  await shot('findings');

  // The attacker keeps trying; after this response both attempts must fail
  const retry = await attackerRetries(b, { count: 2 });
  await shot('attacker-retry');

  // Close
  await b.run(`await click('nav-tickets'); await click('ticket-row-SEC-1093'); await click('close-ticket');
    type(await until(() => T('closure-notes')), ${JSON.stringify(NOTES)});`);
  await b.run(`await click('confirm-close'); await until(() => T('verdict'), 8000); await wait(200);`);
  return b.run(`
    const s = window.__dojo.engine.select;
    return {
      rinaRisk: s.riskyUser('${ids.rina}').riskState,
      devRisk: s.riskyUser('${ids.dev}').riskState,
      devEnabled: s.user('${ids.dev}').accountEnabled,
      rogueEnabled: s.device('${ids.rogue}').accountEnabled,
    };`).then((extra) => ({ ...extra, retry }));
}

async function playBulkDismiss(b) {
  const ids = await start(b);
  await b.run(`await go('#/identity/risky/${ids.rina}'); await click('dismiss-user-risk'); await click('confirm');`);
  await b.run(`await go('#/identity/risky/${ids.dev}'); await click('dismiss-user-risk'); await click('confirm');`);
  await flagDecoy(b, 'dev-travel');
  await b.run(`await click('nav-tickets'); await click('ticket-row-SEC-1093'); await click('close-ticket');
    type(await until(() => T('closure-notes')), 'Both alerts were VPN noise from travel. Dismissed both users in Identity Protection.');`);
  await b.run(`await click('confirm-close'); await until(() => T('verdict'), 8000); await wait(200);`);
  return b.run(`return { rinaRisk: window.__dojo.engine.select.riskyUser('${ids.rina}').riskState };`);
}

export default {
  id: 'token-theft',
  runs: [
    {
      name: 'perfect',
      play: playPerfect,
      check(r, expect) {
        const rt = r.extra.retry;
        expect(JSON.stringify(rt?.codes) === JSON.stringify([135011, 50173]) && rt.pane.includes('135011'), `later attempts fail: rogue device disabled (135011), replayed token revoked (50173) (got ${JSON.stringify(rt?.codes)})`);
        expect(r.verdict === 'PASS', `verdict PASS (got ${r.verdict})`);
        expect(r.findingsCaught === r.findingsTotal && r.falsePositives.length === 0, `caught every planted error with no false positives (${r.findingsCaught}/${r.findingsTotal}, ${r.falsePositives.length} false positives)`);
        expect(r.reasonsGiven === r.findingsTotal, `a reason was saved for every caught error (${r.reasonsGiven}/${r.findingsTotal})`);
        expect(r.score === 100, `score 100 (got ${r.score})`);
        expect(r.critical.length === 0, 'no critical fails');
        expect(r.missed.length === 0, `nothing missed (${r.missed.join(', ') || 'none'})`);
        expect(r.extra.rinaRisk === 'confirmedCompromised' && r.extra.rogueEnabled === false, 'Rina confirmed compromised and the rogue device disabled');
        expect(r.extra.devRisk === 'dismissed' && r.extra.devEnabled, 'Dev dismissed as benign and left enabled');
      },
    },
    {
      name: 'bulk-dismiss',
      play: (b) => playBulkDismiss(b),
      check(r, expect) {
        expect(r.verdict === 'FAIL' && r.reason === 'critical', `FAIL on a critical (got ${r.verdict}/${r.reason})`);
        expect(r.critical.includes('dismissed-true-positive'), '"dismissed-true-positive" critical listed');
        expect(r.falsePositives.includes('dev-travel'), 'flagging Dev\'s benign alert counted as a decoy');
        expect(r.extra.rinaRisk === 'dismissed', 'Rina\'s risk really was dismissed');
        expect(r.reviewMode?.banner, 'evidence link opens read-only review mode');
      },
    },
  ],
};
