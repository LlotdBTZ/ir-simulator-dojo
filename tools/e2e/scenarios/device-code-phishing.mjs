// Scenario 8 playtests: a perfect run (CA005 on, victims revoked, rogue device deleted), and a run that approves PR #290 and flags a decoy.
import { flagAllPlanted, flagDecoy } from '../flags.mjs';

const NOTES = `Summary: device code phishing. A "Q4 vendor review" invite asked staff to verify their device by entering a code on the real sign-in page. Grace Mensah (08:52) and Tomas Novak (09:20, after the lure was forwarded) entered it and approved their own MFA, handing the attacker tokens used from 203.0.113.200 (Riga); the attacker also registered DESKTOP-7QK2L9F to Grace. MFA didn't help because the victims performed it.

Found by filtering sign-ins by authentication protocol: device code. CA005 (report-only) showed it would have blocked both.

Containment: turned CA005 On (Teams Room exception kept), revoked Grace's and Tomas's sessions, deleted the rogue device, rejected PR #290.

Recommendations: block device code flow except documented cases, audit with the authentication protocol filter, restrict device registration, phishing-resistant MFA, user training about codes.`;

async function start(b) {
  await b.run(`await click('start-device-code-phishing'); await click('start-scenario'); await wait(200);`);
  await b.run(`await click('ticket-row-SEC-1160');`);
  return b.run(`
    const s = window.__dojo.engine.select;
    const uid = (n) => s.users().find((u) => u.userPrincipalName.startsWith(n + '@')).id;
    return {
      gm: uid('grace.mensah'), tn: uid('tomas.novak'), oc: uid('owen.clarke'),
      ca005: s.policies().find((p) => p.displayName.startsWith('CA005')).id,
      rogue: s.devices().find((d) => d.displayName === 'DESKTOP-7QK2L9F').id,
    };`);
}

async function playPerfect(b, shot) {
  const ids = await start(b);

  // Investigate: filter the sign-in log by authentication protocol, open Grace's device code sign-in
  await b.run(`await click('nav-identity'); await click('idc-signins');
    const p = $('[data-key="si-f-protocol"]'); p.value = 'deviceCode'; p.dispatchEvent(new Event('change', { bubbles: true })); await wait(80);
    const row = await until(() => $$('tbody tr').find((r) => r.textContent.includes('Grace Mensah')));
    row.click(); await wait(100);`);
  await shot('devicecode-signins');
  await b.run(`await go('#/identity/ca/${ids.ca005}');`);
  await shot('ca005');

  // Let the scripted events arrive (Sam's MFA claim, the PR, the forwarded lure), then flag every planted error
  await b.run(`let n = 0; while (!window.__dojo.engine.select.allMessages().some((m) => m.id === 'tomas-forward') && n++ < 20) await click('skip');`);
  await flagAllPlanted(b, { inlineReasons: true });
  await b.run(`await click('nav-findings');`);
  await shot('findings');

  // Close the door first, then evict: CA005 On, rogue device, sessions
  await b.run(`await go('#/identity/ca/${ids.ca005}'); T('ca-state').value = 'enabled'; await click('ca-state-apply'); await click('confirm');`);
  await b.run(`await go('#/identity/devices/${ids.rogue}'); await click('delete-device'); await click('confirm');`);
  for (const uid of [ids.gm, ids.tn]) {
    await b.run(`await go('#/identity/users/${uid}/overview'); await click('revoke-sessions'); await click('confirm');`);
  }

  // Reject the PR and post a status update
  await b.run(`await go('#/review/290'); type(T('pr-comment'), 'Requesting changes: the report-only "noise" is CA005 telling us it would have blocked this morning\\'s device code phishing. It goes On, not away.');
    await click('decision-changes'); await click('pr-submit');`);
  await b.run(`await click('nav-chat'); await click('channel-sec-incidents');
    type(T('chat-input'), 'SEC-1160: device code phishing. Grace and Tomas entered the code; their sessions are revoked, the attacker\\'s device is removed and CA005 now blocks device code flow.'); await click('chat-send');`);

  // Skip past every attacker attempt (two token refreshes, Owen entering a code)
  await b.run(`let n = 0; while (window.__dojo.engine.background.length < 3 && n++ < 30) await click('skip'); await wait(100);`);
  await shot('attacker-retry');

  await b.run(`await click('nav-tickets'); await click('ticket-row-SEC-1160'); await click('close-ticket');
    type(await until(() => T('closure-notes')), ${JSON.stringify(NOTES)});`);
  await b.run(`await click('confirm-close'); await until(() => T('verdict'), 8000); await wait(200);`);
  return b.run(`
    const e = window.__dojo.engine, s = e.select;
    const live = (uid) => s.signIns().find((x) => x.userId === uid && Date.parse(x.createdDateTime) >= Date.parse(e.clock.startIso))?.status.errorCode;
    return { grace: live('${ids.gm}'), tomas: live('${ids.tn}'), owen: live('${ids.oc}'), ca005: s.policy('${ids.ca005}').state, roomsExcluded: s.policy('${ids.ca005}').conditions.users.excludeGroups.length };`);
}

async function playApprovePr(b) {
  await start(b);
  await b.run(`let n = 0; while (!window.__dojo.engine.select.pullRequest(290) && n++ < 20) await click('skip');`);
  await b.run(`await go('#/review/290'); type(T('pr-comment'), 'LGTM, the report-only noise confuses the desk.'); await click('decision-approve'); await click('pr-submit');`);
  await flagDecoy(b, 'teams-room');
  await b.run(`await click('nav-tickets'); await click('ticket-row-SEC-1160'); await click('close-ticket');
    type(await until(() => T('closure-notes')), 'MFA is enforced, so the invite is harmless. Blocked the sender and cleaned up the noisy CA005 policy.');`);
  await b.run(`await click('confirm-close'); await until(() => T('verdict'), 8000); await wait(200);`);
  return {};
}

export default {
  id: 'device-code-phishing',
  runs: [
    {
      name: 'perfect',
      play: playPerfect,
      check(r, expect) {
        const { grace, tomas, owen, ca005, roomsExcluded } = r.extra;
        expect(grace === 50173 && tomas === 50173, `the attacker's later token use as Grace and Tomas fails (revoked, 50173) (got ${grace}, ${tomas})`);
        expect(owen === 53003, `Owen entering the code is blocked by CA005 (53003) (got ${owen})`);
        expect(ca005 === 'enabled' && roomsExcluded === 1, `CA005 is On and the Teams Room exception is kept (state ${ca005})`);
        expect(r.verdict === 'PASS', `verdict PASS (got ${r.verdict})`);
        expect(r.findingsCaught === r.findingsTotal && r.falsePositives.length === 0, `caught every planted error with no false positives (${r.findingsCaught}/${r.findingsTotal}, ${r.falsePositives.length} false positives)`);
        expect(r.reasonsGiven === r.findingsTotal, `a reason was saved for every caught error (${r.reasonsGiven}/${r.findingsTotal})`);
        expect(r.score === 100, `score 100 (got ${r.score})`);
        expect(r.critical.length === 0 && r.orderViolations.length === 0, 'no critical fails or order violations');
        expect(r.missed.length === 0, `nothing missed (${r.missed.join(', ') || 'none'})`);
      },
    },
    {
      name: 'approve-pr',
      play: (b) => playApprovePr(b),
      check(r, expect) {
        expect(r.verdict === 'FAIL' && r.reason === 'critical', `FAIL on a critical (got ${r.verdict}/${r.reason})`);
        expect(r.critical.includes('pr-approved'), '"pr-approved" critical listed');
        expect(r.falsePositives.includes('teams-room'), 'flagging the documented Teams Room sign-ins counted as a decoy');
        expect(r.missed.includes('ca005-on') && r.missed.includes('revoke-tomas'), '"turn CA005 On" and "revoke Tomas" listed as missed');
        expect(r.reviewMode?.banner, 'evidence link opens read-only review mode');
      },
    },
  ],
};
