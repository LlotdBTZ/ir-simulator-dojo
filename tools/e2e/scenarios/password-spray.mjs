// Scenario 5 playtests: a perfect run (reset before un-excluding), and a run that approves PR #262 and flags a decoy.
import { flagAllPlanted, flagDecoy, attackerRetries } from '../flags.mjs';

const NOTES = `Summary: confirmed password spray overnight: about 80 attempts across 29 accounts from rotating hosting-provider addresses in 192.0.2.0/24, one password per wave. Leo Brandt and the shared frontdesk account were compromised because both were in CA-Exclude-MFA. Maya Holt, Owen Clarke and Tomas Novak had their passwords validated (50074) but MFA held.

Containment: reset Leo's password, revoked his sessions, then removed him from CA-Exclude-MFA; reset and revoked frontdesk; reset Maya's, Owen's and Tomas's passwords; confirmed Leo and frontdesk compromised. Rejected PR #262. Blocking the IPs on the office firewall would not help: the sign-ins go to the cloud.

Recommendations: expiring MFA exclusions with access reviews, Temporary Access Pass for new starters and protected security-info registration, replace the shared kiosk account, banned-password list, alerts on password spray detections.`;

async function start(b) {
  await b.run(`await click('start-password-spray'); await click('start-scenario'); await wait(200);`);
  await b.run(`await click('ticket-row-SEC-1131');`);
  return b.run(`
    const s = window.__dojo.engine.select;
    const uid = (n) => s.users().find((u) => u.userPrincipalName.startsWith(n + '@')).id;
    return {
      lb: uid('leo.brandt'), fd: uid('frontdesk'), mh: uid('maya.holt'), oc: uid('owen.clarke'), tn: uid('tomas.novak'), bg: uid('emergency.access01'),
      excl: s.groups().find((g) => g.displayName === 'CA-Exclude-MFA').id,
    };`);
}

async function resetPassword(b, userId) {
  await b.run(`await go('#/identity/users/${userId}/overview'); await click('reset-password'); const f = await until(() => T('force-change')); if (!f.checked) f.click(); await click('confirm');`);
}

async function playPerfect(b, shot) {
  const ids = await start(b);

  // Investigate: filter the sign-in log to the spray range, then to the error code that matters
  await b.run(`await click('nav-identity'); await click('idc-signins'); type($('[data-key="si-f-ip"]'), '192.0.2.'); await wait(80);`);
  await shot('spray-signins');
  await b.run(`type($('[data-key="si-f-code"]'), '50074'); await wait(80);
    const row = await until(() => $$('tbody tr').find((r) => r.textContent.includes('Maya Holt')));
    row.click(); await wait(80);`);
  await shot('validated-password');
  await b.run(`await click('idc-detections');`);
  await shot('spray-detections');
  await b.run(`await go('#/identity/groups/${ids.excl}');`);
  await shot('exclusion-group');

  // Let the scripted events arrive (Sam's firewall idea, the PR), then flag every planted error
  await b.run(`let n = 0; while (!window.__dojo.engine.select.pullRequest(262) && n++ < 20) await click('skip');`);
  await flagAllPlanted(b, { inlineReasons: true });
  await b.run(`await click('nav-findings');`);
  await shot('findings');

  // Contain Leo: reset first, then revoke, then take him out of the MFA exclusion
  await resetPassword(b, ids.lb);
  await b.run(`await click('revoke-sessions'); await click('confirm');`);
  await b.run(`await go('#/identity/groups/${ids.excl}'); await click('remove-member-leo.brandt'); await click('confirm');`);
  // frontdesk, then the three validated passwords
  await resetPassword(b, ids.fd);
  await b.run(`await click('revoke-sessions'); await click('confirm');`);
  for (const uid of [ids.mh, ids.oc, ids.tn]) await resetPassword(b, uid);
  for (const uid of [ids.lb, ids.fd]) {
    await b.run(`await go('#/identity/risky/${uid}'); await click('confirm-user-compromised'); await click('confirm');`);
  }

  // Reject the PR and communicate
  await b.run(`await go('#/review/262'); type(T('pr-comment'), 'Requesting changes: MFA is what stopped the spray for Maya, Owen and Tomas. Leo is in Sales-Field and was compromised because he had no MFA.');
    await click('decision-changes'); await click('pr-submit');`);
  await b.run(`await click('nav-chat'); await click('channel-sec-incidents');
    type(T('chat-input'), 'SEC-1131: password spray overnight. Leo and frontdesk were compromised (no MFA) and are contained; five sprayed passwords have been reset.'); await click('chat-send');`);

  // The attacker comes back for Leo and frontdesk; after this response both attempts must fail
  const retry = await attackerRetries(b, { count: 5 }); // two retries + three fourth-wave failures
  await shot('attacker-retry');

  await b.run(`await click('nav-tickets'); await click('ticket-row-SEC-1131'); await click('close-ticket');
    type(await until(() => T('closure-notes')), ${JSON.stringify(NOTES)});`);
  await b.run(`await click('confirm-close'); await until(() => T('verdict'), 8000); await wait(200);`);
  return b.run(`
    const s = window.__dojo.engine.select;
    const live = s.signIns().filter((x) => Date.parse(x.createdDateTime) >= Date.parse(window.__dojo.engine.clock.startIso));
    return {
      leoExcluded: s.group('${ids.excl}').members.includes('${ids.lb}'),
      breakGlassExcluded: s.group('${ids.excl}').members.includes('${ids.bg}'),
      attackerCodes: live.filter((x) => x.userId === '${ids.lb}' || x.userId === '${ids.fd}').map((x) => x.status.errorCode),
    };`).then((extra) => ({ ...extra, retry }));
}

async function playApprovePr(b) {
  await start(b);
  await b.run(`let n = 0; while (!window.__dojo.engine.select.pullRequest(262) && n++ < 20) await click('skip');`);
  await b.run(`await go('#/review/262'); type(T('pr-comment'), 'LGTM, field sales need fewer prompts.'); await click('decision-approve'); await click('pr-submit');`);
  await flagDecoy(b, 'nadia-typos');
  await b.run(`await click('nav-tickets'); await click('ticket-row-SEC-1131'); await click('close-ticket');
    type(await until(() => T('closure-notes')), 'Spray was noise, nobody got in. Reduced MFA prompts for field sales.');`);
  await b.run(`await click('confirm-close'); await until(() => T('verdict'), 8000); await wait(200);`);
  return {};
}

export default {
  id: 'password-spray',
  runs: [
    {
      name: 'perfect',
      play: playPerfect,
      check(r, expect) {
        const codes = r.extra.attackerCodes ?? [];
        expect(codes.length === 2 && codes.every((c) => c === 50126) && r.extra.retry?.pane, `the attacker's later sign-ins as Leo and frontdesk fail on the old password (50126) (got ${JSON.stringify(codes)})`);
        expect(r.verdict === 'PASS', `verdict PASS (got ${r.verdict})`);
        expect(r.findingsCaught === r.findingsTotal && r.falsePositives.length === 0, `caught every planted error with no false positives (${r.findingsCaught}/${r.findingsTotal}, ${r.falsePositives.length} false positives)`);
        expect(r.reasonsGiven === r.findingsTotal, `a reason was saved for every caught error (${r.reasonsGiven}/${r.findingsTotal})`);
        expect(r.score === 100, `score 100 (got ${r.score})`);
        expect(r.critical.length === 0 && r.orderViolations.length === 0, 'no critical fails or order violations');
        expect(r.missed.length === 0, `nothing missed (${r.missed.join(', ') || 'none'})`);
        expect(!r.extra.leoExcluded && r.extra.breakGlassExcluded, 'Leo out of the MFA exclusion, break-glass still in');
      },
    },
    {
      name: 'approve-pr',
      play: (b) => playApprovePr(b),
      check(r, expect) {
        expect(r.verdict === 'FAIL' && r.reason === 'critical', `FAIL on a critical (got ${r.verdict}/${r.reason})`);
        expect(r.critical.includes('pr-approved'), '"pr-approved" critical listed');
        expect(r.falsePositives.includes('nadia-typos'), 'flagging Nadia\'s typos counted as a decoy');
        expect(r.missed.includes('reset-leo'), '"reset Leo\'s password" listed as missed');
        expect(r.reviewMode?.banner, 'evidence link opens read-only review mode');
      },
    },
  ],
};
