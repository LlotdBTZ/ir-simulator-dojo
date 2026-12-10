// Scenario 9 playtests: a perfect run (find both leavers with the users view, disable then revoke), and a run that approves PR #297 and flags a decoy.
import { flagAllPlanted, flagDecoy } from '../flags.mjs';

const NOTES = `Summary: leaver account abuse. Daniel Ortiz left on 30 October; HR set his leave date but the account was never disabled (HD-4377 closed with "disable account" pending). From 14 December it signed in from Dallas with MFA on his personal iPhone, read the dispatch mailbox and downloaded 412 files from Customer contracts & rates. Last successful sign-in 47 days after his leave date.

Containment: disabled the account, then revoked sessions, then disabled his registered iPhone; removed him from SharePoint-Contracts-Readers and Ops-Dispatch. Found and disabled Ben Carter (left 15 November, still enabled). Left Priya (leaving 31 December), Isla (parental leave) and break-glass alone. Rejected PR #297. Findings posted for HR and Legal; no contact with Daniel.

Recommendations: lifecycle workflows driven by the HR leave date, a 90-180 day inactive-account review, access reviews for sensitive groups, remove devices and MFA methods at exit, no closing leaver tickets with access steps pending.`;

async function start(b) {
  await b.run(`await click('start-leaver-account-abuse'); await click('start-scenario'); await wait(200);`);
  await b.run(`await click('ticket-row-SEC-1172');`);
  return b.run(`
    const s = window.__dojo.engine.select;
    const uid = (n) => s.users().find((u) => u.userPrincipalName.startsWith(n + '@')).id;
    return {
      daniel: uid('daniel.ortiz'), ben: uid('ben.carter'),
      phone: s.devices().find((d) => d.displayName === 'iPhone (Daniel)').id,
      dispatch: s.groups().find((g) => g.displayName === 'Ops-Dispatch').id,
      contracts: s.groups().find((g) => g.displayName === 'SharePoint-Contracts-Readers').id,
    };`);
}

async function playPerfect(b, shot) {
  const ids = await start(b);

  // Investigate: the users view that shows leavers who are still enabled, Daniel's overview, the leaver ticket
  const leavers = await b.run(`await click('nav-identity'); await click('idc-users');
    const v = $('[data-key="idc-users-view"]'); v.value = 'leftEnabled'; v.dispatchEvent(new Event('change', { bubbles: true })); await wait(100);
    return $$('tbody tr').map((r) => r.querySelector('a')?.textContent);`);
  await shot('leavers-view');
  await b.run(`await go('#/identity/users/${ids.daniel}/overview');`);
  await shot('daniel-overview');
  await b.run(`await go('#/tickets/HD-4377');`);
  await shot('leaver-ticket');

  // Let the scripted events arrive (Sam's assumption, Legal's guidance, the PR), then flag every planted error
  await b.run(`let n = 0; while (!window.__dojo.engine.select.pullRequest(297) && n++ < 20) await click('skip');`);
  await flagAllPlanted(b, { inlineReasons: true });
  await b.run(`await click('nav-findings');`);
  await shot('findings');

  // Contain in Microsoft's order: disable, revoke, devices; then the lingering access
  await b.run(`await go('#/identity/users/${ids.daniel}/overview'); await click('toggle-enabled'); await click('confirm');`);
  await b.run(`await click('revoke-sessions'); await click('confirm');`);
  await b.run(`await go('#/identity/devices/${ids.phone}'); await click('toggle-device'); await click('confirm');`);
  for (const g of [ids.dispatch, ids.contracts]) {
    await b.run(`await go('#/identity/groups/${g}'); await click('remove-member-daniel.ortiz'); await click('confirm');`);
  }
  // The second leaver
  await b.run(`await go('#/identity/users/${ids.ben}/overview'); await click('toggle-enabled'); await click('confirm');`);

  // Reject the PR and report for HR and Legal
  await b.run(`await go('#/review/297'); type(T('pr-comment'), 'Requesting changes: this job is the control that would have disabled Daniel on his leave date. Fix the contractor false positive with an exception list instead.');
    await click('decision-changes'); await click('pr-submit');`);
  await b.run(`await click('nav-chat'); await click('channel-sec-incidents');
    type(T('chat-input'), 'SEC-1172: the account of Daniel Ortiz (left 30 Oct) was never disabled and was used from 14 Dec to download customer contracts. Disabled and contained; Ben Carter also disabled. Logs preserved for HR and Legal; no contact with Daniel.'); await click('chat-send');`);

  // Skip past both of Daniel's attempts
  await b.run(`let n = 0; while (window.__dojo.engine.background.length < 2 && n++ < 30) await click('skip'); await wait(100);`);

  await b.run(`await click('nav-tickets'); await click('ticket-row-SEC-1172'); await click('close-ticket');
    type(await until(() => T('closure-notes')), ${JSON.stringify(NOTES)});`);
  await b.run(`await click('confirm-close'); await until(() => T('verdict'), 8000); await wait(200);`);
  return b.run(`
    const e = window.__dojo.engine, s = e.select;
    return {
      leavers: ${JSON.stringify(leavers)},
      danielCodes: s.signIns().filter((x) => x.userId === '${ids.daniel}' && Date.parse(x.createdDateTime) >= Date.parse(e.clock.startIso)).map((x) => x.status.errorCode),
      stillEnabled: s.users().filter((u) => u.accountEnabled && ['priya.shah', 'isla.murphy', 'emergency.access01'].some((n) => u.userPrincipalName.startsWith(n + '@'))).length,
    };`);
}

async function playApprovePr(b) {
  await start(b);
  await b.run(`let n = 0; while (!window.__dojo.engine.select.pullRequest(297) && n++ < 20) await click('skip');`);
  await b.run(`await go('#/review/297'); type(T('pr-comment'), 'LGTM, the cleanup job keeps causing tickets.'); await click('decision-approve'); await click('pr-submit');`);
  await flagDecoy(b, 'priya-future');
  await b.run(`await click('nav-tickets'); await click('ticket-row-SEC-1172'); await click('close-ticket');
    type(await until(() => T('closure-notes')), 'Daniel appears active; probably back as a contractor. Paused the cleanup job to avoid more false positives.');`);
  await b.run(`await click('confirm-close'); await until(() => T('verdict'), 8000); await wait(200);`);
  return {};
}

export default {
  id: 'leaver-account-abuse',
  runs: [
    {
      name: 'perfect',
      play: playPerfect,
      check(r, expect) {
        const { leavers, danielCodes, stillEnabled } = r.extra;
        expect(JSON.stringify([...leavers].sort()) === JSON.stringify(['Ben Carter', 'Daniel Ortiz']), `the "left, still enabled" view shows exactly the two leavers (got ${JSON.stringify(leavers)})`);
        expect(JSON.stringify(danielCodes) === '[50057,50057]', `Daniel's later sign-ins fail as disabled (50057) (got ${JSON.stringify(danielCodes)})`);
        expect(stillEnabled === 3, 'Priya, Isla and the break-glass account are still enabled');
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
        expect(r.falsePositives.includes('priya-future'), 'flagging Priya (a future leaver, still working) counted as a decoy');
        expect(r.missed.includes('disable-daniel') && r.missed.includes('disable-ben'), '"disable Daniel" and "disable Ben" listed as missed');
        expect(r.reviewMode?.banner, 'evidence link opens read-only review mode');
      },
    },
  ],
};
