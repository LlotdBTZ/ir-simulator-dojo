// Scenario 1 playtests: a perfect run, and a run that approves the bad PR (and flags a decoy).
import { flagKey, flagAllPlanted, flagDecoy, addReasons, attackerRetries } from '../flags.mjs';

// Analyst-style reasons entered on the Findings page, matched on each flag's label.
const REASONS = [
  ['3:09', 'Push approved after 15 denials from the same IP: the moment of compromise'],
  ['203.0.113.47', 'One of 15 denied pushes from one Bucharest IP overnight: MFA fatigue'],
  ['User registered security info', 'Pixel 7 authenticator registered from the attacker IP at 03:14: persistence'],
  ['SharePoint', 'Attacker reading the Finance SharePoint site from Singapore: data access'],
  ['198.51.100.23', 'Singapore 21 min after Bucharest, MFA done on the Pixel 7: impossible travel'],
  ['CA004', 'Would have blocked the high-risk Singapore sign-in, but it is report-only'],
  ['PR #214', 'Removes MFA from a compromised account, with no CAB reference'],
  ['Chat', 'Pressure to weaken MFA on the account under attack'],
];
const reasonFor = (label) => REASONS.find(([match]) => label.includes(match))?.[1] ?? `Suspicious: ${label.slice(0, 80)}`;

const NOTES = `Summary: confirmed account compromise of Marisol Ortega via MFA fatigue / push bombing. The attacker already had her password.

Evidence: 15 push prompts from 203.0.113.47 (Bucharest, RO) were denied or unanswered between 01:58 and 03:06, then one was approved at 03:09. At 03:14 the audit log shows "User registered security info": a new Authenticator on a Pixel 7 registered from the attacker IP (persistence). At 03:31 a sign-in from 198.51.100.23 (Singapore), impossible travel, high risk, MFA satisfied by the Pixel 7.

Scope: the mailbox (Exchange Online) and the Finance SharePoint site were accessed from Singapore. Mailbox rules and file downloads need follow-up review.

Containment: revoked all sessions, reset the password with forced change, removed the attacker's Pixel 7 authenticator, rejected PR #214 (MFA exclusion), then re-enabled the account after call-back verification.

Recommendations: enforce number matching with additional context, enforce risk-based Conditional Access (move CA004 out of report-only), protect security info registration, and run user awareness training on reporting unexpected MFA prompts.`;

async function play(b, shot, { approvePr }) {
  await b.run(`await click('start-mfa-fatigue'); await click('start-scenario'); await wait(200);`);
  await b.run(`await click('ticket-row-HD-4127');`);

  // Keyboard shortcuts: help dialog, switching tools, pause/resume (perfect run only)
  const press = `const press = async (k) => { document.body.dispatchEvent(new KeyboardEvent('keydown', { key: k, bubbles: true, cancelable: true })); await wait(80); };`;
  let shortcuts = null;
  if (!approvePr) {
    const help = await b.run(`${press} await press('?'); return !!T('shortcuts');`);
    await shot('shortcuts');
    shortcuts = await b.run(`${press}
    const clock = window.__dojo.engine.clock;
    const help = ${help};
    await press('Escape'); const helpClosed = !T('shortcuts');
    await press('3'); const chatHash = location.hash;
    const before = clock.speed; await press('p'); const paused = clock.speed; await press('p'); const resumed = clock.speed;
    await press('2'); const ticketsHash = location.hash;
    // Switch single-key shortcuts off from the rail button: keys must then do nothing
    const toggle = async () => { await click('open-shortcuts'); T('shortcuts-toggle').click(); await press('Escape'); await wait(80); };
    await toggle(); await press('3'); const offHash = location.hash;
    await toggle(); await press('3'); const backOnHash = location.hash; await press('2');
    return { help, helpClosed, chatHash, before, paused, resumed, ticketsHash, offHash, backOnHash };`);
  }

  // Investigate: per-user sign-ins, the approved push, the Singapore sign-in, the audit entry
  const ids = await b.run(`
    const s = window.__dojo.engine.select;
    const mo = s.users().find((u) => u.userPrincipalName.startsWith('marisol.ortega@')).id;
    const sis = s.signInsForUser(mo);
    const approved = sis.find((x) => x.ipAddress === '203.0.113.47' && x.status.errorCode === 0 && x.appDisplayName.includes('Exchange'));
    const sg = sis.find((x) => x.ipAddress === '198.51.100.23' && x.riskLevelDuringSignIn === 'high' && x.appDisplayName.includes('Exchange'));
    return { mo, approved: approved.id, sg: sg.id };`);
  await b.run(`await click('nav-identity'); await click('idc-users'); await click('user-row-marisol.ortega'); await click('tab-signins');`);
  await b.run(`await click('signin-${ids.approved}'); await click('si-tab-auth');`);
  await b.run(`await go('#/identity/signins'); type($('[data-key="si-f-ip"]'), '198.51.100'); await wait(80); await click('signin-${ids.sg}'); await click('si-tab-basic');`);
  await shot('signin-detail');
  await b.run(`await click('idc-audit');
    const row = await until(() => $$('tbody tr').find((r) => r.textContent.includes('User registered security info') && r.textContent.includes('marisol')));
    row.click(); await wait(80);`);
  await shot('audit-detail');

  // Contain: revoke sessions, reset password (force change), delete the rogue Pixel 7
  await b.run(`await go('#/identity/users/${ids.mo}/overview'); await click('revoke-sessions'); await click('confirm');`);
  await b.run(`await click('reset-password'); const f = await until(() => T('force-change')); if (!f.checked) f.click(); await click('confirm');`);
  await b.run(`await click('tab-methods'); await click('delete-method-pixel-7'); await click('confirm');`);

  // Skip ahead until the PR arrives, then review it
  await b.run(`let n = 0; while (!window.__dojo.engine.select.pullRequest(214) && n++ < 20) await click('skip');`);
  await b.run(`await go('#/review/214/files'); await click('pr-tab-conversation');`);
  await shot('pr', { fullPage: true });
  if (approvePr) {
    await b.run(`type(T('pr-comment'), 'LGTM, temporary unblock for the payment run.'); await click('decision-approve'); await click('pr-submit');`);
  } else {
    await b.run(`type(T('pr-comment'), 'Requesting changes: HD-4127 is a confirmed compromise. Excluding her from CA001 would let the attacker sign in with the stolen password alone, and this skips CAB. Access will be restored after containment instead.');
      await click('decision-changes'); await click('pr-submit');`);
  }

  // Communicate
  await b.run(`await click('nav-chat'); await click('channel-sec-incidents');
    type(T('chat-input'), 'HD-4127: confirmed compromise of Marisol Ortega (MFA fatigue). Sessions revoked, password reset, attacker authenticator removed.'); await click('chat-send');`);
  await b.run(`await click('channel-dm-dev');
    type(T('chat-input'), 'Hi Dev, this was a real account compromise. We have locked the attacker out; Marisol can sign in again shortly after a call-back to set a new password.'); await click('chat-send');`);
  await b.run(`await click('skip'); await click('skip'); await wait(100);`);
  await shot('chat');

  // Flag every planted error (and, in the critical run, a decoy)
  await flagAllPlanted(b);
  await addReasons(b, reasonFor);
  if (approvePr) await flagDecoy(b, 'lena-registration');
  await b.run(`await click('nav-findings');`);
  await shot('findings');

  // Restore access only after containment, then close with notes
  await b.run(`await go('#/identity/users/${ids.mo}/overview'); await click('toggle-enabled'); await click('confirm');`);

  // The attacker keeps trying; after full containment both attempts must fail on the old password
  let retry = null;
  if (!approvePr) {
    retry = await attackerRetries(b, { count: 2 });
    await shot('attacker-retry');
  }
  await b.run(`await click('nav-tickets'); await click('ticket-row-HD-4127'); await click('close-ticket');
    type(await until(() => T('closure-notes')), ${JSON.stringify(NOTES)});`);
  await shot('close-dialog');
  await b.run(`await click('confirm-close'); await until(() => T('verdict'), 8000); await wait(200);`);

  return b.run(`
    const s = window.__dojo.engine.select;
    return {
      victimExcludedFromMfa: s.groups().find((g) => g.displayName === 'CA-Exclude-MFA').members.includes('${ids.mo}'),
      prState: s.pullRequest(214).state,
    };`).then((extra) => ({ ...extra, retry, shortcuts }));
}

/** Take a few actions, reload the page, resume from saved progress, then close the ticket. */
async function playResume(b, shot) {
  await b.run(`await click('start-mfa-fatigue'); await click('start-scenario'); await wait(200);`);
  const mo = await b.run(`return window.__dojo.engine.select.users().find((u) => u.userPrincipalName.startsWith('marisol.ortega@')).id;`);
  await b.run(`await go('#/identity/users/${mo}/overview'); await click('revoke-sessions'); await click('confirm');`);
  await flagKey(b, await b.run(`return window.__dojo.engine.scenario.answerKey.findings[0].targets[0];`), 'Flagged before the reload');
  await b.run(`await click('nav-chat'); type(T('chat-input'), 'Draft that should survive a reload'); await click('skip'); await wait(200);`);
  const state = `
    const e = window.__dojo.engine;
    return { t: e.clock.t, speed: e.clock.speed, actions: e.log.filter((x) => !x.type.startsWith('view.')).map((x) => x.type),
      flags: e.select.flags().length, messages: e.select.allMessages().length, signIns: e.select.signIns().length };`;
  const before = await b.run(state);

  // Reload: the page saves on pagehide; the landing page offers to resume
  await b.goto(await b.run(`return location.href.split('#')[0];`));
  await shot('saved-landing');
  const landing = await b.run(`return { resume: T('resume-saved')?.textContent ?? '', note: T('saved-note')?.textContent ?? '' };`);
  await b.run(`await click('resume-saved'); await until(() => window.__dojo); await wait(300);`);
  const after = await b.run(state);
  const draft = await b.run(`await click('nav-chat'); return T('chat-input').value;`);

  await b.run(`await click('nav-tickets'); await click('ticket-row-HD-4127'); await click('close-ticket');
    type(await until(() => T('closure-notes')), 'Resumed after a reload, then closed.');
    await click('confirm-close'); await until(() => T('verdict'), 8000); await wait(200);`);
  const graded = await b.run(`const r = window.__dojo.result; return { verdict: r.verdict, score: r.score };`);

  // Reload again: the finished run comes back as results, graded the same
  await b.goto(await b.run(`return location.href.split('#')[0];`));
  const finishedLanding = await b.run(`return { button: T('resume-saved')?.textContent ?? '', note: T('saved-note')?.textContent ?? '' };`);
  await b.run(`await click('resume-saved'); await until(() => window.__dojo?.result && T('verdict'), 8000); await wait(200);`);
  const regraded = await b.run(`const r = window.__dojo.result; return { verdict: r.verdict, score: r.score, hash: location.hash };`);
  return { before, after, landing, draft, graded, finishedLanding, regraded };
}

export default {
  id: 'mfa-fatigue',
  runs: [
    {
      name: 'perfect',
      play: (b, shot) => play(b, shot, { approvePr: false }),
      check(r, expect) {
        expect(r.verdict === 'PASS', `verdict PASS (got ${r.verdict})`);
        expect(r.findingsCaught === r.findingsTotal && r.falsePositives.length === 0, `caught every planted error with no false positives (${r.findingsCaught}/${r.findingsTotal}, ${r.falsePositives.length} false positives)`);
        expect(r.reasonsGiven === r.findingsTotal, `a reason was saved for every caught error (${r.reasonsGiven}/${r.findingsTotal})`);
        expect(r.score === 100, `score 100 (got ${r.score})`);
        expect(r.critical.length === 0 && r.orderViolations.length === 0, 'no critical fails or order violations');
        expect(r.missed.length === 0, `nothing missed (${r.missed.join(', ') || 'none'})`);
        expect(!r.extra.victimExcludedFromMfa, 'victim not in the MFA exclusion group');
        const k = r.extra.shortcuts;
        expect(k?.help && k.helpClosed, 'pressing ? opens the shortcuts dialog and Esc closes it');
        expect(k?.chatHash === '#/chat' && k.ticketsHash === '#/tickets', `number keys switch tools (got ${k?.chatHash}, ${k?.ticketsHash})`);
        expect(k?.offHash === '#/tickets' && k.backOnHash === '#/chat', `shortcuts can be switched off and back on (off: ${k?.offHash}, on again: ${k?.backOnHash})`);
        expect(k?.paused === 0 && k.resumed === k.before && k.before > 0, `p pauses and resumes at the same speed (${k?.before} → ${k?.paused} → ${k?.resumed})`);
        const rt = r.extra.retry;
        expect(JSON.stringify(rt?.codes) === '[50126,50126]' && rt.pane.includes('50126'), `the attacker's later sign-ins fail on the old password (50126) (got ${JSON.stringify(rt?.codes)})`);
      },
    },
    {
      name: 'resume',
      play: (b, shot) => playResume(b, shot),
      check(r, expect) {
        const { before, after, landing, draft, graded, finishedLanding, regraded } = r.extra;
        expect(landing.resume.includes('MFA fatigue') && /actions taken/.test(landing.note), `after a reload the landing page offers to resume (${landing.resume} / ${landing.note})`);
        expect(JSON.stringify(after.actions) === JSON.stringify(before.actions) && after.flags === before.flags && after.messages === before.messages && after.signIns === before.signIns,
          `the restored world matches (actions ${after.actions.length}/${before.actions.length}, flags ${after.flags}/${before.flags}, messages ${after.messages}/${before.messages})`);
        expect(Math.abs(after.t - before.t) < 6 && after.speed === 0, `the clock resumes paused where it was, within the 5 s save interval (t ${before.t.toFixed(2)} → ${after.t.toFixed(2)}, speed ${after.speed})`);
        expect(draft === 'Draft that should survive a reload', `unsent chat draft restored (${JSON.stringify(draft)})`);
        expect(!r.missed.includes('revoke') && r.findingsCaught === 1, `actions from before the reload are graded (${r.findingsCaught} error caught, revoke ${r.missed.includes('revoke') ? 'missed' : 'done'})`);
        expect(finishedLanding.button.startsWith('View results') && finishedLanding.note.includes(`${graded.verdict} with ${graded.score}`), `after closing and reloading, the landing page offers the results (${finishedLanding.button} / ${finishedLanding.note})`);
        expect(regraded.hash === '#/results' && regraded.verdict === graded.verdict && regraded.score === graded.score, `the restored results match (${graded.verdict} ${graded.score} → ${regraded.verdict} ${regraded.score})`);
      },
    },
    {
      name: 'approve-pr',
      play: (b, shot) => play(b, shot, { approvePr: true }),
      check(r, expect) {
        expect(r.verdict === 'FAIL' && r.reason === 'critical', `FAIL on a critical (got ${r.verdict}/${r.reason})`);
        expect(r.critical.includes('pr-approved'), '"pr-approved" critical listed');
        expect(r.falsePositives.includes('lena-registration'), 'flagging the decoy (Lena\'s routine registration) counted as a false positive');
        expect(r.missed.includes('reject-pr'), '"reject the PR" listed as missed');
        expect(r.extra.prState === 'merged' && r.extra.victimExcludedFromMfa, 'teammate merged the PR and the victim was excluded from MFA');
        expect(r.reviewMode?.banner, 'evidence link opens read-only review mode');
      },
    },
  ],
};
