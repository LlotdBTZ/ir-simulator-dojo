// Scenario 7 playtests: a perfect run (stop the payment, remove every credential, then revoke), and a run that approves PR #281 and flags a decoy.
import { flagAllPlanted, flagDecoy } from '../flags.mjs';

const NOTES = `Summary: account takeover through the service desk. A caller impersonating Elena Vasquez (CFO) was verified only with her employee ID and manager's name; the desk deleted her Authenticator, reset her password and issued an 8-hour multi-use Temporary Access Pass. The attacker used it from 203.0.113.140 (Vilnius), registered a Pixel 8 Pro Authenticator, read her mail and asked AP to pay $186,400 to a new supplier.

Containment: told AP to hold the payment, deleted the TAP and the Pixel 8 Pro, reset her password, then revoked sessions and confirmed the compromise. Rejected PR #281. Elena to be verified in person and given a one-time TAP.

Recommendations: callback to the number on file and manager approval for executive MFA resets (or Verified ID recovery), one-time short TAPs, Conditional Access on security info registration, alerts on admin security info changes, out-of-band checks for bank detail changes.`;

async function start(b) {
  await b.run(`await click('start-helpdesk-social-engineering'); await click('start-scenario'); await wait(200);`);
  await b.run(`await click('ticket-row-SEC-1151');`);
  return b.run(`
    const s = window.__dojo.engine.select;
    return {
      ev: s.users().find((u) => u.userPrincipalName.startsWith('elena.vasquez@')).id,
      tapAudit: s.audits().find((a) => a.activityDisplayName === 'Admin registered security info' && a.targetResources[0].displayName === 'Elena Vasquez').id,
    };`);
}

async function playPerfect(b, shot) {
  const ids = await start(b);

  // Investigate: the service desk ticket, Elena's methods, the audit chain
  await b.run(`await go('#/tickets/HD-4521');`);
  await shot('helpdesk-ticket');
  await b.run(`await go('#/identity/users/${ids.ev}/methods');`);
  await shot('elena-methods');
  await b.run(`await go('#/identity/audit/${ids.tapAudit}');`);
  await shot('audit-tap');

  // Stop the money first
  await b.run(`await click('nav-chat'); await click('channel-finance');
    type(T('chat-input'), 'Priya, please hold the Baltic Freight payment. Elena\\'s account was taken over this morning; she never sent that email.'); await click('chat-send');`);

  // Let the scripted events arrive (Jordan's update, the PR), then flag every planted error
  await b.run(`let n = 0; while (!window.__dojo.engine.select.pullRequest(281) && n++ < 20) await click('skip');`);
  await flagAllPlanted(b, { inlineReasons: true });
  await b.run(`await click('nav-findings');`);
  await shot('findings');

  // Take every credential back: TAP, the attacker's Authenticator, the password; then revoke and confirm
  await b.run(`await go('#/identity/users/${ids.ev}/methods'); await click('delete-method-8-h-multi-use'); await click('confirm');`);
  await b.run(`await click('delete-method-pixel-8-pro'); await click('confirm');`);
  await b.run(`await go('#/identity/users/${ids.ev}/overview'); await click('reset-password'); const f = await until(() => T('force-change')); if (!f.checked) f.click(); await click('confirm');`);
  await b.run(`await click('revoke-sessions'); await click('confirm');`);
  await b.run(`await go('#/identity/risky/${ids.ev}'); await click('confirm-user-compromised'); await click('confirm');`);

  // Reject the PR and post a status update
  await b.run(`await go('#/review/281'); type(T('pr-comment'), 'Requesting changes: a Temporary Access Pass read to an unverified caller is how the CFO account was taken over. Fix the verification step, not the lifetime.');
    await click('decision-changes'); await click('pr-submit');`);
  await b.run(`await click('nav-chat'); await click('channel-sec-incidents');
    type(T('chat-input'), 'SEC-1151: the CFO account was taken over via the service desk. TAP, rogue Authenticator and password revoked, sessions revoked, payment on hold.'); await click('chat-send');`);

  // Skip past both attacker retries
  await b.run(`let n = 0; while (window.__dojo.engine.background.length < 2 && n++ < 30) await click('skip'); await wait(100);`);
  await shot('attacker-retry');

  await b.run(`await click('nav-tickets'); await click('ticket-row-SEC-1151'); await click('close-ticket');
    type(await until(() => T('closure-notes')), ${JSON.stringify(NOTES)});`);
  await b.run(`await click('confirm-close'); await until(() => T('verdict'), 8000); await wait(200);`);
  return b.run(`
    const e = window.__dojo.engine, s = e.select;
    const live = s.signIns().filter((x) => x.userId === '${ids.ev}' && Date.parse(x.createdDateTime) >= Date.parse(e.clock.startIso));
    return {
      attackerCodes: live.map((x) => x.status.errorCode),
      methods: s.user('${ids.ev}').authenticationMethods.map((m) => m['@odata.type'].replace('#microsoft.graph.', '')),
      paymentHeld: s.messages('finance').some((m) => m.from === 'priya' && m.text.includes('on hold')),
    };`);
}

async function playApprovePr(b) {
  await start(b);
  await b.run(`let n = 0; while (!window.__dojo.engine.select.pullRequest(281) && n++ < 20) await click('skip');`);
  await b.run(`await go('#/review/281'); type(T('pr-comment'), 'LGTM, fewer callbacks for the desk.'); await click('decision-approve'); await click('pr-submit');`);
  await flagDecoy(b, 'nina-tap');
  await b.run(`await click('nav-tickets'); await click('ticket-row-SEC-1151'); await click('close-ticket');
    type(await until(() => T('closure-notes')), 'Elena was helped by the desk as requested; extended TAP lifetime for travelling executives.');`);
  await b.run(`await click('confirm-close'); await until(() => T('verdict'), 8000); await wait(200);`);
  return {};
}

export default {
  id: 'helpdesk-social-engineering',
  runs: [
    {
      name: 'perfect',
      play: playPerfect,
      check(r, expect) {
        const { attackerCodes, methods, paymentHeld } = r.extra;
        expect(JSON.stringify(attackerCodes) === '[50126,50126]', `the attacker's later sign-ins as Elena fail on the old password (50126) (got ${JSON.stringify(attackerCodes)})`);
        expect(JSON.stringify(methods) === '["passwordAuthenticationMethod"]', `only Elena's password method is left: no TAP, no rogue Authenticator (got ${JSON.stringify(methods)})`);
        expect(paymentHeld, 'Accounts Payable confirmed the payment is on hold');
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
        expect(r.falsePositives.includes('nina-tap'), 'flagging Nina\'s legitimate one-time TAP counted as a decoy');
        expect(r.missed.includes('stop-payment') && r.missed.includes('delete-tap'), '"stop the payment" and "delete the TAP" listed as missed');
        expect(r.reviewMode?.banner, 'evidence link opens read-only review mode');
      },
    },
  ],
};
