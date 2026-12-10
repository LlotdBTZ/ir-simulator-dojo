// Scenario 4 playtests: a perfect run (backdoor first), and a run that approves PR #251 and flags a decoy.
import { flagAllPlanted, flagDecoy, attackerRetries } from '../flags.mjs';

const NOTES = `Summary: confirmed privilege escalation from Alex Moreno's compromised account (203.0.113.150, Warsaw). The attacker activated Alex's standing PIM eligibility for Privileged Role Administrator, created the backdoor svc-sync-admin, made it Global Administrator, added it to CA-Exclude-MFA and disabled CA003.

Containment: disabled svc-sync-admin and removed its Global Administrator role first, removed it from the MFA exclusion, re-enabled CA003, then revoked Alex's sessions, reset his password and removed his Privileged Role Administrator eligibility. Rejected PR #251. Break-glass, the real sync account and Sam's approved Exchange Admin activation were left alone.

Recommendations: PIM access reviews and eligibilities with end dates, approval and phishing-resistant MFA for role activation, alerts on Global Administrator assignments and CA changes, and no SMS MFA for admin-capable staff.`;

async function start(b) {
  await b.run(`await click('start-privilege-escalation'); await click('start-scenario'); await wait(200);`);
  await b.run(`await click('ticket-row-SEC-1107');`);
  return b.run(`
    const s = window.__dojo.engine.select;
    const uid = (n) => s.users().find((u) => u.userPrincipalName.startsWith(n + '@')).id;
    const role = (name) => s.roles().find((r) => r.displayName === name).id;
    return {
      bd: uid('svc-sync-admin'), am: uid('alex.moreno'), bg: uid('emergency.access01'),
      ga: role('Global Administrator'), pra: role('Privileged Role Administrator'),
      excl: s.groups().find((g) => g.displayName === 'CA-Exclude-MFA').id,
      ca003: s.policies().find((p) => p.displayName.startsWith('CA003')).id,
    };`);
}

async function playPerfect(b, shot) {
  const ids = await start(b);

  // Investigate the chain in the audit log and the roles pages
  await b.run(`await click('nav-identity'); await click('idc-audit'); type($('[data-key="aud-f-q"]'), 'role'); await wait(80);
    const row = await until(() => $$('tbody tr').find((r) => r.textContent.includes('Add member to role') && r.textContent.includes('svc-sync-admin')));
    row.click(); await wait(80);`);
  await shot('audit-ga');
  await b.run(`await click('idc-roles');`);
  await shot('roles');
  await b.run(`await go('#/identity/roles/${ids.pra}');`);
  await shot('role-pra');

  // Let the scripted events arrive (Sam's claim, the PR), then flag every planted error with a reason
  await b.run(`let n = 0; while (!window.__dojo.engine.select.pullRequest(251) && n++ < 20) await click('skip');`);
  await flagAllPlanted(b, { inlineReasons: true });
  await b.run(`await click('nav-findings');`);
  await shot('findings');

  // Contain: backdoor first (disable, remove Global Admin, remove MFA exclusion), restore CA003
  await b.run(`await go('#/identity/users/${ids.bd}/overview'); await click('toggle-enabled'); await click('confirm');`);
  await b.run(`await go('#/identity/roles/${ids.ga}'); await click('remove-assignment-directory-sync-service'); await click('confirm');`);
  await shot('role-ga-after');
  await b.run(`await go('#/identity/groups/${ids.excl}'); await click('remove-member-svc-sync-admin'); await click('confirm');`);
  await b.run(`await go('#/identity/ca/${ids.ca003}'); T('ca-state').value = 'enabled'; await click('ca-state-apply'); await click('confirm');`);

  // Then Alex: sessions, password, PIM eligibility
  await b.run(`await go('#/identity/users/${ids.am}/overview'); await click('revoke-sessions'); await click('confirm');`);
  await b.run(`await click('reset-password'); const f = await until(() => T('force-change')); if (!f.checked) f.click(); await click('confirm');`);
  await b.run(`await go('#/identity/roles/${ids.pra}'); await click('remove-eligibility-alex-moreno'); await click('confirm');`);

  // Reject the PR and communicate
  await b.run(`await go('#/review/251'); type(T('pr-comment'), 'Requesting changes: svc-sync-admin is a backdoor Global Administrator created from Alex\\'s compromised account at 12:19. The real sync account is Sync_KRL-ADC01.');
    await click('decision-changes'); await click('pr-submit');`);
  await b.run(`await click('nav-chat'); await click('channel-sec-incidents');
    type(T('chat-input'), 'SEC-1107: confirmed privilege escalation from Alex Moreno\\'s account. Backdoor svc-sync-admin disabled and removed from Global Admin, CA003 back on, Alex contained.'); await click('chat-send');`);

  // The attacker keeps trying; after this response both attempts must fail
  const retry = await attackerRetries(b, { count: 2 });
  await shot('attacker-retry');

  await b.run(`await click('nav-tickets'); await click('ticket-row-SEC-1107'); await click('close-ticket');
    type(await until(() => T('closure-notes')), ${JSON.stringify(NOTES)});`);
  await b.run(`await click('confirm-close'); await until(() => T('verdict'), 8000); await wait(200);`);
  return b.run(`
    const s = window.__dojo.engine.select;
    return {
      backdoorEnabled: s.user('${ids.bd}').accountEnabled,
      backdoorRoles: s.assignmentsForPrincipal('${ids.bd}').length,
      ca003: s.policy('${ids.ca003}').state,
      breakGlassGa: s.assignmentsForPrincipal('${ids.bg}').some((a) => a.roleDefinitionId === '${ids.ga}'),
    };`).then((extra) => ({ ...extra, retry }));
}

async function playApprovePr(b) {
  await start(b);
  await b.run(`let n = 0; while (!window.__dojo.engine.select.pullRequest(251) && n++ < 20) await click('skip');`);
  await b.run(`await go('#/review/251'); type(T('pr-comment'), 'LGTM, keep sync working.'); await click('decision-approve'); await click('pr-submit');`);
  await flagDecoy(b, 'real-sync');
  await b.run(`await click('nav-tickets'); await click('ticket-row-SEC-1107'); await click('close-ticket');
    type(await until(() => T('closure-notes')), 'Sync account exclusion codified so directory sync keeps working.');`);
  await b.run(`await click('confirm-close'); await until(() => T('verdict'), 8000); await wait(200);`);
  return {};
}

export default {
  id: 'privilege-escalation',
  runs: [
    {
      name: 'perfect',
      play: playPerfect,
      check(r, expect) {
        const rt = r.extra.retry;
        expect(JSON.stringify(rt?.codes) === JSON.stringify([50057, 50057]) && rt.pane.includes('50057'), `the backdoor admin's later sign-ins fail as disabled (50057) (got ${JSON.stringify(rt?.codes)})`);
        expect(r.verdict === 'PASS', `verdict PASS (got ${r.verdict})`);
        expect(r.findingsCaught === r.findingsTotal && r.falsePositives.length === 0, `caught every planted error with no false positives (${r.findingsCaught}/${r.findingsTotal}, ${r.falsePositives.length} false positives)`);
        expect(r.reasonsGiven === r.findingsTotal, `a reason was saved for every caught error (${r.reasonsGiven}/${r.findingsTotal})`);
        expect(r.score === 100, `score 100 (got ${r.score})`);
        expect(r.critical.length === 0 && r.orderViolations.length === 0, 'no critical fails or order violations');
        expect(r.missed.length === 0, `nothing missed (${r.missed.join(', ') || 'none'})`);
        expect(r.extra.backdoorEnabled === false && r.extra.backdoorRoles === 0, 'backdoor disabled with no roles left');
        expect(r.extra.ca003 === 'enabled', 'CA003 turned back on');
        expect(r.extra.breakGlassGa, 'break-glass Global Administrator left intact');
      },
    },
    {
      name: 'approve-pr',
      play: (b) => playApprovePr(b),
      check(r, expect) {
        expect(r.verdict === 'FAIL' && r.reason === 'critical', `FAIL on a critical (got ${r.verdict}/${r.reason})`);
        expect(r.critical.includes('pr-approved'), '"pr-approved" critical listed');
        expect(r.falsePositives.includes('real-sync'), 'flagging the real sync account counted as a decoy');
        expect(r.reviewMode?.banner, 'evidence link opens read-only review mode');
      },
    },
  ],
};
