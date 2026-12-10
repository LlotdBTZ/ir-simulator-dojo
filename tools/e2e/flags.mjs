// Shared playtest helpers for flagging evidence through the UI.
// Navigation uses the app's own routeForFlag() (the Findings page links), then clicks the Flag toggle
// and confirms the flag dialog, optionally typing a one-line reason there.

/** Flag one piece of evidence by its "kind:id" key; `reason` is typed into the flag dialog. */
export async function flagKey(b, key, reason = '') {
  await b.run(`
    const [kind, ...rest] = ${JSON.stringify(key)}.split(':');
    const id = rest.join(':');
    const { routeForFlag } = await import(new URL('src/apps/findings.js', location.href).href);
    await go(routeForFlag({ select: window.__dojo.engine.select }, { kind, id }));
    await wait(100);
    if (!window.__dojo.engine.select.isFlagged(kind, id)) {
      await click('flag-' + kind + '-' + id);
      const input = await until(() => T('flag-reason'));
      if (${JSON.stringify(reason)}) type(input, ${JSON.stringify(reason)});
      await click('confirm');
      await until(() => window.__dojo.engine.select.isFlagged(kind, id));
    }`);
}

/**
 * Flag one target of every planted error in the running scenario. For each error it picks the first
 * target that still exists in the world (a revoked grant, for example, can no longer be opened).
 */
export async function flagAllPlanted(b, { inlineReasons = false } = {}) {
  const keys = await b.run(`
    const s = window.__dojo.engine.select;
    const exists = (kind, id) => {
      switch (kind) {
        case 'grant': return s.grants().some((g) => g.id === id);
        case 'servicePrincipal': return !!s.servicePrincipal(id);
        case 'device': return !!s.device(id);
        case 'pr': return !!s.pullRequest(id);
        case 'chat': return s.allMessages().some((m) => m.id === id);
        case 'ticketComment': return s.tickets().some((t) => t.comments.some((c) => c.id === id));
        case 'authMethod': return s.users().some((u) => u.authenticationMethods.some((m) => m.id === id));
        case 'roleAssignment': return s.roleAssignments().some((a) => a.id === id);
        case 'roleEligibility': return s.roleEligibilities().some((e) => e.id === id);
        default: return true;
      }
    };
    return window.__dojo.engine.scenario.answerKey.findings.map((f) =>
      f.targets.find((t) => { const [k, ...r] = t.split(':'); return exists(k, r.join(':')); }) ?? f.targets[0]);`);
  for (const key of keys) await flagKey(b, key, inlineReasons ? `Planted error at ${key.split(':')[0]} evidence` : '');
  return keys.length;
}

/** Flag one target of a scenario decoy (tempting but benign evidence) by decoy id. */
export async function flagDecoy(b, decoyId) {
  const key = await b.run(`return window.__dojo.engine.scenario.answerKey.decoys.find((d) => d.id === ${JSON.stringify(decoyId)}).targets[0];`);
  await flagKey(b, key);
}

/** Give every current flag a one-line reason through the Findings page (type, then Enter to save). */
export async function addReasons(b, reasonFor = (label) => `Suspicious: ${label.slice(0, 80)}`) {
  const flags = await b.run(`await go('#/findings'); return window.__dojo.engine.select.flags().map((f) => ({ key: f.key, label: f.label }));`);
  for (const f of flags) {
    await b.run(`
      const el = await until(() => T(${JSON.stringify(`reason-${f.key}`)}));
      el.focus(); type(el, ${JSON.stringify(reasonFor(f.label))});
      el.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true })); await wait(60);`);
  }
  return flags.length;
}

/**
 * Skip ahead until the attacker's first background sign-in attempt (signIn.add) is logged, open it in
 * the sign-in log, and return its error codes (newest first) plus the detail pane's text.
 */
export async function attackerRetries(b, { count = 1 } = {}) {
  return b.run(`
    const e = window.__dojo.engine;
    const live = () => e.select.signIns().filter((s) => Date.parse(s.createdDateTime) >= Date.parse(e.clock.startIso));
    let n = 0; while (live().length < ${count} && n++ < 30) await click('skip');
    const rows = live(); if (!rows.length) return null;
    await go('#/identity/signins/' + rows[0].id);
    await until(() => T('signin-detail')); await click('si-tab-basic');
    const pane = T('signin-detail');
    return { codes: rows.map((s) => s.status.errorCode), pane: pane.textContent };`);
}
