import { h, mount } from '../../ui/dom.js';
import { kv, pageHead } from '../../ui/components.js';

export function renderOverview(el, ctx) {
  const org = ctx.select.org();
  const now = Date.parse(ctx.now());
  const last24 = ctx.select.signIns().filter((s) => now - Date.parse(s.createdDateTime) <= 86400e3);
  const failed = last24.filter((s) => s.status.errorCode !== 0).length;
  const risky = last24.filter((s) => ['medium', 'high'].includes(s.riskLevelDuringSignIn)).length;

  const stat = (label, value, href, kind) =>
    h('a', { class: ['card', 'stat', kind && `stat-${kind}`], href }, h('span', { class: 'stat-value' }, String(value)), h('span', { class: 'stat-label' }, label));

  mount(el,
    pageHead({ title: 'Overview' }),
    h('div', { class: 'stat-grid' },
      stat('Users', ctx.select.users().length, '#/identity/users'),
      stat('Groups', ctx.select.groups().length, '#/identity/groups'),
      stat('Conditional Access policies', ctx.select.policies().length, '#/identity/ca'),
      stat('Sign-ins (24h)', last24.length, '#/identity/signins'),
      stat('Failed sign-ins (24h)', failed, '#/identity/signins', failed ? 'warn' : ''),
      stat('Medium/high-risk sign-ins (24h)', risky, '#/identity/signins', risky ? 'bad' : '')),
    h('div', { class: 'card card-pad', style: { marginTop: '16px' } },
      h('h3', null, 'Tenant'),
      kv([
        ['Name', org.displayName],
        ['Primary domain', org.domain],
        ['Tenant ID', h('span', { class: 'mono' }, org.tenantId ?? '—')],
        ['Location', org.primaryLocation ?? '—'],
        ['Your role', 'Security Administrator (scenario)'],
      ])));
}
