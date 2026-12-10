// Identity console: an original admin UI over Graph-shaped identity data.
import { h, mount } from '../../ui/dom.js';
import { renderOverview } from './overview.js';
import { renderUsers } from './users.js';
import { renderUserDetail } from './userDetail.js';
import { renderGroups } from './groups.js';
import { renderPolicies } from './caPolicies.js';
import { renderSignIns } from './signIns.js';
import { renderAudit } from './audit.js';
import { renderEnterpriseApps } from './enterpriseApps.js';
import { renderConsentSettings } from './consentSettings.js';
import { renderRiskyUsers, renderDetections } from './protection.js';
import { renderDevices } from './devices.js';
import { renderRoles } from './roles.js';
import { renderAppRegistrations } from './appRegistrations.js';

const SECTIONS = [
  { id: 'overview', label: 'Overview' },
  { id: 'users', label: 'Users' },
  { id: 'groups', label: 'Groups' },
  { id: 'roles', label: 'Roles and administrators' },
  { id: 'devices', label: 'Devices' },
  { id: 'apps', label: 'Enterprise applications' },
  { id: 'appreg', label: 'App registrations' },
  { id: 'consent', label: 'Consent and permissions' },
  { id: 'ca', label: 'Conditional Access' },
  { id: 'risky', label: 'Risky users' },
  { id: 'detections', label: 'Risk detections' },
  { id: 'signins', label: 'Sign-in logs' },
  { id: 'audit', label: 'Audit logs' },
];

export default {
  id: 'identity',
  label: 'Identity console',
  icon: 'identity',
  color: 'var(--identity)',
  render(el, ctx, params) {
    const section = params[0] ?? 'overview';
    const org = ctx.select.org();
    const content = h('section', { class: 'idc-content' });
    mount(el,
      h('div', { class: 'idc' },
        h('nav', { class: 'idc-nav', 'aria-label': 'Identity console sections' },
          h('div', { class: 'idc-tenant' }, h('strong', null, org.displayName), h('span', { class: 'muted small' }, org.domain)),
          SECTIONS.map((s) => h('a', { href: `#/identity/${s.id}`, 'aria-current': section === s.id ? 'page' : undefined, dataset: { test: `idc-${s.id}` } }, s.label))),
        content));
    const rest = params.slice(1);
    switch (section) {
      case 'users':
        return rest[0] ? renderUserDetail(content, ctx, rest) : renderUsers(content, ctx);
      case 'groups':
        return renderGroups(content, ctx, rest);
      case 'roles':
        return renderRoles(content, ctx, rest);
      case 'devices':
        return renderDevices(content, ctx, rest);
      case 'risky':
        return renderRiskyUsers(content, ctx, rest);
      case 'detections':
        return renderDetections(content, ctx, rest);
      case 'apps':
        return renderEnterpriseApps(content, ctx, rest);
      case 'appreg':
        return renderAppRegistrations(content, ctx, rest);
      case 'consent':
        return renderConsentSettings(content, ctx);
      case 'ca':
        return renderPolicies(content, ctx, rest);
      case 'signins':
        return renderSignIns(content, ctx, rest);
      case 'audit':
        return renderAudit(content, ctx, rest);
      default:
        return renderOverview(content, ctx);
    }
  },
};
