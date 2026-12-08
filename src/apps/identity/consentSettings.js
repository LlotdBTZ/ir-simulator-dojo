// Tenant user-consent setting (authorizationPolicy.defaultUserRolePermissions.permissionGrantPoliciesAssigned).
import { h, mount } from '../../ui/dom.js';
import { kv, pageHead, confirmDialog, button, flagButton } from '../../ui/components.js';

const OPTIONS = [
  { id: 'none', label: 'Do not allow user consent', hint: 'An administrator must consent for every application.' },
  { id: 'verifiedLow', label: 'Allow user consent for apps from verified publishers, for selected permissions', hint: 'Users can only consent to low-impact permissions requested by apps from verified publishers or apps registered in this organization.' },
  { id: 'all', label: 'Allow user consent for apps', hint: 'Users can consent to any application, from any publisher, accessing their data.' },
];

export function renderConsentSettings(el, ctx) {
  ctx.view('consentSettings', 'authorizationPolicy');
  const current = ctx.select.consentPolicy();
  const st = ctx.state('idc.consent', { choice: current });
  if (!OPTIONS.some((o) => o.id === st.choice)) st.choice = current;
  const ro = ctx.readOnly;
  const policy = ctx.select.authorizationPolicy();

  const save = async () => {
    const opt = OPTIONS.find((o) => o.id === st.choice);
    const ok = await confirmDialog({
      title: 'Change user consent settings?',
      message: `New setting: "${opt.label}". This applies to every user in the organization immediately and is logged.`,
      confirmLabel: 'Save', test: 'confirm-consent-settings',
    });
    if (ok) ctx.act('tenant.setUserConsent', { policy: st.choice }, 'User consent settings saved');
  };

  mount(el,
    pageHead({ crumbs: [{ label: 'Identity console' }, { label: 'Enterprise applications', href: '#/identity/apps' }], title: 'Consent and permissions', actions: [flagButton(ctx, 'consentSettings', 'authorizationPolicy', `Consent settings: ${OPTIONS.find((o) => o.id === current)?.label}`)] }),
    h('div', { class: 'card card-pad stack' },
      h('h3', { style: { margin: 0 } }, 'User consent for applications'),
      h('p', { class: 'muted', style: { margin: 0 } }, 'Configure whether users are allowed to consent for applications to access your organization\'s data.'),
      h('div', { class: 'review-options', role: 'radiogroup', 'aria-label': 'User consent setting' },
        OPTIONS.map((o) =>
          h('label', { class: 'review-option' },
            h('input', { type: 'radio', name: 'user-consent', value: o.id, checked: st.choice === o.id, disabled: ro, dataset: { test: `consent-${o.id}` }, onchange: () => { st.choice = o.id; ctx.rerender(); } }),
            h('span', null, h('strong', null, o.label, o.id === current ? h('span', { class: 'badge badge-info', style: { marginLeft: '8px' } }, 'current') : null), h('span', { class: 'muted small' }, o.hint))))),
      h('div', null, button('Save', { kind: 'primary', disabled: ro || st.choice === current, onClick: save, test: 'save-consent-settings' }))),
    h('div', { class: 'card card-pad', style: { marginTop: '14px' } },
      h('h3', null, 'Policy details'),
      kv([
        ['Policy', policy.displayName],
        ['Permission grant policies assigned', h('span', { class: 'mono' }, policy.defaultUserRolePermissions.permissionGrantPoliciesAssigned.join(', ') || '(none)')],
        ['Admin consent requests', 'Not configured'],
      ])));
}
