// Formatting helpers (time zone aware, locale fixed to en-US for consistent screenshots).

const cache = new Map();
function fmt(tz, opts) {
  const key = tz + JSON.stringify(opts);
  if (!cache.has(key)) cache.set(key, new Intl.DateTimeFormat('en-US', { timeZone: tz, ...opts }));
  return cache.get(key);
}

export const fmtDateTime = (iso, tz) =>
  iso ? fmt(tz, { month: 'short', day: 'numeric', year: 'numeric', hour: 'numeric', minute: '2-digit', second: '2-digit' }).format(new Date(iso)) : '—';
export const fmtShort = (iso, tz) =>
  iso ? fmt(tz, { month: 'numeric', day: 'numeric', hour: 'numeric', minute: '2-digit', second: '2-digit' }).format(new Date(iso)) : '—';
export const fmtTime = (iso, tz) => (iso ? fmt(tz, { hour: 'numeric', minute: '2-digit' }).format(new Date(iso)) : '—');
export const fmtClock = (iso, tz) => fmt(tz, { hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23' }).format(new Date(iso));
export const fmtDay = (iso, tz) => fmt(tz, { weekday: 'short', month: 'short', day: 'numeric', year: 'numeric' }).format(new Date(iso));
export const tzAbbr = (iso, tz) => fmt(tz, { timeZoneName: 'short' }).formatToParts(new Date(iso)).find((p) => p.type === 'timeZoneName')?.value ?? tz;

export function fmtDuration(seconds) {
  if (seconds === null || seconds === undefined) return '—';
  const s = Math.max(0, Math.round(seconds));
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m ${String(s % 60).padStart(2, '0')}s`;
  const h = Math.floor(m / 60);
  return `${h}h ${String(m % 60).padStart(2, '0')}m`;
}

export const initials = (name = '?') =>
  name.replace(/\(.*?\)/g, '').trim().split(/\s+/).slice(0, 2).map((p) => p[0]?.toUpperCase() ?? '').join('') || '?';

const METHOD_LABELS = {
  passwordAuthenticationMethod: 'Password',
  microsoftAuthenticatorAuthenticationMethod: 'Authenticator app',
  phoneAuthenticationMethod: 'Phone (SMS / voice)',
  fido2AuthenticationMethod: 'Security key (FIDO2)',
  emailAuthenticationMethod: 'Email',
  softwareOathAuthenticationMethod: 'Software OATH token',
  temporaryAccessPassAuthenticationMethod: 'Temporary Access Pass',
  windowsHelloForBusinessAuthenticationMethod: 'Windows Hello for Business',
};
export const methodType = (m) => (m['@odata.type'] ?? '').replace('#microsoft.graph.', '');
export const methodLabel = (m) => METHOD_LABELS[methodType(m)] ?? methodType(m);
export const methodDetail = (m) => m.displayName ?? m.phoneNumber ?? m.emailAddress ?? m.model ?? '';

export const signInStatus = (s) => (s.status?.errorCode === 0 ? 'Success' : 'Failure');

export const RISK_EVENT_LABELS = {
  unlikelyTravel: 'Atypical travel',
  anomalousToken: 'Anomalous token',
  unfamiliarFeatures: 'Unfamiliar sign-in properties',
  anonymizedIPAddress: 'Anonymous IP address',
  maliciousIPAddress: 'Malicious IP address',
  passwordSpray: 'Password spray',
};

export const CA_STATE_LABELS = {
  enabled: 'On',
  disabled: 'Off',
  enabledForReportingButNotEnforced: 'Report-only',
};

export const fmtLocation = (l) => (l ? [l.city, l.state, l.countryOrRegion].filter(Boolean).join(', ') : '—');
