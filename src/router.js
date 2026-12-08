// Hash router: #/app/part/part?key=value. Hash routing keeps deep links working on GitHub Pages.

export function parseHash(hash = location.hash) {
  const [path, qs] = hash.replace(/^#\/?/, '').split('?');
  return {
    parts: path.split('/').filter(Boolean).map(decodeURIComponent),
    query: new URLSearchParams(qs || ''),
  };
}

export function go(hash) {
  if (location.hash === hash) window.dispatchEvent(new HashChangeEvent('hashchange'));
  else location.hash = hash;
}

export const link = (...parts) => `#/${parts.filter((p) => p !== undefined && p !== null && p !== '').map(encodeURIComponent).join('/')}`;
