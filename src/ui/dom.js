// Tiny DOM helpers. All text goes through text nodes, so user-supplied strings are never parsed as HTML.

/**
 * URLs allowed in href/src: in-app routes (#...), relative paths, and https:, blob: or data:image/
 * URLs. Anything else (javascript:, data:text/html, ...) throws instead of reaching the DOM.
 */
export function safeUrl(value) {
  // Browsers drop tabs and newlines anywhere in a URL and leading control characters and spaces,
  // so check the URL in that form (otherwise "java\nscript:" would slip past).
  const url = String(value).replace(/[\t\n\r]/g, '').replace(/^[\u0000-\u0020]+/, '');
  const scheme = /^([a-z][a-z0-9+.-]*):/i.exec(url)?.[1]?.toLowerCase();
  if (!scheme || scheme === 'https' || scheme === 'blob' || (scheme === 'data' && /^data:image\//i.test(url))) return url;
  throw new TypeError(`h(): refusing unsafe URL "${url.slice(0, 40)}"`);
}

/**
 * Create an element.
 * h('button', { class: 'btn', onclick: fn, disabled: true, dataset: { test: 'x' } }, 'Label')
 */
export function h(tag, attrs, ...children) {
  const el = document.createElement(tag);
  if (attrs && (typeof attrs !== 'object' || attrs instanceof Node || Array.isArray(attrs))) {
    children.unshift(attrs);
    attrs = null;
  }
  for (const [key, value] of Object.entries(attrs || {})) {
    if (value === undefined || value === null || value === false) continue;
    if (key === 'class') el.className = Array.isArray(value) ? value.filter(Boolean).join(' ') : value;
    else if (key === 'dataset') Object.assign(el.dataset, value);
    else if (key === 'style' && typeof value === 'object') Object.assign(el.style, value);
    else if (key.startsWith('on')) {
      // Never let data become an inline event handler
      if (typeof value !== 'function') throw new TypeError(`h(): ${key} must be a function`);
      el.addEventListener(key.slice(2).toLowerCase(), value);
    } else if (key === 'href' || key === 'src') el.setAttribute(key, safeUrl(value));
    else if (key === 'value') el.value = value;
    else if (key === 'checked') el.checked = !!value;
    else if (value === true) el.setAttribute(key, '');
    else el.setAttribute(key, String(value));
  }
  append(el, children);
  return el;
}

function append(el, children) {
  for (const child of children.flat(Infinity)) {
    if (child === null || child === undefined || child === false || child === true) continue;
    el.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
}

export function clear(el) {
  while (el.firstChild) el.firstChild.remove();
  return el;
}

export function mount(el, ...children) {
  clear(el);
  append(el, children);
  return el;
}

/** Inline SVG icon from a small built-in set (original line icons). */
const ICONS = {
  identity: 'M12 12a4 4 0 1 0 0-8 4 4 0 0 0 0 8Zm-7 8a7 7 0 0 1 14 0',
  tickets: 'M4 7a2 2 0 0 1 2-2h12a2 2 0 0 1 2 2v2a2 2 0 0 0 0 4v2a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2v-2a2 2 0 0 0 0-4Zm10-2v12',
  chat: 'M4 6a2 2 0 0 1 2-2h12a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H9l-5 4Z',
  review: 'M7 4v10m0 0a3 3 0 1 0 0 6 3 3 0 0 0 0-6Zm10 6V10a4 4 0 0 0-4-4h-3m0 0 2-2m-2 2 2 2m3 12a3 3 0 1 0 0-6 3 3 0 0 0 0 6Z',
  skip: 'M5 5l9 7-9 7Zm12 0v14',
  pause: 'M8 5v14M16 5v14',
  shield: 'M12 3 19 6v6c0 4.5-3 8-7 9-4-1-7-4.5-7-9V6Z',
  check: 'm5 12 5 5 9-10',
  x: 'M6 6l12 12M18 6 6 18',
  alert: 'M12 4 2 20h20Zm0 6v4m0 3v.5',
  arrow: 'M5 12h14m-6-6 6 6-6 6',
  external: 'M14 4h6v6m0-6-9 9M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5',
  search: 'm20 20-4.5-4.5M11 18a7 7 0 1 1 0-14 7 7 0 0 1 0 14Z',
  replay: 'M4 12a8 8 0 1 0 2.3-5.7M4 4v4h4',
  download: 'M12 4v11m0 0-4-4m4 4 4-4M5 20h14',
};
export function icon(name, cls = 'ico') {
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('fill', 'none');
  svg.setAttribute('stroke', 'currentColor');
  svg.setAttribute('stroke-width', '2');
  svg.setAttribute('stroke-linecap', 'round');
  svg.setAttribute('stroke-linejoin', 'round');
  svg.setAttribute('aria-hidden', 'true');
  svg.setAttribute('class', cls);
  const path = document.createElementNS(ns, 'path');
  path.setAttribute('d', ICONS[name] || ICONS.shield);
  svg.append(path);
  return svg;
}
