// Shared UI components built on the h() helper.
import { h, icon } from './dom.js';
import { initials } from './format.js';
import { REASON_MAX } from '../engine/actions.js';

// ---------- Modal ----------
let openModals = 0;
export function modal({ title, body, actions = [], wide = false, onClose, test }) {
  const previouslyFocused = document.activeElement;
  const close = () => {
    backdrop.remove();
    document.removeEventListener('keydown', onKey);
    openModals--;
    previouslyFocused?.focus?.();
    onClose?.();
  };
  const onKey = (e) => {
    if (e.key === 'Escape') close();
    if (e.key === 'Tab') {
      const f = [...dialog.querySelectorAll('button, [href], input, select, textarea')].filter((x) => !x.disabled);
      if (!f.length) return;
      if (e.shiftKey && document.activeElement === f[0]) { e.preventDefault(); f.at(-1).focus(); }
      else if (!e.shiftKey && document.activeElement === f.at(-1)) { e.preventDefault(); f[0].focus(); }
    }
  };
  const titleId = `modal-title-${Date.now()}`;
  const dialog = h('div', { class: ['modal', wide && 'modal-wide'], role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': titleId, dataset: test ? { test } : undefined },
    h('div', { class: 'modal-head' }, h('h2', { id: titleId }, title)),
    h('div', { class: 'modal-body' }, body),
    actions.length
      ? h('div', { class: 'modal-foot' },
        actions.map((a) =>
          h('button', {
            class: ['btn', a.kind && `btn-${a.kind}`],
            type: 'button',
            dataset: a.test ? { test: a.test } : undefined,
            onclick: async () => {
              const keep = await a.onClick?.(close);
              if (keep !== false) close();
            },
          }, a.label)))
      : null,
  );
  const backdrop = h('div', { class: 'modal-backdrop', onmousedown: (e) => { if (e.target === backdrop) close(); } }, dialog);
  document.body.append(backdrop);
  document.addEventListener('keydown', onKey);
  openModals++;
  queueMicrotask(() => (dialog.querySelector('textarea, input, select') ?? dialog.querySelector('.modal-foot .btn:last-child'))?.focus());
  return { close, el: dialog };
}
export const isModalOpen = () => openModals > 0;

export function confirmDialog({ title, message, confirmLabel = 'Confirm', danger = false, test }) {
  return new Promise((resolve) => {
    let done = false;
    modal({
      title,
      test,
      body: typeof message === 'string' ? h('p', null, message) : message,
      onClose: () => { if (!done) resolve(false); },
      actions: [
        { label: 'Cancel', onClick: () => { done = true; resolve(false); } },
        { label: confirmLabel, kind: danger ? 'danger-solid' : 'primary', test: 'confirm', onClick: () => { done = true; resolve(true); } },
      ],
    });
  });
}

// ---------- Toasts ----------
const APP_COLORS = { identity: 'var(--identity)', tickets: 'var(--tickets)', chat: 'var(--chat)', review: 'var(--review)', system: 'var(--accent-2)' };
export function toast({ title, body = '', app = 'system', onClick, timeout = 5000 }) {
  const host = document.getElementById('toasts');
  if (!host) return;
  const el = h('button', {
    class: 'toast', type: 'button',
    onclick: () => { el.remove(); onClick?.(); },
  },
  h('span', { class: 'toast-app', style: { background: APP_COLORS[app] ?? APP_COLORS.system } }),
  h('span', null, h('strong', null, title), body ? h('span', null, body.length > 90 ? `${body.slice(0, 90)}…` : body) : null),
  h('span', { class: 'toast-x', 'aria-hidden': 'true' }, '×'));
  host.append(el);
  while (host.children.length > 3) host.firstChild.remove();
  setTimeout(() => el.remove(), timeout);
}

// ---------- Small pieces ----------
export function avatar(person, size = '') {
  return h('span', { class: ['avatar', size && `avatar-${size}`], style: { background: person?.color ?? '#64748b' }, 'aria-hidden': 'true' }, initials(person?.displayName));
}

export const badge = (text, kind = '') => h('span', { class: ['badge', kind && `badge-${kind}`] }, text);

export function kv(pairs) {
  return h('dl', { class: 'kv' }, pairs.filter(Boolean).flatMap(([k, v]) => [h('dt', null, k), h('dd', null, v ?? '—')]));
}

export function tabs(items, active) {
  return h('div', { class: 'tabs', role: 'tablist' },
    items.map((t) => h('a', { class: 'tab', role: 'tab', href: t.href, 'aria-selected': String(t.id === active), dataset: { test: `tab-${t.id}` } }, t.label, t.count !== undefined ? h('span', { class: 'badge', style: { marginLeft: '6px' } }, t.count) : null)));
}

/**
 * Data table.
 * columns: [{ label, render(row) | key, class }]
 */
export function table({ columns, rows, onRowClick, rowClass, empty = 'No results', rowTest }) {
  if (!rows.length) return h('div', { class: 'empty' }, empty);
  return h('div', { class: 'table-wrap' },
    h('table', { class: 'table' },
      h('thead', null, h('tr', null, columns.map((c) => h('th', { class: c.class, scope: 'col' }, c.label)))),
      h('tbody', null,
        rows.map((row) =>
          h('tr', {
            class: [onRowClick && 'clickable', rowClass?.(row)],
            tabindex: onRowClick ? '0' : undefined,
            dataset: rowTest ? { test: rowTest(row) } : undefined,
            onclick: onRowClick ? () => onRowClick(row) : undefined,
            onkeydown: onRowClick ? (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); onRowClick(row); } } : undefined,
          }, columns.map((c) => h('td', { class: c.class }, c.render ? c.render(row) : row[c.key] ?? '—')))))));
}

export function pageHead({ crumbs = [], title, actions }) {
  return h('div', { class: 'page-head' },
    h('div', null,
      crumbs.length ? h('div', { class: 'crumbs' }, crumbs.flatMap((c, i) => [i ? ' / ' : '', c.href ? h('a', { href: c.href }, c.label) : c.label])) : null,
      h('h1', null, title)),
    actions ? h('div', { class: 'btn-group' }, actions) : null);
}

export function button(label, { kind, onClick, disabled, test, ico, size, title } = {}) {
  return h('button', {
    class: ['btn', kind && `btn-${kind}`, size && `btn-${size}`], type: 'button', disabled, title,
    dataset: test ? { test } : undefined, onclick: onClick,
  }, ico ? icon(ico) : null, label);
}

// ---------- Markdown-lite (headings, lists, bold, italics, inline code, paragraphs) ----------
function inline(text) {
  const out = [];
  const re = /(\*\*[^*]+\*\*|`[^`]+`|\*[^*]+\*)/g;
  let last = 0;
  for (const m of text.matchAll(re)) {
    if (m.index > last) out.push(text.slice(last, m.index));
    const tok = m[0];
    if (tok.startsWith('**')) out.push(h('strong', null, tok.slice(2, -2)));
    else if (tok.startsWith('`')) out.push(h('code', null, tok.slice(1, -1)));
    else out.push(h('em', null, tok.slice(1, -1)));
    last = m.index + tok.length;
  }
  if (last < text.length) out.push(text.slice(last));
  return out;
}
export function markdown(src) {
  const root = h('div', { class: 'prose' });
  let list = null;
  let para = [];
  const flush = () => {
    if (para.length) root.append(h('p', null, inline(para.join(' '))));
    para = [];
  };
  for (const raw of String(src).split('\n')) {
    const line = raw.trimEnd();
    const heading = line.match(/^(#{1,4})\s+(.*)$/);
    const bullet = line.match(/^\s*(?:[-*]|(\d+)\.)\s+(.*)$/);
    if (heading) {
      flush(); list = null;
      root.append(h(`h${Math.min(heading[1].length + 1, 4)}`, null, inline(heading[2])));
    } else if (bullet) {
      flush();
      const tag = bullet[1] ? 'ol' : 'ul';
      if (!list || list.tagName.toLowerCase() !== tag) { list = h(tag); root.append(list); }
      list.append(h('li', null, inline(bullet[2])));
    } else if (!line.trim()) {
      flush(); list = null;
    } else {
      list = null;
      para.push(line.trim());
    }
  }
  flush();
  return root;
}

// ---------- Finding flags ----------
/**
 * Toggle that flags a piece of evidence as a finding (or removes the flag).
 * kind/id must match the answer key's "kind:id" targets; label is what the Findings page shows.
 */
export function flagButton(ctx, kind, id, label) {
  const on = ctx.select.isFlagged(kind, String(id));
  return h('button', {
    class: ['btn', 'btn-sm', 'flag-btn', on && 'is-flagged'],
    type: 'button',
    disabled: ctx.readOnly,
    'aria-pressed': String(on),
    title: on ? 'Remove this finding' : 'Flag as a finding',
    dataset: { test: `flag-${kind}-${id}` },
    onclick: (e) => {
      e.stopPropagation();
      if (on) ctx.act('finding.unflag', { kind, id: String(id) }, 'Flag removed');
      else openFlagDialog(ctx, kind, String(id), label);
    },
  }, '⚑', on ? ' Flagged' : ' Flag');
}

/** Flag dialog: shows what is being flagged and takes an optional one-line reason (Enter flags). */
function openFlagDialog(ctx, kind, id, label) {
  const reason = h('input', {
    class: 'input', type: 'text', maxlength: String(REASON_MAX), dataset: { test: 'flag-reason' },
    placeholder: 'Why is this an error? (one line, optional)', 'aria-label': 'Why is this an error?',
  });
  const flag = () => {
    if (!ctx.act('finding.flag', { kind, id, label }, 'Flagged as a finding')) return false;
    const text = reason.value.trim();
    if (text) ctx.act('finding.note', { kind, id, reason: text });
    return undefined;
  };
  const dlg = modal({
    title: 'Flag as a finding',
    test: 'flag-dialog',
    body: h('div', { class: 'stack' },
      h('div', { class: 'subcard' }, h('strong', null, label)),
      h('label', { class: 'field' }, 'Why is this an error? (not scored; shown in your debrief)', reason),
      h('p', { class: 'hint', style: { margin: 0 } }, 'Flagging something harmless is a false positive and costs points.')),
    actions: [
      { label: 'Cancel' },
      { label: 'Flag', kind: 'primary', test: 'confirm', onClick: flag },
    ],
  });
  reason.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      if (flag() !== false) dlg.close();
    }
  });
}
