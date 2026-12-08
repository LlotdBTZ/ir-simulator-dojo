// Unified diff -> rows with old/new line numbers.
import { h } from '../../ui/dom.js';

export function parseUnifiedDiff(text) {
  const rows = [];
  let oldNo = 0;
  let newNo = 0;
  for (const line of text.replace(/\n$/, '').split('\n')) {
    const hunk = line.match(/^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@(.*)$/);
    if (hunk) {
      oldNo = Number(hunk[1]);
      newNo = Number(hunk[2]);
      rows.push({ kind: 'hunk', text: line });
    } else if (line.startsWith('+')) {
      rows.push({ kind: 'add', newNo: newNo++, text: line.slice(1) });
    } else if (line.startsWith('-')) {
      rows.push({ kind: 'del', oldNo: oldNo++, text: line.slice(1) });
    } else {
      rows.push({ kind: 'ctx', oldNo: oldNo++, newNo: newNo++, text: line.slice(1) });
    }
  }
  return rows;
}

export function diffView(file) {
  const rows = parseUnifiedDiff(file.diff);
  return h('div', { class: 'diff-file card' },
    h('div', { class: 'diff-head' },
      h('span', { class: 'mono' }, file.path),
      h('span', { class: 'diff-stat' }, h('span', { class: 'add' }, `+${file.additions ?? rows.filter((r) => r.kind === 'add').length}`), ' ', h('span', { class: 'del' }, `-${file.deletions ?? rows.filter((r) => r.kind === 'del').length}`))),
    h('div', { class: 'table-wrap' },
      h('table', { class: 'diff' },
        h('tbody', null,
          rows.map((r) =>
            r.kind === 'hunk'
              ? h('tr', { class: 'diff-hunk' }, h('td', { colspan: '3' }, r.text))
              : h('tr', { class: `diff-${r.kind}` },
                h('td', { class: 'ln' }, r.oldNo ?? ''),
                h('td', { class: 'ln' }, r.newNo ?? ''),
                h('td', { class: 'code' }, h('span', { class: 'sign' }, r.kind === 'add' ? '+' : r.kind === 'del' ? '-' : ' '), r.text)))))));
}
