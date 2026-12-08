// Tickets: a generic service-desk queue. Closing your assigned incident ends the scenario.
import { h, mount } from '../../ui/dom.js';
import { table, badge, kv, pageHead, modal, avatar, button, flagButton } from '../../ui/components.js';
import { fmtDateTime, fmtShort } from '../../ui/format.js';

const STATUSES = ['Open', 'In progress', 'Waiting'];
const PRIORITY_KIND = { Critical: 'bad', High: 'bad', Medium: 'warn', Low: '' };
const statusBadge = (s) => badge(s, s === 'Closed' ? 'ok' : s === 'In progress' ? 'info' : s === 'Waiting' ? 'warn' : '');

export default {
  id: 'tickets',
  label: 'Tickets',
  icon: 'tickets',
  color: 'var(--tickets)',
  render(el, ctx, params) {
    const [key] = params;
    if (key) return renderTicket(el, ctx, key);
    return renderQueue(el, ctx);
  },
};

const who = (ctx, id) => (id === 'responder' ? 'You' : ctx.select.nameOf(id));
const personFor = (ctx, id) => (id === 'responder' ? ctx.select.responder() : ctx.select.person(id) ?? { displayName: id });

function renderQueue(el, ctx) {
  const st = ctx.state('tickets.queue', { view: 'mine' });
  const all = ctx.select.tickets().sort((a, b) => String(b.updatedDateTime).localeCompare(String(a.updatedDateTime)));
  const rows = st.view === 'mine' ? all.filter((t) => t.assignee === 'responder') : all;
  const filterBtn = (id, label, count) =>
    h('button', { class: 'tab', type: 'button', 'aria-selected': String(st.view === id), onclick: () => { st.view = id; ctx.rerender(); } }, label, h('span', { class: 'badge', style: { marginLeft: '6px' } }, String(count)));
  mount(el,
    pageHead({ crumbs: [{ label: 'Service desk' }], title: 'Ticket queue' }),
    h('div', { class: 'tabs', role: 'tablist' },
      filterBtn('mine', 'Assigned to me', all.filter((t) => t.assignee === 'responder').length),
      filterBtn('all', 'All tickets', all.length)),
    h('div', { class: 'card' },
      table({
        columns: [
          { label: 'Key', class: 'nowrap', render: (t) => h('a', { href: `#/tickets/${t.key}`, class: 'mono' }, t.key) },
          { label: 'Summary', render: (t) => h('span', { class: 'ticket-summary' }, t.summary) },
          { label: 'Type', render: (t) => t.type },
          { label: 'Priority', render: (t) => badge(t.priority, PRIORITY_KIND[t.priority]) },
          { label: 'Status', render: (t) => statusBadge(t.status) },
          { label: 'Assignee', render: (t) => who(ctx, t.assignee) },
          { label: 'Updated', class: 'nowrap', render: (t) => fmtShort(t.updatedDateTime, ctx.tz) },
        ],
        rows,
        empty: st.view === 'mine' ? 'Nothing assigned to you yet. New tickets will appear here.' : 'No tickets.',
        rowTest: (t) => `ticket-row-${t.key}`,
        onRowClick: (t) => ctx.nav(`#/tickets/${t.key}`),
      })));
}

function renderTicket(el, ctx, key) {
  const t = ctx.select.ticket(key);
  if (!t) return mount(el, h('div', { class: 'empty' }, 'Ticket not found.'));
  ctx.view('ticket', t.key);
  const ro = ctx.readOnly || t.status === 'Closed';
  const mine = t.assignee === 'responder';

  const commentBox = ctx.draft(h('textarea', { class: 'textarea', placeholder: 'Add an internal comment…', rows: 3, 'aria-label': 'Comment', disabled: ro }), `ticket-comment-${t.key}`);
  const postComment = () => {
    if (ctx.act('ticket.comment', { key: t.key, body: commentBox.value }, 'Comment added')) ctx.clearDraft(`ticket-comment-${t.key}`);
  };

  const statusSel = h('select', {
    class: 'select', disabled: ro, 'aria-label': 'Status', dataset: { test: 'ticket-status' },
    onchange: (e) => ctx.act('ticket.setStatus', { key: t.key, status: e.target.value }, `Status: ${e.target.value}`),
  }, (t.status === 'Closed' ? ['Closed'] : STATUSES).map((s) => h('option', { value: s, selected: t.status === s }, s)));

  const activity = t.comments.map((c) =>
    h('li', { class: 'activity-item' },
      avatar(personFor(ctx, c.author), 'sm'),
      h('div', null,
        h('div', { class: 'activity-meta' }, h('strong', null, who(ctx, c.author)), h('span', { class: 'muted small' }, fmtDateTime(c.createdDateTime, ctx.tz)),
          flagButton(ctx, 'ticketComment', c.id, `Ticket comment (${t.key}) ${who(ctx, c.author)}: "${c.body.length > 70 ? `${c.body.slice(0, 70)}…` : c.body}"`)),
        h('div', { class: 'pre-wrap' }, c.body))));

  mount(el,
    pageHead({ crumbs: [{ label: 'Service desk' }, { label: 'Ticket queue', href: '#/tickets' }, { label: t.key }], title: t.summary }),
    h('div', { class: 'ticket-layout' },
      h('div', { class: 'stack' },
        h('section', { class: 'card card-pad' },
          h('h3', null, 'Description'),
          h('div', { class: 'pre-wrap ticket-desc' }, t.description ?? '')),
        t.status === 'Closed' && t.closureNotes !== undefined
          ? h('section', { class: 'card card-pad closure' },
            h('h3', null, `Resolution: ${t.resolution}`),
            h('div', { class: 'pre-wrap' }, t.closureNotes || '(no notes)'))
          : null,
        h('section', { class: 'card card-pad' },
          h('h3', null, `Activity (${t.comments.length})`),
          t.comments.length ? h('ul', { class: 'activity' }, activity) : h('p', { class: 'muted' }, 'No comments yet.'),
          ro ? null : h('div', { class: 'stack', style: { marginTop: '12px' } }, commentBox, h('div', null, button('Comment', { onClick: postComment, test: 'ticket-comment' }))))),
      h('aside', { class: 'stack' },
        h('section', { class: 'card card-pad' },
          kv([
            ['Key', h('span', { class: 'mono' }, t.key)],
            ['Status', ro ? statusBadge(t.status) : statusSel],
            ['Priority', badge(t.priority, PRIORITY_KIND[t.priority])],
            ['Type', t.type],
            ['Reporter', t.reporter],
            ['Assignee', who(ctx, t.assignee)],
            ['Labels', t.labels?.length ? h('span', { class: 'row', style: { gap: '4px' } }, t.labels.map((l) => badge(l))) : '—'],
            ['Created', fmtDateTime(t.createdDateTime, ctx.tz)],
            ['Updated', fmtDateTime(t.updatedDateTime, ctx.tz)],
          ])),
        mine && !ro
          ? h('section', { class: 'card card-pad close-card' },
            h('h3', null, 'Ready to close?'),
            h('p', { class: 'muted small' }, 'Closing this ticket ends the scenario. Your response actions and the errors you flagged are graded.'),
            button('Resolve and close…', { kind: 'primary', onClick: () => openCloseDialog(ctx, t), test: 'close-ticket' }))
          : null)));
}

/** What the responder has flagged so far, shown before they close (findings are part of the grade). */
function flaggedSummary(ctx) {
  const flags = ctx.select.flags();
  const total = ctx.engine.scenario.answerKey.findings.length;
  return h('div', { class: 'callout callout-warn', dataset: { test: 'close-findings' } },
    h('strong', null, `Findings flagged: ${flags.length} (this scenario has ${total} planted errors)`),
    flags.length ? h('ul', { style: { margin: '6px 0 0', paddingLeft: '1.1em' } }, flags.map((f) => h('li', null, f.label, f.reason ? h('span', { class: 'muted' }, ` — ${f.reason}`) : h('span', { class: 'muted' }, ' (no reason given)')))) : h('div', null, 'Nothing flagged yet.'),
    h('div', { class: 'small', style: { marginTop: '6px' } }, 'Keep working to flag more on the Findings page and in the tools. Closure notes are not scored; compare them with the model answer.'));
}

function openCloseDialog(ctx, t) {
  const draftKey = `ticket-notes-${t.key}`;
  const notes = ctx.draft(h('textarea', { class: 'textarea notes-area', rows: 14, placeholder: 'Closure notes…', 'aria-label': 'Closure notes', dataset: { test: 'closure-notes' } }), draftKey);
  const resolution = h('select', { class: 'select', dataset: { test: 'resolution' } },
    ['Security incident: contained', 'Resolved: no security issue', 'Escalated to incident response team'].map((r) => h('option', { value: r }, r)));
  const count = h('span', { class: 'muted small' });
  const update = () => (count.textContent = `${notes.value.trim().split(/\s+/).filter(Boolean).length} words`);
  notes.addEventListener('input', update);
  update();
  modal({
    title: `Close ${t.key}`,
    wide: true,
    test: 'close-dialog',
    body: h('div', { class: 'close-grid' },
      h('div', { class: 'stack' },
        flaggedSummary(ctx),
        h('label', { class: 'field' }, 'Resolution', resolution),
        h('label', { class: 'field' }, 'Closure notes', notes),
        count),
      h('div', { class: 'callout callout-info' },
        h('strong', null, 'Good closure notes (not scored) cover'),
        h('ul', { style: { margin: '6px 0 0', paddingLeft: '1.1em' } },
          ['Root cause', 'Evidence (IPs, locations, log entries)', 'Timeline', 'Scope: what was accessed', 'Containment steps taken', 'Recommendations to prevent a repeat'].map((x) => h('li', null, x))))),
    actions: [
      { label: 'Keep working' },
      {
        label: 'Close ticket and grade my response', kind: 'primary', test: 'confirm-close',
        onClick: () => {
          if (notes.value.trim().length < 20) {
            ctx.toast({ title: 'Add closure notes first', body: 'Write at least a sentence or two. The notes are part of your grade.', app: 'tickets' });
            return false;
          }
          return ctx.act('ticket.close', { key: t.key, resolution: resolution.value, notes: notes.value }) ? undefined : false;
        },
      },
    ],
  });
}
