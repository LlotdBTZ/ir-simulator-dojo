// Code review: a generic pull-request review UI (conversation, files changed, checks).
import { h, mount } from '../../ui/dom.js';
import { table, badge, pageHead, avatar, markdown, button, flagButton } from '../../ui/components.js';
import { fmtDateTime, fmtShort } from '../../ui/format.js';
import { diffView } from './diff.js';

const STATE = { open: ['Open', 'ok'], merged: ['Merged', 'merged'], closed: ['Closed', 'bad'] };
const stateBadge = (s) => h('span', { class: `pr-state pr-state-${s}` }, STATE[s]?.[0] ?? s);

export default {
  id: 'review',
  label: 'Code review',
  icon: 'review',
  color: 'var(--review)',
  render(el, ctx, params) {
    const [number, tab = 'conversation'] = params;
    if (number) return renderPr(el, ctx, number, tab);
    return renderList(el, ctx);
  },
};

const who = (ctx, id) => (id === 'responder' ? 'You' : ctx.select.nameOf(id));
const personFor = (ctx, id) => (id === 'responder' ? ctx.select.responder() : ctx.select.person(id) ?? { displayName: id });

function renderList(el, ctx) {
  const prs = ctx.select.pullRequests().sort((a, b) => b.number - a.number);
  mount(el,
    pageHead({ crumbs: [{ label: 'Code review' }], title: 'Pull requests' }),
    h('div', { class: 'card' },
      table({
        columns: [
          { label: 'State', render: (p) => stateBadge(p.state) },
          { label: 'Title', render: (p) => h('span', null, h('a', { href: `#/review/${p.number}`, class: 'pr-title-link' }, p.title), ' ', h('span', { class: 'muted' }, `#${p.number}`)) },
          { label: 'Repository', class: 'mono', render: (p) => p.repo },
          { label: 'Author', render: (p) => who(ctx, p.author) },
          { label: 'Review', render: (p) => (p.reviewers?.includes('responder') ? badge('Review requested', 'warn') : '—') },
          { label: 'Opened', class: 'nowrap', render: (p) => fmtShort(p.createdDateTime, ctx.tz) },
        ],
        rows: prs,
        empty: 'No pull requests are waiting for you right now.',
        rowTest: (p) => `pr-row-${p.number}`,
        onRowClick: (p) => ctx.nav(`#/review/${p.number}`),
      })));
}

function renderPr(el, ctx, number, tab) {
  const pr = ctx.select.pullRequest(number);
  if (!pr) return mount(el, h('div', { class: 'empty' }, 'Pull request not found.'));
  ctx.view('pr', String(pr.number));
  if (tab === 'files') ctx.view('prFiles', String(pr.number));
  const ro = ctx.readOnly;
  const open = pr.state === 'open';
  const base = `#/review/${pr.number}`;
  const approvedByYou = pr.reviews.some((r) => r.author === 'responder' && r.state === 'APPROVED');

  let body;
  if (tab === 'files') {
    body = h('div', { class: 'stack' }, pr.files.map(diffView));
  } else if (tab === 'checks') {
    body = h('div', { class: 'stack' },
      pr.checks.map((c) =>
        h('div', { class: 'card check' },
          h('div', { class: 'check-head' },
            h('span', { class: `check-dot check-${c.status}` }),
            h('strong', null, c.name),
            h('span', { class: 'muted small' }, c.summary)),
          c.output ? h('pre', { class: 'check-output' }, c.output) : null)));
  } else {
    body = conversation(ctx, pr, { ro, open, approvedByYou });
  }

  mount(el,
    pageHead({
      crumbs: [{ label: 'Code review' }, { label: pr.repo, href: '#/review' }],
      title: h('span', null, pr.title, ' ', h('span', { class: 'muted pr-number' }, `#${pr.number}`)),
    }),
    h('div', { class: 'pr-sub' },
      flagButton(ctx, 'pr', String(pr.number), `PR #${pr.number}: ${pr.title}`),
      stateBadge(pr.state),
      h('span', null, h('strong', null, who(ctx, pr.author)), pr.state === 'merged' ? ' merged 1 commit into ' : pr.state === 'closed' ? ' wanted to merge 1 commit into ' : ' wants to merge 1 commit into ', h('code', { class: 'branch' }, pr.base), ' from ', h('code', { class: 'branch' }, pr.head)),
      pr.labels?.length ? h('span', { class: 'row', style: { gap: '4px' } }, pr.labels.map((l) => badge(l))) : null),
    h('div', { class: 'tabs', role: 'tablist' },
      [['conversation', 'Conversation', pr.comments.length + pr.reviews.length + 1], ['files', 'Files changed', pr.files.length], ['checks', 'Checks', pr.checks.length]].map(([id, label, n]) =>
        h('a', { class: 'tab', role: 'tab', href: `${base}/${id}`, 'aria-selected': String(tab === id), dataset: { test: `pr-tab-${id}` } }, label, h('span', { class: 'badge', style: { marginLeft: '6px' } }, String(n))))),
    body);
}

function conversation(ctx, pr, { ro, open, approvedByYou }) {
  const timeline = [
    { kind: 'comment', author: pr.author, body: pr.description, createdDateTime: pr.createdDateTime, opening: true },
    ...pr.comments.map((c) => ({ kind: 'comment', ...c })),
    ...pr.reviews.map((r) => ({ kind: 'review', ...r })),
  ];
  if (pr.state === 'merged') timeline.push({ kind: 'event', text: `${who(ctx, pr.mergedBy)} merged this pull request`, createdDateTime: pr.mergedDateTime, cls: 'merged' });
  if (pr.state === 'closed') timeline.push({ kind: 'event', text: `${who(ctx, pr.closedBy)} closed this pull request`, createdDateTime: pr.closedDateTime, cls: 'closed' });
  timeline.sort((a, b) => String(a.createdDateTime).localeCompare(String(b.createdDateTime)));

  const items = timeline.map((it) => {
    if (it.kind === 'event') return h('div', { class: `pr-event pr-event-${it.cls}` }, h('strong', null, it.text), h('span', { class: 'muted small' }, fmtDateTime(it.createdDateTime, ctx.tz)));
    const reviewBadge = it.kind === 'review'
      ? it.state === 'APPROVED' ? badge('Approved', 'ok') : badge('Changes requested', 'bad')
      : null;
    return h('div', { class: 'pr-comment' },
      avatar(personFor(ctx, it.author)),
      h('div', { class: 'card pr-comment-card' },
        h('div', { class: 'pr-comment-head' },
          h('strong', null, who(ctx, it.author)),
          h('span', { class: 'muted small' }, it.opening ? 'opened this pull request' : it.kind === 'review' ? 'reviewed' : 'commented', ' · ', fmtDateTime(it.createdDateTime, ctx.tz)),
          reviewBadge),
        it.body ? h('div', { class: 'pr-comment-body' }, markdown(it.body)) : null));
  });

  // Review composer
  const draftKey = `pr-review-${pr.number}`;
  const text = ctx.draft(h('textarea', { class: 'textarea', rows: 4, placeholder: 'Leave a comment', 'aria-label': 'Review comment', disabled: ro || !open, dataset: { test: 'pr-comment' } }), draftKey);
  const st = ctx.state(`pr.${pr.number}`, { decision: 'comment' });
  const radio = (value, label, hint) =>
    h('label', { class: 'review-option' },
      h('input', { type: 'radio', name: `decision-${pr.number}`, value, checked: st.decision === value, disabled: ro || !open, dataset: { test: `decision-${value}` }, onchange: () => (st.decision = value) }),
      h('span', null, h('strong', null, label), h('span', { class: 'muted small' }, hint)));
  const submit = () => {
    const body = text.value.trim();
    const type = { comment: 'pr.comment', approve: 'pr.approve', changes: 'pr.requestChanges' }[st.decision];
    const msg = { comment: 'Comment added', approve: 'Pull request approved', changes: 'Changes requested' }[st.decision];
    if (ctx.act(type, { number: pr.number, body }, msg)) ctx.clearDraft(draftKey);
  };
  const closePr = () => {
    if (ctx.act('pr.close', { number: pr.number, body: text.value.trim() }, 'Pull request closed')) ctx.clearDraft(draftKey);
  };
  const merge = () => ctx.act('pr.merge', { number: pr.number }, 'Pull request merged');

  const composer = open
    ? h('div', { class: 'card review-box' },
      h('h3', null, 'Your review'),
      text,
      h('div', { class: 'review-options' },
        radio('comment', 'Comment', 'Submit general feedback without explicit approval.'),
        radio('approve', 'Approve', 'Submit feedback and approve merging these changes.'),
        radio('changes', 'Request changes', 'Submit feedback that must be addressed before merging.')),
      h('div', { class: 'row' },
        button('Submit review', { kind: 'primary', disabled: ro, onClick: submit, test: 'pr-submit' }),
        h('span', { class: 'spacer' }),
        button('Close pull request', { disabled: ro, onClick: closePr, test: 'pr-close', title: 'Close without merging. Text in the comment box is posted as a closing comment.' })))
    : null;

  const mergeBox = open
    ? h('div', { class: ['card', 'merge-box', approvedByYou ? 'merge-ready' : 'merge-blocked'] },
      h('div', null,
        h('strong', null, approvedByYou ? 'This branch has no conflicts and is approved' : 'Review required'),
        h('div', { class: 'muted small' }, approvedByYou ? 'Merging applies the change through the deployment pipeline.' : 'At least 1 approving review is required by reviewers with write access.')),
      button('Merge pull request', { kind: approvedByYou ? 'primary' : undefined, disabled: ro || !approvedByYou, onClick: merge, test: 'pr-merge' }))
    : null;

  return h('div', { class: 'pr-layout' },
    h('div', { class: 'stack' }, items, mergeBox, composer),
    h('aside', { class: 'pr-side' },
      h('div', null, h('h4', null, 'Reviewers'), (pr.reviewers ?? []).map((r) => h('div', { class: 'row', style: { gap: '6px' } }, avatar(personFor(ctx, r), 'sm'), who(ctx, r)))),
      h('div', null, h('h4', null, 'Repository'), h('span', { class: 'mono small' }, pr.repo)),
      h('div', null, h('h4', null, 'Checks'), pr.checks.map((c) => h('div', { class: 'row small', style: { gap: '6px' } }, h('span', { class: `check-dot check-${c.status}` }), c.name)))));
}
