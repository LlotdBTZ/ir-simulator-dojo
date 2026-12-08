// Chat: scripted team chat. Teammates' messages come from the scenario timeline (no AI calls);
// the responder's messages are logged actions the grader can check.
import { h, mount } from '../../ui/dom.js';
import { avatar, flagButton } from '../../ui/components.js';
import { fmtTime, fmtDay } from '../../ui/format.js';

export default {
  id: 'chat',
  label: 'Chat',
  icon: 'chat',
  color: 'var(--chat)',
  render(el, ctx, params) {
    const channels = ctx.select.channels();
    const channel = channels.find((c) => c.id === params[0]) ?? channels[0];
    if (!channel) return mount(el, h('div', { class: 'empty' }, 'No channels.'));
    ctx.clearUnread(channel.id);
    ctx.view('channel', channel.id);
    const unread = ctx.unread?.() ?? {};
    const ro = ctx.readOnly;
    const responder = ctx.select.responder();
    const personOf = (id) => (id === 'responder' ? responder : ctx.select.person(id) ?? { displayName: id });

    const messages = ctx.select.messages(channel.id);
    const items = [];
    let lastDay = '';
    let lastFrom = '';
    let lastAt = 0;
    for (const m of messages) {
      const day = fmtDay(m.createdDateTime, ctx.tz);
      if (day !== lastDay) {
        items.push(h('li', { class: 'chat-day', role: 'separator' }, h('span', null, day)));
        lastDay = day;
        lastFrom = '';
      }
      const t = Date.parse(m.createdDateTime);
      const grouped = m.from === lastFrom && t - lastAt < 5 * 60e3;
      lastFrom = m.from;
      lastAt = t;
      const p = personOf(m.from);
      items.push(
        h('li', { class: ['chat-msg', grouped && 'grouped', m.from === 'responder' && 'mine'] },
          grouped ? h('span', { class: 'chat-gutter muted small' }, fmtTime(m.createdDateTime, ctx.tz)) : avatar(p),
          flagButton(ctx, 'chat', m.id, `Chat (${channel.name}) ${p.displayName}: "${m.text.length > 70 ? `${m.text.slice(0, 70)}…` : m.text}"`),
          h('div', null,
            grouped ? null : h('div', { class: 'chat-meta' }, h('strong', null, p.displayName), p.title ? h('span', { class: 'muted small' }, p.title) : null, h('span', { class: 'muted small' }, fmtTime(m.createdDateTime, ctx.tz))),
            h('div', { class: 'chat-text pre-wrap' }, m.text))));
    }

    const draftKey = `chat-${channel.id}`;
    const input = ctx.draft(h('textarea', {
      class: 'textarea chat-input', rows: 2, disabled: ro, dataset: { test: 'chat-input' },
      placeholder: ro ? 'Read-only' : `Message ${channel.kind === 'dm' ? channel.name : channel.name}`,
      'aria-label': `Message ${channel.name}`,
    }), draftKey);
    const send = () => {
      if (!input.value.trim()) return;
      if (ctx.act('chat.post', { channelId: channel.id, text: input.value.trim() })) ctx.clearDraft(draftKey);
    };
    input.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' && !e.shiftKey) {
        e.preventDefault();
        send();
      }
    });

    const chList = (kind, label) =>
      h('div', { class: 'chat-group' },
        h('div', { class: 'chat-group-label' }, label),
        channels.filter((c) => (kind === 'dm' ? c.kind === 'dm' : c.kind !== 'dm')).map((c) =>
          h('a', { href: `#/chat/${c.id}`, class: 'chat-channel', 'aria-current': c.id === channel.id ? 'page' : undefined, dataset: { test: `channel-${c.id}` } },
            kind === 'dm' ? avatar(personOf(c.with), 'sm') : h('span', { class: 'hash' }, '#'),
            h('span', { class: 'chat-channel-name' }, kind === 'dm' ? c.name : c.name.replace(/^#/, '')),
            unread[c.id] ? h('span', { class: 'count' }, String(unread[c.id])) : null)));

    mount(el,
      h('div', { class: 'chat' },
        h('nav', { class: 'chat-side', 'aria-label': 'Channels' },
          h('div', { class: 'chat-workspace' }, h('strong', null, ctx.select.org().displayName), h('span', { class: 'muted small' }, 'Team chat')),
          chList('channel', 'Channels'),
          chList('dm', 'Direct messages')),
        h('section', { class: 'chat-main' },
          h('header', { class: 'chat-head' },
            h('h1', null, channel.kind === 'dm' ? channel.name : channel.name),
            channel.topic ? h('span', { class: 'muted small' }, channel.topic) : channel.kind === 'dm' ? h('span', { class: 'muted small' }, ctx.select.person(channel.with)?.title ?? '') : null),
          h('ul', { class: 'chat-log', dataset: { scroll: `chat-${channel.id}`, stick: 'bottom' }, 'aria-live': 'polite' },
            items.length ? items : h('li', { class: 'empty' }, 'No messages yet.')),
          h('div', { class: 'chat-compose' },
            input,
            h('div', { class: 'row' },
              h('span', { class: 'muted small' }, ro ? '' : 'Enter to send · Shift+Enter for a new line'),
              h('span', { class: 'spacer' }),
              h('button', { class: 'btn btn-primary btn-sm chat-send', type: 'button', disabled: ro, dataset: { test: 'chat-send' }, onclick: send }, 'Send'))))));
  },
};
