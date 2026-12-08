import { h, mount } from '../../ui/dom.js';

export default {
  id: 'chat',
  label: 'Chat',
  icon: 'chat',
  color: 'var(--chat)',
  render(el) {
    mount(el, h('div', { class: 'empty' }, 'Chat is not implemented yet.'));
  },
};
