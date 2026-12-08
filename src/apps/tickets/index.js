import { h, mount } from '../../ui/dom.js';

export default {
  id: 'tickets',
  label: 'Tickets',
  icon: 'tickets',
  color: 'var(--tickets)',
  render(el) {
    mount(el, h('div', { class: 'empty' }, 'Tickets is not implemented yet.'));
  },
};
