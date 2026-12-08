import { h, mount } from '../../ui/dom.js';

export default {
  id: 'review',
  label: 'Code review',
  icon: 'review',
  color: 'var(--review)',
  render(el) {
    mount(el, h('div', { class: 'empty' }, 'Code review is not implemented yet.'));
  },
};
