import { h, mount } from './ui/dom.js';
import { scenarios } from '../scenarios/index.js';

const main = document.getElementById('main');

function renderLanding() {
  mount(main,
    h('div', { class: 'landing' },
      h('section', { class: 'hero' },
        h('div', null,
          h('h1', null, 'IR Simulator Dojo'),
          h('p', { class: 'lede' }, 'Incident response training in your browser. Investigate with mock identity, ticketing, chat and code-review tools, contain the threat under pressure, then get graded.'),
        ),
      ),
      h('div', { class: 'scenario-grid' },
        scenarios.length ? null : h('p', { class: 'muted' }, 'No scenarios installed yet.'),
      ),
    ),
  );
}

renderLanding();
