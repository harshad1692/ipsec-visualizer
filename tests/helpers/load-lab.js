'use strict';
// Loads src/index.html in jsdom with every local script, the way a browser would.
// Remote resources (Google Fonts) are stubbed so tests never touch the network.
const path = require('node:path');
const { JSDOM, VirtualConsole, requestInterceptor } = require('jsdom');

const INDEX = path.join(__dirname, '..', '..', 'src', 'index.html');

// Local files load normally; anything remote gets an empty response.
const localOnly = requestInterceptor((request) => {
  if (request.url.startsWith('file:')) return undefined;
  return new Response('', { status: 200, headers: { 'Content-Type': 'text/css' } });
});

async function loadLab({ width = 900, height = 350 } = {}) {
  const errors = [];
  const virtualConsole = new VirtualConsole();
  virtualConsole.on('jsdomError', (e) => errors.push(e.message));
  virtualConsole.on('error', (...a) => errors.push(a.join(' ')));

  const dom = await JSDOM.fromFile(INDEX, {
    runScripts: 'dangerously',
    resources: { interceptors: [localOnly] },
    pretendToBeVisual: true,
    virtualConsole,
    beforeParse(w) {
      // Reduced motion: playback skips animation, so jobs finish immediately.
      w.matchMedia = () => ({ matches: true, addEventListener() {}, removeEventListener() {} });
      w.ResizeObserver = class { observe() {} disconnect() {} };
      for (const proto of [w.HTMLElement.prototype, w.SVGElement.prototype]) {
        Object.defineProperty(proto, 'clientWidth', { configurable: true, get: () => width });
        Object.defineProperty(proto, 'clientHeight', { configurable: true, get: () => height });
      }
      w.Element.prototype.scrollIntoView = () => {};
    },
  });

  await new Promise((resolve) => {
    if (dom.window.document.readyState === 'complete') resolve();
    else dom.window.addEventListener('load', resolve);
  });

  const w = dom.window;
  const lab = w.__lab;
  if (!lab) throw new Error('Lab did not start: ' + errors.join('; '));

  return {
    dom,
    w,
    lab,
    errors,
    // Evaluate in the page's global scope and copy the result into this realm.
    val: (expr) => JSON.parse(w.eval(`JSON.stringify(${expr})`)),
    async run(key) {
      lab.runScenario(key);
      await lab.Q();
    },
    async settle() {
      await lab.Q();
    },
    traceText() {
      return lab.TR().flatMap((t) => t.lines.map((l) => `${l.s} ${l.m}`)).join('\n');
    },
    close() {
      w.close();
    },
  };
}

module.exports = { loadLab };
