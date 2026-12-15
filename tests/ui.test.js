'use strict';
// Smoke tests for the page structure and the controls people click.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { loadLab } = require('./helpers/load-lab');

const SRC = path.join(__dirname, '..', 'src');

test('index.html loads every script in src/js, and each file exists', () => {
  const html = fs.readFileSync(path.join(SRC, 'index.html'), 'utf8');
  const listed = [...html.matchAll(/<script src="(js\/[^"]+)"/g)].map((m) => m[1]);
  const onDisk = [];
  (function walk(d) {
    for (const f of fs.readdirSync(d, { withFileTypes: true })) {
      const p = path.join(d, f.name);
      if (f.isDirectory()) walk(p);
      else if (f.name.endsWith('.js')) onDisk.push(path.relative(SRC, p).split(path.sep).join('/'));
    }
  })(path.join(SRC, 'js'));
  assert.deepEqual([...listed].sort(), [...onDisk].sort());
});

for (const width of [1280, 360]) {
  test(`page renders without errors at ${width}px`, async () => {
    const L = await loadLab({ width });
    const d = L.w.document;
    assert.ok(d.querySelectorAll('#scen .sc').length === L.lab.SC.length, 'a card per scenario');
    assert.ok(d.querySelectorAll('#cov tbody tr').length >= 20, 'coverage table');
    assert.match(d.querySelector('#cfA').textContent, /connections \{/);
    assert.match(d.querySelector('#topo').innerHTML, /GW A/);
    assert.deepEqual(L.errors, []);
    L.close();
  });
}

test('composer sends a packet and a burst', async () => {
  const L = await loadLab();
  const d = L.w.document;
  d.querySelector('#bSend').click();
  await L.settle();
  assert.match(L.traceText(), /receives the echo request/);
  d.querySelector('#bBurst').click();
  await L.settle();
  assert.match(L.traceText(), /Sent 1000 packets: 1000 delivered, 0 dropped/);
  L.close();
});

test('composer rejects a bad address without sending', async () => {
  const L = await loadLab();
  const d = L.w.document;
  d.querySelector('#c-dst').value = 'not-an-ip';
  d.querySelector('#bSend').click();
  await L.settle();
  assert.match(L.traceText(), /must be IPv4 addresses/);
  L.close();
});

test('SPD editor validates and saves entries', async () => {
  const L = await loadLab();
  const d = L.w.document;
  d.querySelector('#tabB').click();
  const before = L.lab.GW().B.spd.length;
  d.querySelector('[data-s="add"]').click();
  d.querySelector('#ed-l').value = 'bad';
  d.querySelector('[data-s="save"]').click();
  assert.match(d.querySelector('.err').textContent, /bad address/);
  d.querySelector('#ed-l').value = '10.2.0.0/24';
  d.querySelector('#ed-r').value = '192.0.2.0/24';
  d.querySelector('#ed-action').value = 'DISCARD';
  d.querySelector('[data-s="save"]').click();
  assert.equal(L.lab.GW().B.spd.length, before + 1);
  assert.equal(L.lab.GW().B.spd.at(-1).action, 'DISCARD');
  assert.match(d.querySelector('#cfB').textContent, /mode = drop/);
  L.close();
});

test('clock advance and reset work', async () => {
  const L = await loadLab();
  const d = L.w.document;
  d.querySelector('#t60').click();
  await L.settle();
  assert.equal(d.querySelector('#clk').textContent, 'T+01:00:00');
  d.querySelector('#bReset').click();
  await L.settle();
  assert.equal(d.querySelector('#clk').textContent, 'T+00:00:00');
  L.close();
});
