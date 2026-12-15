'use strict';
// Runs every guided scenario end to end and checks the RFC 4301 behaviour it claims to show.
const test = require('node:test');
const assert = require('node:assert/strict');
const { loadLab } = require('./helpers/load-lab');

const hasAudit = (L, sec, re) => L.lab.AUD().some((a) => a.sec === sec && (!re || re.test(a.evt)));
const ike = (L) => L.lab.IKEL().map((m) => `${m.name} ${m.fields.join(' ')} ${m.note}`).join('\n');
const outSA = (L, g = 'A') => L.lab.GW()[g].sad.find((s) => s.dir === 'out');

// Every scenario in src/js/app/scenarios.js must have an entry here.
const EXPECT = {
  protect: (L, t) => {
    assert.equal(L.lab.CH().length, 1, 'one Child SA');
    assert.match(t, /Host B \(10\.2\.0\.20\) receives the echo request/);
    assert.match(t, /Host A \(10\.1\.0\.10\) receives ICMP echo reply/);
    assert.match(t, /IKE is asked to create one \(ACQUIRE\)/);
  },
  bypass: (L, t) => { assert.match(t, /Web host \(198\.18\.0\.5\) receives TCP/); assert.equal(L.lab.CH().length, 0); },
  discard: (L, t) => { assert.match(t, /Sends ICMP 3\/13/); },
  qos: (L, t) => { assert.match(t, /receives the echo request: TTL 62, DSCP 46, ECN CE/); assert.match(t, /RFC 6040/); },
  pmtu: (L, t) => {
    assert.match(t, /router drops it and returns ICMP 3\/4/);
    assert.match(t, /§8\.2\.1 case 1/);
    assert.equal(outSA(L).pmtu, 1400);
  },
  frag: (L, t) => { assert.match(t, /§8\.2\.1 case 2/); assert.match(t, /later fragment/); },
  postfrag: (L, t) => { assert.match(t, /router fragments/); assert.match(t, /Reassembles \d+ fragments/); },
  opaque: (L, t) => { assert.match(t, /receives UDP \(ports opaque\)/); },
  sfc: (L, t) => {
    assert.ok(hasAudit(L, '7.3'), 'non-initial fragment audited');
    assert.match(t, /Stateful fragment checking: this non-initial fragment follows/);
  },
  spoof: (L) => { assert.ok(hasAudit(L, '5.2 step 3b', /PROTECT/)); },
  forge: (L) => { assert.ok(hasAudit(L, '5.2 step 3a')); },
  replay: (L) => { assert.ok(hasAudit(L, '4.4.2.1', /anti-replay/)); },
  tamper: (L) => { assert.ok(hasAudit(L, '4.4.2.1', /integrity check/)); },
  insider: (L) => { assert.ok(hasAudit(L, '5.2 step 5')); assert.match(ike(L), /INVALID_SELECTORS/); },
  icmpok: (L, t) => { assert.match(t, /Host A \(10\.1\.0\.10\) receives ICMP 3\/1/); assert.equal(L.lab.AUD().length, 0); },
  icmpbad: (L) => { assert.ok(hasAudit(L, '6.2')); },
  pmtuspoof: (L, t) => { assert.match(t, /clamped/); assert.equal(outSA(L).pmtu, 1280); },
  pfp: (L) => { assert.equal(L.lab.CH().length, 2, 'one Child SA per remote host'); assert.match(ike(L), /CREATE_CHILD_SA/); },
  life: (L, t) => { assert.match(t, /Rekeyed because the soft time lifetime/); assert.match(t, /Child SA deleted/); assert.equal(L.lab.CH().length, 0); },
  seq: (L) => { assert.ok(hasAudit(L, '4.4.2.1', /overflow/)); assert.ok(outSA(L).seq < 10, 'new SA after rekey'); },
  pad: (L) => { assert.match(ike(L), /TS_UNACCEPTABLE/); assert.equal(L.lab.CH().length, 0); },
  psk: (L) => { assert.match(ike(L), /AUTHENTICATION_FAILED/); assert.equal(L.lab.CH().length, 0); },
  null: (L) => { assert.ok(hasAudit(L, '4.2')); },
  ikeblock: (L, t) => { assert.match(t, /does not BYPASS IKE/); assert.match(t, /Sends ICMP 3\/1/); },
  cache: (L, t) => { assert.match(t, /SPD cache hit/); assert.match(t, /Ordered search/); },
  transport: (L, t) => { assert.match(t, /Delivered to the gateway's own stack/); assert.equal(outSA(L).mode, 'transport'); },
};

let L;
test.before(async () => { L = await loadLab(); });
test.after(() => L.close());

test('every scenario has an expectation', () => {
  const keys = Array.from(L.lab.SC, (s) => s.k); // copy into this realm
  assert.deepEqual(keys.filter((k) => !EXPECT[k]), [], 'scenarios without tests');
  assert.deepEqual(Object.keys(EXPECT).filter((k) => !keys.includes(k)), [], 'tests for missing scenarios');
});

for (const key of Object.keys(EXPECT)) {
  test(`scenario: ${key}`, async () => {
    await L.run(key);
    const t = L.traceText();
    assert.doesNotMatch(t, /Simulator error/);
    EXPECT[key](L, t);
    assert.deepEqual(L.errors, [], 'no script errors');
  });
}
