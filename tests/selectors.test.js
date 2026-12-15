'use strict';
// Unit tests for selector maths and SPD decorrelation (RFC 4301 §4.4.1, Appendix B).
const test = require('node:test');
const assert = require('node:assert/strict');
const { loadLab } = require('./helpers/load-lab');

let L;
test.before(async () => { L = await loadLab(); });
test.after(() => L.close());

test('addresses parse as CIDR, ranges and ANY', () => {
  assert.deepEqual(L.val("addrR('10.1.0.0/24')"), [L.val("ip2n('10.1.0.0')"), L.val("ip2n('10.1.0.255')")]);
  assert.deepEqual(L.val("addrR('10.1.0.77/24')"), L.val("addrR('10.1.0.0/24')"), 'host bits are masked');
  assert.deepEqual(L.val("addrR('ANY')"), [0, 4294967295]);
  assert.deepEqual(L.val("addrR('10.0.0.1-10.0.0.9')"), [L.val("ip2n('10.0.0.1')"), L.val("ip2n('10.0.0.9')")]);
  assert.equal(L.val("rS(addrR('192.0.2.0/27'))"), '192.0.2.0/27');
});

test('ports understand ANY, OPAQUE, numbers and ranges', () => {
  assert.deepEqual(L.val("portR('ANY')"), [-1, 65535], 'ANY includes OPAQUE (-1)');
  assert.deepEqual(L.val("portR('OPAQUE')"), [-1, -1]);
  assert.deepEqual(L.val("portR('22')"), [22, 22]);
  assert.deepEqual(L.val("portR('1000-2000')"), [1000, 2000]);
});

test('invalid selectors are rejected', () => {
  for (const bad of ["addrR('10.1.0/24')", "addrR('300.1.1.1')", "addrR('10.0.0.0/33')", "portR('70000')", "portR('9-3')", "protoR('XYZ')"]) {
    assert.throws(() => L.w.eval(bad), undefined, bad);
  }
});

test('box subtraction keeps volume and produces disjoint pieces', () => {
  const r = L.val(`(() => {
    const a = ebox(E({l:'10.0.0.0/16', r:'ANY', proto:'ANY'}));
    const b = ebox(E({l:'10.0.1.0/24', r:'192.0.2.0/24', proto:'TCP', lp:'ANY', rp:'22'}));
    const vol = x => DIMS.reduce((v, d) => v * (x[d][1] - x[d][0] + 1), 1);
    const pieces = boxSub(a, b), inter = boxX(a, b);
    let disjoint = true;
    for (let i = 0; i < pieces.length; i++) for (let j = i + 1; j < pieces.length; j++) if (boxX(pieces[i], pieces[j])) disjoint = false;
    const noOverlapWithB = pieces.every(p => !boxX(p, b));
    return { ok: Math.abs(vol(a) - vol(inter) - pieces.reduce((s, p) => s + vol(p), 0)) < 1, disjoint, noOverlapWithB, n: pieces.length };
  })()`);
  assert.ok(r.ok, 'volume preserved');
  assert.ok(r.disjoint, 'pieces are disjoint');
  assert.ok(r.noOverlapWithB, 'pieces exclude the subtracted box');
});

test('decorrelated SPD gives the same action as the ordered SPD for random packets', () => {
  const r = L.val(`(() => {
    const g = GW.A;
    let seed = 12345; const rnd = n => (seed = (seed * 1103515245 + 12345) % 2147483648) % n;
    const addrs = ['10.1.0.10','10.1.0.200','10.2.0.20','10.66.4.4','198.18.0.5','203.0.113.1','198.51.100.1','8.8.8.8'];
    const protos = ['ICMP','TCP','UDP'];
    const dc = decor(g);
    let pairs = 0;
    for (let i = 0; i < dc.length; i++) for (let j = i + 1; j < dc.length; j++) if (boxX(dc[i].b, dc[j].b)) pairs++;
    let mismatches = 0;
    for (let k = 0; k < 2000; k++) {
      const proto = protos[rnd(3)];
      const p = mk({ src: addrs[rnd(8)], dst: addrs[rnd(8)], proto, sport: [500, 22, 51000][rnd(3)], dport: [500, 22, 443][rnd(3)], frag: rnd(10) ? 'none' : 'non' });
      for (const dir of ['out', 'in']) {
        const t = tuple(p, dir);
        const ordered = g.spd.find(e => boxHas(ebox(e), t));
        const d = dc.find(x => boxHas(x.b, t));
        if ((ordered && ordered.name) !== (d && d.e.name)) mismatches++;
      }
    }
    return { pairs, mismatches, n: dc.length };
  })()`);
  assert.equal(r.pairs, 0, 'decorrelated entries never overlap');
  assert.equal(r.mismatches, 0, 'decorrelation preserves first-match semantics');
  assert.ok(r.n >= 4);
});

test('the default SPDs are correlated, so caching starts disabled', () => {
  assert.ok(L.val('overlaps(GW.A).length') > 0);
  assert.equal(L.val('canCache(GW.A)'), false);
});

test('ESP overhead and the largest inner packet agree', () => {
  const r = L.val(`(() => { const s = { sec:'esp', mode:'tunnel', enc:'aes256gcm16', integ:'sha256' };
    const m = maxInner(s, 1400); return { m, fits: outerLen(s, m) <= 1400, next: outerLen(s, m + 1) > 1400 }; })()`);
  assert.ok(r.fits && r.next, `maxInner ${r.m} is the exact limit`);
});
