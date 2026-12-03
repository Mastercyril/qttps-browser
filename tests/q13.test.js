import test from 'node:test';
import assert from 'node:assert/strict';
import * as q from '../core/q13.js';

test('QSAM angle map round-trips (qsam.py formula θ=b·π/2+g·π/8, g=1/(w²+0.1))', () => {
  const bits = '1011001110001111'; const rows = q.qsamEncode(bits);
  assert.equal(q.qsamDecode(rows), bits);
  const r0 = rows[0]; const w = 1 / 16; assert.ok(Math.abs(r0.theta - (Math.PI / 2 + (1 / (w * w + 0.1)) * Math.PI / 8)) < 1e-12);
});
test('golden-ratio angles are within [0,2π)', () => { for (const a of q.goldenAngles('1'.repeat(64) + '0'.repeat(64))) { assert.ok(a.theta >= 0 && a.theta < 2 * Math.PI && a.phi >= 0); } });
test('QSAM tag deterministic and transcript-dependent', () => {
  const a = q.qsamBindingTag(new Uint8Array(32).fill(1)), b = q.qsamBindingTag(new Uint8Array(32).fill(1)), c = q.qsamBindingTag(new Uint8Array(32).fill(2));
  assert.deepEqual(a, b); assert.notDeepEqual(a, c); assert.equal(a.length, 16);
});
test('SCORE GEL weights sum to 1 and compute', () => {
  assert.ok(Math.abs(Object.values(q.GEL_W).reduce((x, y) => x + y) - 1) < 1e-12);
  assert.equal(q.gel({ substance: 100, depth: 100, relevance: 100, creativity: 100, technical_accuracy: 100 }).score, 100);
  assert.equal(q.grade(96), 'A+'); assert.equal(q.grade(40), 'F');
});
test('ESCORT strategies + routing', () => {
  assert.equal(Object.keys(q.ESCORT_STRATEGIES).length, 8); assert.equal(q.escortStrategy('how does the handshake work'), 'technical');
  const r = q.escortRoute([{ id: 'a', latencyMs: 300, errorRate: 0.1, uptime: 0.9, verified: true }, { id: 'b', latencyMs: 40, errorRate: 0, uptime: 1, verified: true }]);
  assert.equal(r[0].id, 'b');
});
test('ARQQ: Fibonacci/Lucas → 1/√5 within 3%; PI loop reduces drift error', () => {
  assert.ok(!q.arqqNeedsRecalibration(q.fibLucasRatio())); assert.ok(q.arqqNeedsRecalibration(0.5));
  const l = q.arqqLoop(); assert.ok(l.meanErrControlled < l.meanErrUncontrolled / 2, JSON.stringify(l));
});
test('CHSH simulation: noise lowers S, SCORE+ZNE restores it above the classical bound 2', () => {
  const r = q.chshReport(); console.log('   CHSH', { ideal: r.ideal.toFixed(3), raw: r.raw.toFixed(3), readout: r.readoutCorrected.toFixed(3), zne: r.zneMitigated.toFixed(3) });
  assert.ok(r.raw < r.readoutCorrected); assert.ok(r.readoutCorrected > 2); assert.ok(Math.abs(r.zneMitigated - r.ideal) < 0.2); assert.equal(r.simulated, true);
});
test('Richardson extrapolation exact for linear data', () => { assert.ok(Math.abs(q.richardson([1, 3, 5], [1, 3, 5].map((l) => 2 - 0.1 * l)) - 2) < 1e-9); });
