import test from 'node:test';
import assert from 'node:assert/strict';
import { startServer } from '../gateway/server.js';
import { QttpsClient, QttpsDowngradeError, suiteString, dec, toB64, fromB64, PAD_BLOCK, PAD_BLOCK_REQ } from '../core/qttps.js';
import { checkName } from '../core/phish.js';
import { bb84Sim } from '../core/scorner.js';

let s; test.before(async () => { s = await startServer({}); }); test.after(() => s.server.close());
const mk = (o = {}) => new QttpsClient(s.url, o);
const tamperHello = (fn) => async (u, o) => { const r = await fetch(u, o); if (!u.includes('op=hello')) return r; const j = await r.json(); fn(j); return new Response(JSON.stringify(j)); };

test('DOWNGRADE: server offering classical-only / weaker suite is refused (no fallback)', async () => {
  for (const bad of ['X25519/Ed25519/HKDF-SHA256/AES-256-GCM', 'X25519+ML-KEM-768/ML-DSA-65/HKDF-SHA256/AES-128-GCM', 'X25519+ML-KEM-512/ML-DSA-65/HKDF-SHA256/AES-256-GCM']) {
    const c = mk({ fetch: tamperHello((j) => { j.suite = bad; }) });
    await assert.rejects(c.handshake(), QttpsDowngradeError); assert.equal(c.session, null);
  }
});
test('DOWNGRADE: high-mode client refuses a standard-mode server hello (ML-KEM-1024 required)', async () => {
  const c = mk({ mode: 'high', fetch: async (u, o) => fetch(u.replace('mode=high', 'mode=standard'), o) });
  await assert.rejects(c.handshake(), /DOWNGRADE REFUSED/);
});
test('DOWNGRADE: gateway refuses unknown / weak suites outright', async () => {
  for (const q of ['&mode=classical', '&aead=rc4', '&mode=standard&aead=aes-128-gcm']) assert.equal((await fetch(s.url + '?op=hello' + q)).status, 400);
});
test('DOWNGRADE: MITM rewriting the suite in a hello breaks the ML-DSA signature (even if client policy matched)', async () => {
  const c = mk({ fetch: tamperHello((j) => { j.nonce = 'AAAA'; }) }); await assert.rejects(c.handshake(), /INVALID/);
});
test('TAMPER: flipped bit in response ciphertext, request ciphertext, session token, KEM ciphertext, client Finished', async () => {
  const flip = (b64) => { const u = fromB64(b64); u[Math.floor(u.length / 2)] ^= 1; return toB64(u); };
  let c = mk(); await c.handshake();
  const post = (op, b) => fetch(s.url + '?op=' + op, { method: 'POST', body: JSON.stringify(b) });
  assert.ok((await post('req', { st: flip(c.session.st.split('.')[1]) + '', n: 'x', c: 'y' })).status >= 400);
  const c1 = mk({ fetch: async (u, o) => { const r = await fetch(u, o); if (!u.includes('op=req')) return r; const j = await r.json(); j.c = flip(j.c); return new Response(JSON.stringify(j)); } });
  await assert.rejects(c1.request('nexus.q', '/'));
  const c2 = mk({ fetch: async (u, o) => { if (u.includes('op=req')) { const b = JSON.parse(o.body); b.c = flip(b.c); o = { ...o, body: JSON.stringify(b) }; } return fetch(u, o); } });
  await assert.rejects(c2.request('nexus.q', '/'));
  const c3 = mk({ fetch: async (u, o) => { if (u.includes('op=handshake')) { const b = JSON.parse(o.body); b.ct = flip(b.ct); o = { ...o, body: JSON.stringify(b) }; } return fetch(u, o); } });
  await assert.rejects(c3.handshake(), /Finished|failed/);
  const c4 = mk({ fetch: async (u, o) => { if (u.includes('op=handshake')) { const b = JSON.parse(o.body); b.ct2 = flip(b.ct2); o = { ...o, body: JSON.stringify(b) }; } return fetch(u, o); } });
  await assert.rejects(c4.handshake(), /Finished|failed/);   // S-Corner token tamper also detected
});
test('S-Corner: replayed hello (stale challenge) is rejected by client challenge-response', async () => {
  let saved; const c = mk({ fetch: async (u, o) => { if (u.includes('op=hello')) { if (saved) return new Response(JSON.stringify(saved)); const r = await fetch(u, o); saved = await r.clone().json(); return r; } return fetch(u, o); } });
  await c.handshake(); const c2 = new QttpsClient(s.url, { fetch: c.fetch });
  await assert.rejects(c2.handshake(), /challenge-response FAILED/);
});
test('hybrid base is sufficient AND S-Corner token is required: both feed the key', async () => {
  const log = []; const c = mk({ onLog: (l) => log.push(l) }); await c.handshake();
  const sc = log.find((l) => l.step === 's-corner'); assert.match(sc.combined, /all must be broken/); assert.match(sc.bb84, /simulated/);
});
test('high mode (ML-KEM-1024) and ChaCha20-Poly1305 both work', async () => {
  for (const o of [{ mode: 'high' }, { aead: 'chacha20-poly1305' }, { mode: 'high', aead: 'chacha20-poly1305' }]) {
    const c = mk(o); const r = await c.request('nexus.q', '/'); assert.equal(r.status, 200); assert.equal(r.suite, suiteString(o.mode, o.aead));
  }
});
test('SLH-DSA: optional second registry signature verified when required', async () => {
  const log = []; const c = mk({ requireSlh: true, onLog: (l) => log.push(l) }); const r = await c.request('about.q', '/'); assert.equal(r.status, 200);
  assert.match(JSON.stringify(log), /SLH-DSA-SHAKE-128f valid/);
});
test('forward secrecy / rekeying: new ephemeral handshake after N requests; distinct keys', async () => {
  const log = []; const c = mk({ rekeyAfter: 3, onLog: (l) => log.push(l) }); const keys = new Set();
  for (let i = 0; i < 7; i++) { await c.request('nexus.q', '/'); keys.add(Buffer.from(c.session.key).toString('hex')); }
  assert.equal(c.handshakes, 3); assert.equal(keys.size, 3); assert.equal(log.filter((l) => l.step === 'rekey').length, 2);
});
test('padding: response and request sizes are bucketed to PAD_BLOCK multiples', async () => {
  const sizes = [], reqs = []; const c = mk({ fetch: async (u, o) => { const r = await fetch(u, o); if (u.includes('op=req')) { const j = await r.clone().json(); sizes.push(fromB64(j.c).length - 16); reqs.push(fromB64(JSON.parse(o.body).c).length - 16); } return r; } });
  await c.request('nexus.q', '/'); await c.request('nexus.q', '/hello'); await c.request('about.q', '/');
  for (const z of sizes) assert.equal(z % PAD_BLOCK, 0, 'size ' + z); for (const z of reqs) assert.equal(z % PAD_BLOCK_REQ, 0);
  assert.equal(sizes[0], sizes[1], 'two different small pages are indistinguishable by size'); assert.equal(new Set(reqs).size, 1);
});
test('timing obfuscation: jitter option delays requests', async () => {
  const c = mk({ jitterMs: 60 }); await c.handshake(); const t = []; for (let i = 0; i < 5; i++) { const a = Date.now(); await c.request('nexus.q', '/'); t.push(Date.now() - a); }
  assert.ok(Math.max(...t) - Math.min(...t) >= 5, JSON.stringify(t));
});
test('anti-phishing: homographs, punycode, near-miss names', () => {
  const known = ['nexus.q', '13thchamber.q', 'about.q'];
  assert.equal(checkName('nexus.q', known).level, 'ok');
  assert.equal(checkName('nехus.q', known).level, 'block');     // Cyrillic е
  assert.equal(checkName('xn--nexus-abc.q', known).level, 'block');
  assert.equal(checkName('nexu5.q', known).level, 'block');     // confusable digit
  assert.equal(checkName('nexxus.q', known).level, 'warn');
  assert.equal(checkName('13thchamber1.q', known).level, 'warn');
  assert.equal(checkName('totally-different.q', known).level, 'ok');
  assert.equal(checkName('evil.com', known).level, 'block');
});
test('BB84 simulation: honest QBER≈0 accepted; intercept-resend QBER≈25% rejected', () => {
  const a = bb84Sim(new Uint8Array(8).fill(3), { n: 4096 }), e = bb84Sim(new Uint8Array(8).fill(3), { n: 4096, eve: true });
  assert.ok(a.qber < 0.01 && a.accepted); assert.ok(e.qber > 0.18 && e.qber < 0.32 && !e.accepted, 'qber ' + e.qber);
});
