import test from 'node:test';
import assert from 'node:assert/strict';
import { startServer } from '../gateway/server.js';
import { QttpsClient, parseQttps, SUITE_STRING, dec, ml_kem768, ml_dsa65, toB64, fromB64 } from '../core/qttps.js';

let s; const logs = [];
test.before(async () => { s = await startServer({}); });
test.after(() => s.server.close());
const client = () => new QttpsClient(s.url, { onLog: (l) => logs.push(l) });

test('real ML-KEM-768 and ML-DSA-65 primitives (key sizes per FIPS 203/204)', () => {
  const k = ml_kem768.keygen(); const e = ml_kem768.encapsulate(k.publicKey);
  assert.equal(k.publicKey.length, 1184); assert.equal(e.cipherText.length, 1088);
  assert.deepEqual(ml_kem768.decapsulate(e.cipherText, k.secretKey), e.sharedSecret);
  const d = ml_dsa65.keygen(); const m = new Uint8Array([1, 2]);
  assert.equal(d.publicKey.length, 1952); assert.ok(ml_dsa65.verify(ml_dsa65.sign(m, d.secretKey), m, d.publicKey));
});

test('hybrid handshake logs the algorithms', async () => {
  const c = client(); const r = await c.handshake();
  assert.equal(r.suite, SUITE_STRING);
  const names = JSON.stringify(logs);
  for (const a of ['ML-DSA-65', 'X25519 + ML-KEM-768', 'AES-256-GCM']) assert.ok(names.includes(a), a);
  console.log('   handshake log:', logs.map((l) => l.step + ':' + (l.alg || l.aead || '')).join(' | '));
});

test('loads qttps://nexus.q over the encrypted channel', async () => {
  const c = client(); const r = await c.request('nexus.q', '/');
  assert.equal(r.status, 200); assert.match(dec.decode(r.body), /Quantum Nexus/);
  assert.equal(r.record.anchor.status, 'simulated-local');
});

test('subpath, unknown name, parse', async () => {
  const c = client();
  assert.match(dec.decode((await c.request('nexus.q', '/hello')).body), /Hello from nexus/);
  assert.equal((await c.request('nope.q', '/')).status, 404);
  assert.deepEqual(parseQttps('qttps://Nexus.Q/a/b?x=1'), { name: 'nexus.q', path: '/a/b?x=1' });
  assert.equal(parseQttps('https://x'), null);
});

test('tampered hello signature is rejected', async () => {
  const c = new QttpsClient(s.url, { fetch: async (u, o) => { const r = await fetch(u, o); if (!u.includes('op=hello')) return r; const j = await r.json(); const sg = fromB64(j.sig); sg[10] ^= 1; j.sig = toB64(sg); return new Response(JSON.stringify(j)); } });
  await assert.rejects(c.handshake(), /INVALID/);
});

test('pinned identity change is rejected; tampered ciphertext is rejected', async () => {
  const c = client(); await c.handshake();
  c.pins.set(c.gw, 'deadbeef'); await assert.rejects(new QttpsClient(s.url, { pins: c.pins }).handshake(), /identity changed/);
  const c2 = client(); await c2.handshake();
  const r = await fetch(s.url + '?op=req', { method: 'POST', body: JSON.stringify({ st: c2.session.st, n: 'AAAAAAAAAAAAAAAA', c: 'AAAA' }) });
  assert.equal(r.status >= 400, true);
});

test('wire does not contain plaintext path or page', async () => {
  const seen = [];
  const c = new QttpsClient(s.url, { fetch: async (u, o) => { const r = await fetch(u, o); const t = await r.clone().text(); seen.push((o?.body || '') + t); return r; } });
  await c.request('nexus.q', '/hello');
  const wire = seen.join('');
  assert.ok(!wire.includes('Hello from nexus') && !wire.includes('/hello') && !wire.includes('nexus.q'));
});

test('different master gives different identity fingerprint', async () => {
  const a = await startServer({ master: new Uint8Array(32).fill(1) }); const b = await startServer({ master: new Uint8Array(32).fill(2) });
  const fa = (await (await fetch(a.url.replace('/q', '/healthz'))).json()).fingerprint; const fb = (await (await fetch(b.url.replace('/q', '/healthz'))).json()).fingerprint;
  assert.notEqual(fa, fb); a.server.close(); b.server.close();
});
