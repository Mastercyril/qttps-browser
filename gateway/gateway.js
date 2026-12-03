// QTTPS/1 gateway core. Stateless: ephemeral secrets and session keys travel inside AES-GCM sealed tokens,
// so the same code runs as a Node http server or as Vercel serverless functions.
import { ml_kem768, ml_dsa65, x25519, hkdf, sha256, enc, dec, rand, toB64, fromB64, concat, canonical, fingerprint,
  helloTranscript, sigInput, deriveSessionKey, qsamBindingTag, finished, ctEq, seal, open, VERSION, SUITE_STRING } from '../core/qttps.js';
import { q13Report } from '../core/q13.js';
import { NAMES } from './registry.js';
import { SITES } from './sites.js';

const te = enc;
export function createGateway({ master, now = () => Date.now(), fetchImpl = globalThis.fetch } = {}) {
  if (!master || master.length < 32) throw new Error('master secret (>=32 bytes) required');
  const sub = (label) => hkdf(sha256, master, te.encode('qttps/1 gateway'), te.encode(label), 32);
  const tokenKey = sub('token-seal');
  const dsa = ml_dsa65.keygen(sub('identity-dsa'));         // gateway identity (deterministic from master)
  const reg = ml_dsa65.keygen(sub('registry-dsa'));         // registry signing key
  const b64 = toB64;

  async function sealJSON(obj, aad) { const b = await seal(tokenKey, te.encode(JSON.stringify(obj)), aad); return b.n + '.' + b.c; }
  async function openJSON(tok, aad) { const [n, c] = String(tok).split('.'); return JSON.parse(dec.decode(await open(tokenKey, { n, c }, aad))); }

  function signRecord(name) {
    const base = NAMES[name]; if (!base) return null;
    const data = { name, ...base, gateway: fingerprint(dsa.publicKey) };
    const hash = Buffer_hex(sha256(te.encode(canonical(data))));
    data.anchor = { chain: 'QChain', status: 'simulated-local', hash };
    const sig = ml_dsa65.sign(te.encode('qttps/1 record\0' + canonical(data)), reg.secretKey);
    return { data, sig: b64(sig) };
  }

  async function hello() {
    const xs = x25519.utils.randomSecretKey(); const xp = x25519.getPublicKey(xs);
    const k = ml_kem768.keygen();
    const h = { v: VERSION, suite: SUITE_STRING, dsaPub: b64(dsa.publicKey), x25519Pub: b64(xp), kemPub: b64(k.publicKey), ts: now(), nonce: b64(rand(16)) };
    const T = helloTranscript(h);
    h.sig = b64(ml_dsa65.sign(sigInput(T), dsa.secretKey));
    h.token = await sealJSON({ xs: b64(xs), ks: b64(k.secretKey), T: b64(T), exp: now() + 60000 }, 'qttps/1 hello-token');
    return h;
  }

  async function handshake({ token, cx, ct, cfin }) {
    const t = await openJSON(token, 'qttps/1 hello-token');
    if (t.exp < now()) throw httpErr(400, 'hello token expired');
    const T = fromB64(t.T), cxPub = fromB64(cx), kct = fromB64(ct);
    const ss1 = x25519.getSharedSecret(fromB64(t.xs), cxPub);
    const ss2 = ml_kem768.decapsulate(kct, fromB64(t.ks));
    const key = deriveSessionKey(ss1, ss2, T, cxPub, kct, qsamBindingTag(T));
    if (!ctEq(fromB64(cfin), finished(key, T, 'client'))) throw httpErr(400, 'client Finished MAC mismatch');
    const st = await sealJSON({ key: b64(key), exp: now() + 3600000 }, 'qttps/1 session-token');
    return { st, sfin: b64(finished(key, T, 'server')) };
  }

  async function request({ st, n, c }) {
    const s = await openJSON(st, 'qttps/1 session-token');
    if (s.exp < now()) throw httpErr(401, 'session expired');
    const key = fromB64(s.key);
    const q = JSON.parse(dec.decode(await open(key, { n, c }, 'qttps/1 req')));
    const out = await serve(q);
    const metaB = te.encode(JSON.stringify(out.meta));
    const len = new Uint8Array(4); new DataView(len.buffer).setUint32(0, metaB.length);
    return seal(key, concat(len, metaB, out.body), 'qttps/1 res');
  }

  async function serve({ name, path, method }) {
    const record = signRecord(String(name).toLowerCase());
    const registryPub = b64(reg.publicKey);
    const mk = (status, type, body, extra = {}) => ({ meta: { status, type, record, registryPub, ...extra }, body: typeof body === 'string' ? te.encode(body) : body });
    if (!record) return mk(404, 'text/html', `<h1>qttps: name not found</h1><p><code>${esc(name)}</code> is not registered.</p>`, { record: null });
    if (method && method !== 'GET') return mk(405, 'text/plain', 'method not allowed');
    const p = String(path || '/').split('?')[0];
    if (record.data.kind === 'site') {
      const html = SITES[name]?.[p];
      return html ? mk(200, 'text/html; charset=utf-8', html) : mk(404, 'text/html', `<h1>404</h1><p>No <code>${esc(p)}</code> on ${esc(name)}</p>`);
    }
    if (record.data.kind === 'proxy') {
      if (!p.startsWith('/')) return mk(400, 'text/plain', 'bad path');
      const url = record.data.origin + (path || '/');
      const ac = AbortSignal.timeout(8000);
      const r = await fetchImpl(url, { signal: ac, redirect: 'manual', headers: { 'user-agent': 'qttps-gateway/1' } });
      const buf = new Uint8Array(await r.arrayBuffer());
      if (buf.length > 4_000_000) return mk(502, 'text/plain', 'upstream too large');
      return mk(r.status, r.headers.get('content-type') || 'application/octet-stream', buf, { upstream: url });
    }
    return mk(500, 'text/plain', 'bad record');
  }

  return { hello, handshake, request, identity: { fingerprint: fingerprint(dsa.publicKey), registryFingerprint: fingerprint(reg.publicKey) },
    async dispatch(op, body) {
      if (op === 'hello') return hello();
      if (op === 'handshake') return handshake(body);
      if (op === 'req') return request(body);
      if (op === 'q13') return q13Report();
      throw httpErr(404, 'unknown op');
    } };
}
const Buffer_hex = (u) => Array.from(u, (b) => b.toString(16).padStart(2, '0')).join('');
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
export const httpErr = (status, message) => Object.assign(new Error(message), { status });
