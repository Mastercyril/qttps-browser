// QTTPS/1 gateway core. Stateless: ephemeral secrets and session keys travel inside AES-GCM sealed tokens,
// so the same code runs as a Node http server or as Vercel serverless functions.
import { KEMS, AEADS, suiteString, frame, unframe, slh_dsa_shake_128f, ml_dsa65, x25519, hkdf, sha256, enc, dec, rand, toB64, fromB64, concat, canonical, fingerprint,
  helloTranscript, sigInput, deriveSessionKey, qsamBindingTag, finished, ctEq, seal, open, VERSION, SUITE_STRING } from '../core/qttps.js';
import { q13Report } from '../core/q13.js';
import { bb84Digest, tokenKeygen, tokenDecaps } from '../core/scorner.js';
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

  function signRecord(name, wantSlh) {
    const base = NAMES[name]; if (!base) return null;
    const ck = name + (wantSlh ? '|slh' : ''); if (recCache.has(ck)) return recCache.get(ck);
    const data = { name, ...base, gateway: fingerprint(dsa.publicKey) };
    const hash = Buffer_hex(sha256(te.encode(canonical(data))));
    data.anchor = { chain: 'QChain', status: 'simulated-local', hash };
    const msg = te.encode('qttps/1 record\0' + canonical(data)); const sig = ml_dsa65.sign(msg, reg.secretKey);
    const rec = { data, sig: b64(sig) }; if (wantSlh) rec.sigSlh = b64(slh_dsa_shake_128f.sign(msg, slh.secretKey));
    recCache.set(ck, rec); return rec;
  }

  const slh = slh_dsa_shake_128f.keygen(hkdf(sha256, master, te.encode('qttps/1 gateway'), te.encode('registry-slh'), 48));
  const recCache = new Map();
  async function hello({ mode = 'standard', aead = 'aes-256-gcm', chal = '' } = {}) {
    if (!KEMS[mode] || !AEADS[aead]) throw httpErr(400, 'unsupported mode/aead (no downgrade or weaker suite is offered)');
    const xs = x25519.utils.randomSecretKey(); const xp = x25519.getPublicKey(xs);
    const k = KEMS[mode].impl.keygen(); const tk = tokenKeygen();
    const h = { v: VERSION, suite: suiteString(mode, aead), dsaPub: b64(dsa.publicKey), x25519Pub: b64(xp), kemPub: b64(k.publicKey), tokPub: b64(tk.publicKey), chal: String(chal).slice(0, 64), ts: now(), nonce: b64(rand(16)) };
    const T = helloTranscript(h);
    h.sig = b64(ml_dsa65.sign(sigInput(T), dsa.secretKey));
    h.token = await sealJSON({ xs: b64(xs), ks: b64(k.secretKey), ts2: b64(tk.secretKey), T: b64(T), mode, aead, exp: now() + 60000 }, 'qttps/1 hello-token');
    return h;
  }

  async function handshake({ token, cx, ct, ct2, cfin }) {
    const t = await openJSON(token, 'qttps/1 hello-token');
    if (t.exp < now()) throw httpErr(400, 'hello token expired');
    const T = fromB64(t.T), cxPub = fromB64(cx), kct = fromB64(ct);
    const ss1 = x25519.getSharedSecret(fromB64(t.xs), cxPub);
    const ss2 = KEMS[t.mode].impl.decapsulate(kct, fromB64(t.ks));
    const ss3 = tokenDecaps(fromB64(ct2), fromB64(t.ts2));
    const qtag = concat(qsamBindingTag(T), bb84Digest(T).digest);
    const key = deriveSessionKey(ss1, ss2, T, cxPub, kct, qtag, ss3);
    if (!ctEq(fromB64(cfin), finished(key, T, 'client'))) throw httpErr(400, 'client Finished MAC mismatch');
    const st = await sealJSON({ key: b64(key), mode: t.mode, aead: t.aead, exp: now() + 300000 }, 'qttps/1 session-token');
    return { st, sfin: b64(finished(key, T, 'server')) };
  }

  async function request({ st, n, c }) {
    const s = await openJSON(st, 'qttps/1 session-token');
    if (s.exp < now()) throw httpErr(401, 'session expired (rekey required)');
    const key = fromB64(s.key);
    const q = unframe(await open(key, { n, c }, 'qttps/1 req', s.aead)).meta;
    const out = await serve(q);
    return seal(key, frame(out.meta, out.body), 'qttps/1 res', s.aead);
  }

  async function serve({ name, path, method, slh: wantSlh }) {
    const record = signRecord(String(name).toLowerCase(), !!wantSlh);
    const registryPub = b64(reg.publicKey); const registrySlhPub = wantSlh ? b64(slh.publicKey) : undefined;
    const mk = (status, type, body, extra = {}) => ({ meta: { status, type, record, registryPub, registrySlhPub, ...extra }, body: typeof body === 'string' ? te.encode(body) : body });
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
    async dispatch(op, body, query = {}) {
      if (op === 'hello') return hello(query);
      if (op === 'handshake') return handshake(body);
      if (op === 'req') return request(body);
      if (op === 'q13') return q13Report();
      if (op === 'names') return Object.keys(NAMES);
      throw httpErr(404, 'unknown op');
    } };
}
const Buffer_hex = (u) => Array.from(u, (b) => b.toString(16).padStart(2, '0')).join('');
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
export const httpErr = (status, message) => Object.assign(new Error(message), { status });
