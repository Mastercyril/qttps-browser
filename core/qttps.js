// QTTPS/1 shared protocol core (isomorphic: Node >= 20 and browsers). Uses WebCrypto + @noble libs.
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { x25519 } from '@noble/curves/ed25519.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { hmac } from '@noble/hashes/hmac.js';
import { qsamBindingTag, scoreSession } from './q13.js';

export const VERSION = 'QTTPS/1';
export const SUITE = {
  kex: 'X25519+ML-KEM-768',
  sig: 'ML-DSA-65',
  kdf: 'HKDF-SHA256',
  aead: 'AES-256-GCM',
};
export const SUITE_STRING = `${SUITE.kex}/${SUITE.sig}/${SUITE.kdf}/${SUITE.aead}`;

export const enc = new TextEncoder();
export const dec = new TextDecoder();
export const rand = (n) => globalThis.crypto.getRandomValues(new Uint8Array(n));
export const toHex = (u) => Array.from(u, (b) => b.toString(16).padStart(2, '0')).join('');
export const fromHex = (h) => Uint8Array.from(h.match(/../g) || [], (x) => parseInt(x, 16));
export function toB64(u) { let s = ''; for (const b of u) s += String.fromCharCode(b); return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); }
export function fromB64(s) { s = s.replace(/-/g, '+').replace(/_/g, '/'); while (s.length % 4) s += '='; const r = atob(s); return Uint8Array.from(r, (c) => c.charCodeAt(0)); }
export const concat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let p = 0; for (const x of a) { o.set(x, p); p += x.length; } return o; };
export const fingerprint = (pub) => toHex(sha256(pub)).slice(0, 32);

export function canonical(obj) {
  if (Array.isArray(obj)) return '[' + obj.map(canonical).join(',') + ']';
  if (obj && typeof obj === 'object') return '{' + Object.keys(obj).sort().map((k) => JSON.stringify(k) + ':' + canonical(obj[k])).join(',') + '}';
  return JSON.stringify(obj);
}

// ---- AEAD (AES-256-GCM via WebCrypto) ----
async function aesKey(raw, usage) { return globalThis.crypto.subtle.importKey('raw', raw, 'AES-GCM', false, usage); }
export async function seal(key32, plaintext, aad) {
  const iv = rand(12);
  const ct = new Uint8Array(await globalThis.crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode(aad) }, await aesKey(key32, ['encrypt']), plaintext));
  return { n: toB64(iv), c: toB64(ct) };
}
export async function open(key32, box, aad) {
  const pt = await globalThis.crypto.subtle.decrypt({ name: 'AES-GCM', iv: fromB64(box.n), additionalData: enc.encode(aad) }, await aesKey(key32, ['decrypt']), fromB64(box.c));
  return new Uint8Array(pt);
}

// ---- transcript / key schedule ----
export function helloTranscript(h) {
  return sha256(enc.encode(canonical({ v: h.v, suite: h.suite, dsaPub: h.dsaPub, x25519Pub: h.x25519Pub, kemPub: h.kemPub, ts: h.ts, nonce: h.nonce })));
}
export function sigInput(T) { return concat(enc.encode('qttps/1 hello\0'), T); }
export function deriveSessionKey(ss1, ss2, T, clientX, kemCt, qtag = new Uint8Array(0)) {
  // base: HKDF(X25519 ss || ML-KEM ss). qtag = optional QSAM binding label (public domain separation, see core/q13.js).
  const salt = concat(T, sha256(concat(clientX, kemCt)));
  return hkdf(sha256, concat(ss1, ss2), salt, concat(enc.encode('qttps/1 session key'), qtag), 32);
}
export const finished = (key, T, who) => hmac(sha256, key, concat(enc.encode(`qttps/1 ${who} finished\0`), T));
export function ctEq(a, b) { if (a.length !== b.length) return false; let d = 0; for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i]; return d === 0; }

export { qsamBindingTag, scoreSession };
export { ml_kem768, ml_dsa65, x25519, sha256, hkdf, hmac };

// ---- client ----
export class QttpsClient {
  /**
   * @param {string} gatewayUrl base URL of a QTTPS gateway (…/ or …/api/qttps)
   * @param {{fetch?:Function, onLog?:Function, pins?:Map<string,string>}} opts
   */
  constructor(gatewayUrl, opts = {}) {
    this.gw = gatewayUrl;
    this.fetch = opts.fetch || globalThis.fetch.bind(globalThis);
    this.onLog = opts.onLog || (() => {});
    this.pins = opts.pins || new Map(); // gateway -> fingerprint (TOFU)
    this.session = null;
  }
  log(step, detail) { this.onLog({ t: Date.now(), step, ...detail }); }
  async _post(op, body) {
    const r = await this.fetch(this.gw + (this.gw.includes('?') ? '&' : '?') + 'op=' + op, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
    if (!r.ok) throw new Error(`gateway ${op} failed: ${r.status} ${(await r.text()).slice(0, 200)}`);
    return r.json();
  }
  async handshake() {
    const r = await this.fetch(this.gw + (this.gw.includes('?') ? '&' : '?') + 'op=hello');
    if (!r.ok) throw new Error('hello failed: ' + r.status);
    const h = await r.json();
    if (h.v !== VERSION || h.suite !== SUITE_STRING) throw new Error('unsupported suite: ' + h.suite);
    const dsaPub = fromB64(h.dsaPub);
    const T = helloTranscript(h);
    this.log('hello', { suite: h.suite, sizes: { 'ML-DSA-65 pub': dsaPub.length, 'ML-KEM-768 pub': fromB64(h.kemPub).length, 'X25519 pub': 32 } });
    if (!ml_dsa65.verify(fromB64(h.sig), sigInput(T), dsaPub)) throw new Error('ML-DSA-65 signature on server hello INVALID');
    const fp = fingerprint(dsaPub);
    const pinned = this.pins.get(this.gw);
    if (pinned && pinned !== fp) throw new Error(`gateway identity changed (pinned ${pinned}, got ${fp})`);
    this.pins.set(this.gw, fp);
    this.log('verify', { alg: 'ML-DSA-65', ok: true, fingerprint: fp, pinned: pinned ? 'matched pin' : 'first use (TOFU)' });
    const cx = x25519.utils.randomSecretKey(); const cxPub = x25519.getPublicKey(cx);
    const ss1 = x25519.getSharedSecret(cx, fromB64(h.x25519Pub));
    const { cipherText, sharedSecret: ss2 } = ml_kem768.encapsulate(fromB64(h.kemPub));
    const key = deriveSessionKey(ss1, ss2, T, cxPub, cipherText, qsamBindingTag(T));
    this.log('kex', { alg: 'X25519 + ML-KEM-768 (hybrid)', layer: 'QSAM binding tag mixed into HKDF info (domain separation only)', kemCiphertextBytes: cipherText.length, derived: 'HKDF-SHA256 → AES-256-GCM key' });
    const out = await this._post('handshake', { token: h.token, cx: toB64(cxPub), ct: toB64(cipherText), cfin: toB64(finished(key, T, 'client')) });
    if (!ctEq(fromB64(out.sfin), finished(key, T, 'server'))) throw new Error('server Finished MAC mismatch');
    this.log('finished', { ok: true, aead: 'AES-256-GCM', keyConfirmed: true });
    const gelS = scoreSession({ sigOk: true, kexHybrid: true, finishedOk: true, pinned: pinned ? 'matched' : 'first-use', anchorStatus: 'simulated', registrySigOk: false });
    this.session = { key, gelPre: gelS, st: out.st, fingerprint: fp, suite: h.suite, dsaPub, established: Date.now() };
    return { suite: h.suite, fingerprint: fp };
  }
  async request(name, path = '/', method = 'GET') {
    if (!this.session) await this.handshake();
    const s = this.session;
    const box = await seal(s.key, enc.encode(JSON.stringify({ name, path, method })), 'qttps/1 req');
    const res = await this._post('req', { st: s.st, ...box });
    const pt = await open(s.key, res, 'qttps/1 res');
    const mlen = new DataView(pt.buffer, pt.byteOffset, pt.byteLength).getUint32(0);
    const meta = JSON.parse(dec.decode(pt.slice(4, 4 + mlen)));
    const body = pt.slice(4 + mlen);
    if (meta.record) {
      const rec = meta.record; const sigb = fromB64(rec.sig);
      const ok = ml_dsa65.verify(sigb, enc.encode('qttps/1 record\0' + canonical(rec.data)), fromB64(meta.registryPub));
      this.log('resolve', { name, kind: rec.data.kind, registrySig: ok ? 'ML-DSA-65 valid' : 'INVALID', anchor: rec.data.anchor });
      if (!ok) throw new Error('name record signature invalid');
    }
    if (meta.record) { const g = scoreSession({ sigOk: true, kexHybrid: true, finishedOk: true, pinned: this.session.gelPre.dims.relevance === 100 ? 'matched' : 'first-use', anchorStatus: meta.record.data.anchor.status === 'anchored' ? 'anchored' : 'simulated', registrySigOk: true }); this.log('score', { layer: 'SCORE GEL (heuristic indicator, not a proof)', gel: g.score, grade: g.grade, dims: g.dims }); this.lastGel = g; }
    this.log('response', { status: meta.status, bytes: body.length, type: meta.type, encrypted: 'AES-256-GCM' });
    return { gel: this.lastGel, status: meta.status, type: meta.type, body, record: meta.record?.data, fingerprint: s.fingerprint, suite: s.suite };
  }
}

export function parseQttps(url) {
  const m = /^qttps:\/\/([^/?#]+)([^?#]*)(\?[^#]*)?/i.exec(url.trim());
  if (!m) return null;
  return { name: m[1].toLowerCase(), path: (m[2] || '/') + (m[3] || '') };
}
