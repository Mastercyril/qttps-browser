// QTTPS/1 shared protocol core (isomorphic: Node >= 20 and browsers). Uses WebCrypto + @noble libs.
import { ml_kem768, ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { slh_dsa_shake_128f } from '@noble/post-quantum/slh-dsa.js';
import { chacha20poly1305 } from '@noble/ciphers/chacha.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { x25519 } from '@noble/curves/ed25519.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { hmac } from '@noble/hashes/hmac.js';
import { qsamBindingTag, scoreSession } from './q13.js';
import { bb84Digest, tokenEncaps } from './scorner.js';

export const VERSION = 'QTTPS/1';
export const KEMS = { standard: { name: 'ML-KEM-768', impl: ml_kem768 }, high: { name: 'ML-KEM-1024', impl: ml_kem1024 } };
export const AEADS = { 'aes-256-gcm': 'AES-256-GCM', 'chacha20-poly1305': 'ChaCha20-Poly1305' };
/** Exact suite string for a (mode, aead) policy. The client accepts ONLY the suite it asked for (no negotiation down). */
export const suiteString = (mode = 'standard', aead = 'aes-256-gcm') => `X25519+${KEMS[mode].name}/ML-DSA-65/HKDF-SHA256/${AEADS[aead]}`;
export const SUITE_STRING = suiteString();
export const SUITE = { kex: 'X25519+ML-KEM-768', sig: 'ML-DSA-65', kdf: 'HKDF-SHA256', aead: 'AES-256-GCM' };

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

// ---- AEAD (AES-256-GCM via WebCrypto, or ChaCha20-Poly1305 via @noble/ciphers; both 256-bit keys) ----
async function aesKey(raw, usage) { return globalThis.crypto.subtle.importKey('raw', raw, 'AES-GCM', false, usage); }
export async function seal(key32, plaintext, aad, aead = 'aes-256-gcm') {
  const iv = rand(12);
  if (aead === 'chacha20-poly1305') return { n: toB64(iv), c: toB64(chacha20poly1305(key32, iv, enc.encode(aad)).encrypt(plaintext)) };
  const ct = new Uint8Array(await globalThis.crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode(aad) }, await aesKey(key32, ['encrypt']), plaintext));
  return { n: toB64(iv), c: toB64(ct) };
}
export async function open(key32, box, aad, aead = 'aes-256-gcm') {
  if (aead === 'chacha20-poly1305') return chacha20poly1305(key32, fromB64(box.n), enc.encode(aad)).decrypt(fromB64(box.c));
  const pt = await globalThis.crypto.subtle.decrypt({ name: 'AES-GCM', iv: fromB64(box.n), additionalData: enc.encode(aad) }, await aesKey(key32, ['decrypt']), fromB64(box.c));
  return new Uint8Array(pt);
}
// Padding against traffic analysis: every plaintext is padded up to a multiple of PAD_BLOCK (random fill), so ciphertext length
// reveals only a coarse size bucket. Frame: [u32 mlen][meta][u32 blen][body][random pad].
export const PAD_BLOCK = 16384, PAD_BLOCK_REQ = 1024;
export function frame(meta, body, block = PAD_BLOCK) {
  const m = enc.encode(JSON.stringify(meta)); const raw = 8 + m.length + body.length; const total = Math.ceil(raw / block) * block;
  const out = rand(total); const dv = new DataView(out.buffer);
  dv.setUint32(0, m.length); out.set(m, 4); dv.setUint32(4 + m.length, body.length); out.set(body, 8 + m.length); return out;
}
export function unframe(pt) {
  const dv = new DataView(pt.buffer, pt.byteOffset, pt.byteLength); const ml = dv.getUint32(0); const bl = dv.getUint32(4 + ml);
  if (4 + ml + 4 + bl > pt.length) throw new Error('bad frame');
  return { meta: JSON.parse(dec.decode(pt.slice(4, 4 + ml))), body: pt.slice(8 + ml, 8 + ml + bl) };
}

// ---- transcript / key schedule ----
export function helloTranscript(h) {
  return sha256(enc.encode(canonical({ v: h.v, suite: h.suite, dsaPub: h.dsaPub, x25519Pub: h.x25519Pub, kemPub: h.kemPub, tokPub: h.tokPub, chal: h.chal, ts: h.ts, nonce: h.nonce })));
}
export function sigInput(T) { return concat(enc.encode('qttps/1 hello\0'), T); }
export function deriveSessionKey(ss1, ss2, T, clientX, kemCt, qtag = new Uint8Array(0), ss3 = new Uint8Array(0)) {
  // base: HKDF(X25519 ss || ML-KEM ss). qtag = optional QSAM binding label (public domain separation, see core/q13.js).
  const salt = concat(T, sha256(concat(clientX, kemCt)));
  return hkdf(sha256, concat(ss1, ss2, ss3), salt, concat(enc.encode('qttps/1 session key'), qtag), 32);
}
export const finished = (key, T, who) => hmac(sha256, key, concat(enc.encode(`qttps/1 ${who} finished\0`), T));
export function ctEq(a, b) { if (a.length !== b.length) return false; let d = 0; for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i]; return d === 0; }

export { qsamBindingTag, scoreSession };
export { checkName } from './phish.js';
export { slh_dsa_shake_128f, ml_kem1024 };
export { ml_kem768, ml_dsa65, x25519, sha256, hkdf, hmac };

// ---- client ----
export class QttpsDowngradeError extends Error {}
export class QttpsClient {
  /**
   * @param {string} gatewayUrl base URL of a QTTPS gateway
   * @param {{fetch?:Function,onLog?:Function,pins?:Map,mode?:'standard'|'high',aead?:'aes-256-gcm'|'chacha20-poly1305',requireSlh?:boolean,rekeyAfter?:number,maxSessionMs?:number,jitterMs?:number}} opts
   * Only the exact suite requested by this policy is accepted. There is NO fallback to a weaker or classical-only suite.
   */
  constructor(gatewayUrl, opts = {}) {
    this.gw = gatewayUrl; this.fetch = opts.fetch || globalThis.fetch.bind(globalThis); this.onLog = opts.onLog || (() => {});
    this.pins = opts.pins || new Map(); this.mode = opts.mode || 'standard'; this.aead = opts.aead || 'aes-256-gcm';
    this.requireSlh = !!opts.requireSlh; this.rekeyAfter = opts.rekeyAfter ?? 16; this.maxSessionMs = opts.maxSessionMs ?? 5 * 60_000; this.jitterMs = opts.jitterMs ?? 0;
    this.expected = suiteString(this.mode, this.aead); this.session = null; this.handshakes = 0;
  }
  log(step, detail) { this.onLog({ t: Date.now(), step, ...detail }); }
  _url(op, extra = '') { return this.gw + (this.gw.includes('?') ? '&' : '?') + 'op=' + op + extra; }
  async _post(op, body) {
    const r = await this.fetch(this._url(op), { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
    if (!r.ok) throw new Error(`gateway ${op} failed: ${r.status} ${(await r.text()).slice(0, 200)}`);
    return r.json();
  }
  async handshake() {
    const chal = toB64(rand(16));
    const r = await this.fetch(this._url('hello', `&mode=${this.mode}&aead=${this.aead}&chal=${chal}`));
    if (!r.ok) throw new Error('hello failed: ' + r.status);
    const h = await r.json();
    if (h.v !== VERSION) throw new QttpsDowngradeError('unsupported protocol version: ' + h.v);
    if (h.suite !== this.expected) throw new QttpsDowngradeError(`DOWNGRADE REFUSED: gateway offered "${h.suite}", policy requires "${this.expected}". qttps:// never falls back to a weaker or classical-only suite.`);
    if (h.chal !== chal) throw new Error('challenge-response FAILED: server did not sign our fresh challenge (replayed hello?)');
    const kem = KEMS[this.mode].impl; const dsaPub = fromB64(h.dsaPub); const T = helloTranscript(h);
    this.log('hello', { suite: h.suite, sizes: { 'ML-DSA-65 pub': dsaPub.length, [KEMS[this.mode].name + ' pub']: fromB64(h.kemPub).length, 'X25519 pub': 32 } });
    if (!ml_dsa65.verify(fromB64(h.sig), sigInput(T), dsaPub)) throw new Error('ML-DSA-65 signature on server hello INVALID');
    const fp = fingerprint(dsaPub); const pinned = this.pins.get(this.gw);
    if (pinned && pinned !== fp) throw new Error(`gateway identity changed (pinned ${pinned}, got ${fp})`);
    this.pins.set(this.gw, fp);
    this.log('verify', { alg: 'ML-DSA-65', ok: true, fingerprint: fp, pinned: pinned ? 'matched pin' : 'first use (TOFU)' });
    const cx = x25519.utils.randomSecretKey(); const cxPub = x25519.getPublicKey(cx);
    const ss1 = x25519.getSharedSecret(cx, fromB64(h.x25519Pub));
    const { cipherText, sharedSecret: ss2 } = kem.encapsulate(fromB64(h.kemPub));
    const tok = tokenEncaps(fromB64(h.tokPub)); const bb = bb84Digest(T);
    const qtag = concat(qsamBindingTag(T), bb.digest);
    const key = deriveSessionKey(ss1, ss2, T, cxPub, cipherText, qtag, tok.sharedSecret);
    this.log('s-corner', { layer: "Joseph's S-Corner protocol (13th_Chamber_Patent_Spec.pdf §10.3)", mlKemSessionToken: 'independent ML-KEM-768 secret mixed into the key (real crypto)', mlDsaChallenge: 'fresh client challenge signed by ML-DSA-65 (real crypto)', bb84: `simulated BB84 round, sifted-key digest in HKDF info (adds no secrecy), QBER ${bb.qber.toFixed(3)} ${bb.accepted ? 'accepted' : 'REJECTED'}`, combined: 'key = HKDF(X25519 ‖ primary ML-KEM ‖ S-Corner token) — all must be broken' });
    this.log('kex', { alg: `X25519 + ${KEMS[this.mode].name} (hybrid)`, layer: 'QSAM binding tag mixed into HKDF info (domain separation only)', kemCiphertextBytes: cipherText.length, derived: `HKDF-SHA256 → 256-bit ${AEADS[this.aead]} key`, forwardSecrecy: 'fresh ephemeral X25519 + ML-KEM keys per session' });
    const out = await this._post('handshake', { token: h.token, cx: toB64(cxPub), ct: toB64(cipherText), ct2: toB64(tok.cipherText), cfin: toB64(finished(key, T, 'client')) });
    if (!ctEq(fromB64(out.sfin), finished(key, T, 'server'))) throw new Error('server Finished MAC mismatch');
    this.handshakes++;
    this.log('finished', { ok: true, aead: AEADS[this.aead], keyConfirmed: true, handshakeNo: this.handshakes });
    this.session = { key, st: out.st, fingerprint: fp, suite: h.suite, established: Date.now(), used: 0, pinState: pinned ? 'matched' : 'first-use' };
    return { suite: h.suite, fingerprint: fp };
  }
  async request(name, path = '/', method = 'GET') {
    const s0 = this.session;
    if (s0 && (s0.used >= this.rekeyAfter || Date.now() - s0.established > this.maxSessionMs)) { this.log('rekey', { reason: s0.used >= this.rekeyAfter ? `after ${s0.used} requests` : 'session age', note: 'new ephemeral X25519 + ML-KEM exchange; old key discarded' }); this.session = null; }
    if (!this.session) await this.handshake();
    const s = this.session; s.used++;
    if (this.jitterMs) await new Promise((r) => setTimeout(r, Math.random() * this.jitterMs)); // timing obfuscation
    const body = frame({ name, path, method, slh: this.requireSlh }, new Uint8Array(0), PAD_BLOCK_REQ);
    const box = await seal(s.key, body, 'qttps/1 req', this.aead);
    const res = await this._post('req', { st: s.st, ...box });
    const { meta, body: bytes } = unframe(await open(s.key, res, 'qttps/1 res', this.aead));
    if (meta.record) {
      const rec = meta.record; const msg = enc.encode('qttps/1 record\0' + canonical(rec.data));
      const ok = ml_dsa65.verify(fromB64(rec.sig), msg, fromB64(meta.registryPub));
      let slh = 'not requested';
      if (this.requireSlh) { slh = rec.sigSlh && meta.registrySlhPub && slh_dsa_shake_128f.verify(fromB64(rec.sigSlh), msg, fromB64(meta.registrySlhPub)) ? 'SLH-DSA-SHAKE-128f valid' : 'INVALID'; if (slh === 'INVALID') throw new QttpsDowngradeError('SLH-DSA signature required but missing/invalid'); }
      this.log('resolve', { name, kind: rec.data.kind, registrySig: ok ? 'ML-DSA-65 valid' : 'INVALID', slh, anchor: rec.data.anchor });
      if (!ok) throw new Error('name record signature invalid');
    }
    if (meta.record) { const g = scoreSession({ sigOk: true, kexHybrid: true, finishedOk: true, pinned: s.pinState === 'matched' ? 'matched' : 'first-use', anchorStatus: meta.record.data.anchor.status === 'anchored' ? 'anchored' : 'simulated', registrySigOk: true }); this.log('score', { layer: 'SCORE GEL (heuristic indicator, not a proof)', gel: g.score, grade: g.grade, dims: g.dims }); this.lastGel = g; }
    this.log('response', { status: meta.status, bytes: bytes.length, type: meta.type, encrypted: AEADS[this.aead], padding: `responses padded to ${PAD_BLOCK}-byte, requests to ${PAD_BLOCK_REQ}-byte blocks` });
    return { gel: this.lastGel, status: meta.status, type: meta.type, body: bytes, record: meta.record?.data, fingerprint: s.fingerprint, suite: s.suite };
  }
}

export function parseQttps(url) {
  const m = /^qttps:\/\/([^/?#]+)([^?#]*)(\?[^#]*)?/i.exec(url.trim());
  if (!m) return null;
  return { name: m[1].toLowerCase(), path: (m[2] || '/') + (m[3] || '') };
}
