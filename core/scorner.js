// "S-Corner" layer — Joseph's protocol as described in 13th_Chamber_Patent_Spec.pdf §10.2–10.3 and Claims 20–21:
//   BB84-derived symmetric keys  +  ML-KEM encapsulated session tokens  +  ML-DSA authenticated challenge-response.
// Plus the tamper-evidence idea from "April 10, 2025 IBM Kyoto Quantum-Cryptography Experiment": a QSAM-parameterised
// correlation fingerprint with an accept/reject decision.
// HONEST NOTES: the BB84 part is a classical *simulation* (there is no photon channel on the internet); its output is derived from
// the public transcript, so it adds NO secrecy. The ML-KEM session token (a second, independent ML-KEM-768 exchange) and the
// ML-DSA challenge-response are real cryptography and are what make this layer meaningful: the final key is HKDF over the
// X25519, ML-KEM(primary) AND S-Corner-token secrets, so an attacker must break ALL of them.
import { ml_kem768, sha256, concat, enc } from './qttps.js';

function prng(seedBytes) { let a = (seedBytes[0] | seedBytes[1] << 8 | seedBytes[2] << 16 | seedBytes[3] << 24) >>> 0; return () => { a |= 0; a = (a + 0x6D2B79F5) | 0; let t = Math.imul(a ^ (a >>> 15), 1 | a); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 4294967296; }; }
/** BB84 simulation (patent §10.2). Bases 0 = {|0>,|1>} (H/V), 1 = {|+>,|->} (D/A). Sifts matching bases, estimates QBER on a sample.
 *  eve=true runs an intercept-resend eavesdropper (expected QBER ≈ 25%). Returns {siftedBits, qber, accepted}. */
export function bb84Sim(seed, { n = 512, eve = false, threshold = 0.11 } = {}) {
  const r = prng(seed); const A = [], B = [];
  for (let i = 0; i < n; i++) {
    const bit = r() < 0.5 ? 1 : 0, aBasis = r() < 0.5 ? 1 : 0, bBasis = r() < 0.5 ? 1 : 0;
    let state = { bit, basis: aBasis };
    if (eve) { const eb = r() < 0.5 ? 1 : 0; const got = eb === state.basis ? state.bit : (r() < 0.5 ? 1 : 0); state = { bit: got, basis: eb }; }
    const meas = bBasis === state.basis ? state.bit : (r() < 0.5 ? 1 : 0);
    if (aBasis === bBasis) { A.push(bit); B.push(meas); }
  }
  const sample = Math.max(8, Math.floor(A.length / 4)); let err = 0; for (let i = 0; i < sample; i++) if (A[i] !== B[i]) err++;
  const qber = err / sample; return { siftedBits: A.slice(sample).join(''), qber, accepted: qber <= threshold, sifted: A.length };
}
export const bb84Digest = (T) => { const r = bb84Sim(T); return { digest: sha256(concat(enc.encode('s-corner/bb84\0'), enc.encode(r.siftedBits))).slice(0, 16), qber: r.qber, accepted: r.accepted }; };
/** Second, independent ML-KEM-768 exchange = the "ML-KEM encapsulated session token". */
export const tokenKeygen = () => ml_kem768.keygen();
export const tokenEncaps = (pub) => ml_kem768.encapsulate(pub);
export const tokenDecaps = (ct, sk) => ml_kem768.decapsulate(ct, sk);
