// Nexus assistant sidebar backend. Brain order (same as the Nexus exe): Vercel AI Gateway free model first
// (needs AI_GATEWAY_API_KEY in the project env), otherwise a built-in explainer (no network).
const FREE_MODEL = 'openai/gpt-oss-20b';
import { escortStrategy, ESCORT_STRATEGIES } from '../core/q13.js';
function local(q, page, log) {
  const strat = escortStrategy(q || '');
  const pre = `[ESCORT strategy: ${strat} — ${ESCORT_STRATEGIES[strat]}]\n`;
  return pre + local0(q, page, log);
}
function local0(q, page, log) {
  const s = (q || '').toLowerCase(); const algs = [...new Set((log || []).map((l) => l.alg).filter(Boolean))];
  if (/lock|green|pqc|secure/.test(s)) return 'The lock means this page came over QTTPS/1: the gateway proved its identity with an ML-DSA-65 signature, and your request and the response were encrypted with AES-256-GCM under a key from a hybrid X25519 + ML-KEM-768 exchange. It protects the data on the wire against future quantum attackers. It does not mean the site itself is trustworthy.';
  if (/quantum internet|hardware|photon|entangle/.test(s)) return 'This is not a hardware quantum internet. There are no photons or entanglement. It is a browser with its own qttps:// scheme using post-quantum cryptography on the normal internet.';
  if (/anchor|qchain|registry|name/.test(s)) return 'Names ending in .q resolve through a signed registry. Each record has a QChain anchor hash. In this build the anchor is simulated locally; nothing is written to the chain yet.';
  if (/handshake|how|key/.test(s)) return 'Steps: 1) the gateway sends a signed hello with its X25519 and ML-KEM-768 public keys; 2) I verify the ML-DSA-65 signature; 3) I do X25519 and ML-KEM-768 encapsulation and combine both secrets with HKDF-SHA256; 4) both sides confirm with Finished MACs; 5) requests and responses are sealed with AES-256-GCM. See the "PQC handshake" tab for the live log' + (algs.length ? ` (seen: ${algs.join(', ')}).` : '.');
  return `You are on ${page || 'no page yet'}. Ask about the lock, the handshake, or the registry. (Offline explainer mode: add AI_GATEWAY_API_KEY to the deployment to use a Vercel AI Gateway model.)`;
}
export default async function handler(req, res) {
  res.setHeader('access-control-allow-origin', '*'); res.setHeader('access-control-allow-headers', 'content-type');
  if (req.method === 'OPTIONS') return res.status(204).end();
  const { q, page, log } = typeof req.body === 'string' ? JSON.parse(req.body) : req.body || {};
  const key = process.env.AI_GATEWAY_API_KEY;
  if (key) {
    try {
      const r = await fetch('https://ai-gateway.vercel.sh/v1/chat/completions', { method: 'POST', headers: { authorization: 'Bearer ' + key, 'content-type': 'application/json' },
        body: JSON.stringify({ model: FREE_MODEL, messages: [{ role: 'system', content: 'You are Nexus, the assistant inside the 13th Chamber Qttps browser. Be honest: QTTPS is post-quantum cryptography (X25519+ML-KEM-768, ML-DSA-65, AES-256-GCM), not a hardware quantum internet; QChain anchors are simulated. Page: ' + page + '. Handshake log: ' + JSON.stringify(log).slice(0, 1500) }, { role: 'user', content: String(q).slice(0, 1000) }] }), signal: AbortSignal.timeout(20000) });
      if (r.ok) { const j = await r.json(); return res.status(200).json({ answer: j.choices[0].message.content, brain: 'vercel-ai-gateway:' + FREE_MODEL }); }
    } catch {}
  }
  res.status(200).json({ answer: local(q, page, log), brain: 'built-in explainer' });
}
