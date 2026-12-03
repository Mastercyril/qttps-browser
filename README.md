# Qttps — 13th Chamber Quantum Nexus browser

A browser with its own `qttps://` scheme secured by **post-quantum cryptography** (hybrid X25519 + ML-KEM-768, ML-DSA-65 signatures, AES-256-GCM). *Not* a hardware quantum internet — see [docs/SPEC.md](docs/SPEC.md) for exactly what is real and what is simulated.

- `core/` shared protocol + client; `core/q13.js` 13th Chamber layers (QSAM, SCORE, ESCORT, ARQQ, QEL, CHSH noise mitigation)
- `gateway/` reference gateway (Node server or Vercel function `api/qttps.js`)
- `web/` browser UI (deployed to Vercel); `desktop/` Electron Windows app (registers `qttps://`)
- `npm test` — 16 tests; `node gateway/server.js` — run a gateway; `node scripts/build-web.js` — build the web bundle
- Desktop: `cd desktop && npm i && npm run dist` → `release/Qttps.exe` (portable)
