// Built-in qttps:// sites served by the reference gateway. Light background, dark text.
const page = (title, body) => `<!doctype html><html><head><meta charset="utf-8"><title>${title}</title><meta name="viewport" content="width=device-width,initial-scale=1"><style>body{font-family:system-ui,Segoe UI,Arial,sans-serif;background:#f6f8fc;color:#14213d;margin:0;padding:32px;line-height:1.55}main{max-width:760px;margin:auto;background:#fff;border:1px solid #d8dfec;border-radius:14px;padding:28px 32px}h1{margin-top:0;color:#0b2a6f}code{background:#eef2fb;padding:2px 6px;border-radius:5px}a{color:#0b4fd6}.tag{display:inline-block;background:#e3ecff;color:#0b2a6f;border-radius:20px;padding:3px 12px;font-size:13px}</style></head><body><main>${body}</main></body></html>`;

export const SITES = {
  'nexus.q': {
    '/': page('Nexus · qttps', `<span class="tag">qttps://nexus.q</span><h1>Quantum Nexus</h1><p>You are reading this page over <b>QTTPS/1</b>: the request and this response were encrypted with AES-256-GCM under a key from a hybrid <b>X25519 + ML-KEM-768</b> exchange, and the gateway proved its identity with an <b>ML-DSA-65</b> signature.</p><p>Nexus is the 13th Chamber assistant stack. Try <a href="qttps://qsam.q/">qttps://qsam.q</a>, <a href="qttps://13thchamber.q/">qttps://13thchamber.q</a> or <a href="qttps://about.q/">qttps://about.q</a>.</p>`),
    '/hello': page('Hello', `<h1>Hello from nexus.q/hello</h1><p>Sub-paths work too.</p>`),
  },
  '13thchamber.q': {
    '/': page('13th Chamber LLC', `<span class="tag">qttps://13thchamber.q</span><h1>13th Chamber LLC</h1><p>Glenolden, PA. Builders of Nexus / QAI2, QSAM, Acoustic Atlas and Destiny's World.</p><p>Public site: <a href="https://13thchamberllc.com">13thchamberllc.com</a></p>`),
  },
  'about.q': {
    '/': page('About QTTPS', `<span class="tag">qttps://about.q</span><h1>What is QTTPS?</h1><p>A browser scheme whose connections use post-quantum cryptography. It is <b>not</b> a hardware quantum internet: no photons or entanglement are involved. Names are resolved through a signed registry; the QChain anchor shown for each name is currently a <b>simulated</b> local anchor.</p>`),
  },
};
