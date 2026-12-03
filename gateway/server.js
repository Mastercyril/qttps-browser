// Standalone Node gateway: node gateway/server.js  (env: QTTPS_MASTER=<hex>, PORT)
import http from 'node:http';
import { createGateway } from './gateway.js';
import { fromHex } from '../core/qttps.js';

export function masterFromEnv(env = process.env) {
  if (env.QTTPS_MASTER) return fromHex(env.QTTPS_MASTER);
  // DEMO identity: deterministic, public. Set QTTPS_MASTER for a private identity.
  return new TextEncoder().encode('qttps-demo-master-key-NOT-SECRET-0123456789');
}
export function startServer({ port = 0, master = masterFromEnv(), host = '127.0.0.1', log = () => {} } = {}) {
  const gw = createGateway({ master });
  const srv = http.createServer(async (req, res) => {
    const u = new URL(req.url, 'http://x');
    const cors = { 'access-control-allow-origin': '*', 'access-control-allow-headers': 'content-type' };
    if (req.method === 'OPTIONS') { res.writeHead(204, cors); return res.end(); }
    if (u.pathname === '/healthz') { res.writeHead(200, cors); return res.end(JSON.stringify({ ok: true, ...gw.identity })); }
    try {
      let body = null;
      if (req.method === 'POST') { const chunks = []; for await (const c of req) chunks.push(c); body = JSON.parse(Buffer.concat(chunks).toString() || '{}'); }
      const op = u.searchParams.get('op');
      const out = await gw.dispatch(op, body, Object.fromEntries(u.searchParams));
      log(op, 'ok');
      res.writeHead(200, { 'content-type': 'application/json', ...cors }); res.end(JSON.stringify(out));
    } catch (e) { log('error', e.message); res.writeHead(e.status || 400, cors); res.end(e.message); }
  });
  return new Promise((ok) => srv.listen(port, host, () => ok({ server: srv, port: srv.address().port, url: `http://${host}:${srv.address().port}/q`, gw })));
}
if (import.meta.url === `file://${process.argv[1]}`) {
  const { port, url } = await startServer({ port: +process.env.PORT || 8787, log: (...a) => console.log('[qttps-gateway]', ...a) });
  console.log('QTTPS/1 gateway listening', url, '(', port, ')');
}
