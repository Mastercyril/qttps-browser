// Vercel serverless entry: /api/qttps?op=hello|handshake|req
import { createGateway } from '../gateway/gateway.js';
import { masterFromEnv } from '../gateway/server.js';
let gw;
export default async function handler(req, res) {
  res.setHeader('access-control-allow-origin', '*'); res.setHeader('access-control-allow-headers', 'content-type');
  if (req.method === 'OPTIONS') return res.status(204).end();
  gw ||= createGateway({ master: masterFromEnv() });
  try {
    const op = req.query.op;
    const out = await gw.dispatch(op, req.method === 'POST' ? (typeof req.body === 'string' ? JSON.parse(req.body) : req.body) : null, req.query);
    res.setHeader('cache-control', 'no-store'); res.status(200).json(out);
  } catch (e) { res.status(e.status || 400).send(e.message); }
}
