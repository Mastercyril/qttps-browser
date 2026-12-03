// Local dev server mirroring the Vercel layout: static web/public + /api/qttps + /api/assist
import http from 'node:http'; import fs from 'node:fs'; import path from 'node:path';
import qttps from '../api/qttps.js'; import assist from '../api/assist.js';
const types = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css' };
http.createServer(async (req, res) => {
  const u = new URL(req.url, 'http://x'); res.status = (c) => { res.statusCode = c; return res; }; res.json = (j) => { res.setHeader('content-type', 'application/json'); res.end(JSON.stringify(j)); }; res.send = (t) => res.end(t);
  if (u.pathname.startsWith('/api/')) { const chunks = []; for await (const c of req) chunks.push(c); req.body = Buffer.concat(chunks).toString() || null; req.query = Object.fromEntries(u.searchParams); return (u.pathname === '/api/assist' ? assist : qttps)(req, res); }
  const f = path.join('web/public', u.pathname === '/' ? 'index.html' : u.pathname); if (!fs.existsSync(f)) { res.statusCode = 404; return res.end('nf'); }
  res.setHeader('content-type', types[path.extname(f)] || 'application/octet-stream'); res.end(fs.readFileSync(f));
}).listen(+process.env.PORT || 5173, () => console.log('dev on', process.env.PORT || 5173));
