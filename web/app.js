import { QttpsClient, parseQttps, dec, checkName } from '../core/qttps.js';
const $ = (s) => document.querySelector(s);
const desktop = window.qttpsDesktop; // present in the Electron app
const GATEWAY = location.protocol.startsWith('http') ? location.origin + '/api/qttps' : null;
const hist = []; let hi = -1; let current = null;
const pins = new Map(JSON.parse(localStorage.getItem('qttps.pins') || '[]'));
let client = null; let KNOWN = [];
const base0 = () => (desktop ? desktop.gateway : GATEWAY);
fetch(base0() + (base0().includes('?') ? '&' : '?') + 'op=names', { method: 'POST', body: '{}' }).then((r) => r.json()).then((n) => (KNOWN = n)).catch(() => {});
function setLock(cls, text, title) { const l = $('#lock'); l.className = 'lock ' + cls; l.textContent = text; l.title = title || text; }
function logStep(e) {
  const li = document.createElement('li'); const d = { ...e }; delete d.t; delete d.step;
  const label = { hello: 'Server hello', verify: 'Signature check', kex: 'Key exchange', finished: 'Finished (key confirmed)', resolve: 'Name resolve', response: 'Encrypted response', error: 'Error' }[e.step] || e.step;
  li.innerHTML = `<b>${label}</b><br>` + Object.entries(d).map(([k, v]) => `${k}: <code>${typeof v === 'object' ? JSON.stringify(v) : String(v)}</code>`).join('<br>');
  $('#log').appendChild(li); console.log('[qttps]', e.step, JSON.stringify(d));
  window.__qttpsLog = (window.__qttpsLog || []).concat([{ step: e.step, ...d }]);
}
function summary(r) { $('#sum').innerHTML = (r.gel ? `<b>SCORE GEL:</b> ${r.gel.score} (${r.gel.grade}) <small>heuristic</small><br>` : '') + `<b>Suite:</b> ${r.suite}<br><b>Gateway ML-DSA-65 fingerprint:</b> <code>${r.fingerprint}</code>` + (r.record ? `<br><b>Name:</b> ${r.record.name} · owner ${r.record.owner}<br><b>QChain anchor:</b> ${r.record.anchor.status} <code>${r.record.anchor.hash.slice(0, 16)}…</code>` : ''); }
async function loadQ13() {
  try { const base = desktop ? desktop.gateway : GATEWAY; const j = await (await fetch(base + (base.includes('?') ? '&' : '?') + 'op=q13', { method: 'POST', body: '{}' })).json(); const c = j.chsh;
    $('#q13out').innerHTML = `<b>QEL Bell pair + CHSH (simulated)</b><br>ideal S = ${c.ideal.toFixed(3)} · classical bound 2<br>raw (noisy): <code>${c.raw.toFixed(3)}</code><br>SCORE readout-corrected: <code>${c.readoutCorrected.toFixed(3)}</code><br>+ ZNE (Richardson λ=1,3,5): <code>${c.zneMitigated.toFixed(3)}</code><br><br><b>ARQQ</b> Fibonacci/Lucas → <code>${j.arqq.fibLucas.toFixed(4)}</code> (target 1/√5 = ${j.arqq.target.toFixed(4)}, drift ${(j.arqq.deviation * 100).toFixed(3)}%)<br>PI loop mean error: ${j.arqq.meanErrUncontrolled.toFixed(3)} → ${j.arqq.meanErrControlled.toFixed(3)}<br><br><i>${j.honesty}</i>`; window.__q13 = j; } catch (e) { $('#q13out').textContent = 'q13 unavailable: ' + e.message; }
}
loadQ13();
function showMsg(html) { const m = $('#msg'); m.innerHTML = html; m.classList.toggle('show', !!html); }
function frame(html) {
  const host = $('#frameHost'); host.innerHTML = '';
  const f = document.createElement('iframe'); f.setAttribute('sandbox', 'allow-scripts allow-forms'); f.srcdoc = html; host.appendChild(f);
  setTimeout(() => { try { f.contentDocument.addEventListener('click', (ev) => { const a = ev.target.closest('a'); if (a) { ev.preventDefault(); const h = a.getAttribute('href'); if (/^(qttps|https?):/.test(h)) go(h); } }); } catch {} }, 50);
}
export async function go(input, push = true) {
  input = input.trim(); if (!input) return;
  if (!/^[a-z]+:\/\//i.test(input)) input = /\.q(\/|$)/i.test(input) ? 'qttps://' + input : 'https://' + input;
  $('#addr').value = input; showMsg('');
  const q = parseQttps(input);
  if (push) { hist.splice(hi + 1); hist.push(input); hi = hist.length - 1; }
  current = input;
  if (!q) { // normal https fallback
    setLock('fallback', '⚠ https (classical TLS)', 'Not a qttps address. Loaded over normal https.');
    $('#frameHost').innerHTML = ''; const f = document.createElement(desktop ? 'webview' : 'iframe'); f.src = input; $('#frameHost').appendChild(f);
    if (!desktop) showMsg(`Normal https page, not PQC-protected. Some sites block framing — <button onclick="window.open('${input}','_blank','noopener')">open in new tab</button>`);
    return;
  }
  $('#log').innerHTML = ''; window.__qttpsLog = []; setLock('idle', '… handshaking');
  try {
    const ph = checkName(q.name, KNOWN);
    if (ph.level !== 'ok') { logStep({ step: 'phishing-check', level: ph.level, reasons: ph.reasons.join('; ') }); }
    if (ph.level === 'block') { setLock('err', '✕ lookalike / invalid name blocked'); showMsg(`<b>Blocked:</b> ${ph.reasons.join('; ')}.`); $('#frameHost').innerHTML = ''; return; }
    if (ph.level === 'warn') showMsg(`<b>Careful:</b> ${ph.reasons.join('; ')}.`);
    client = new QttpsClient(base0(), { onLog: logStep, pins, mode: $('#mode').value, aead: $('#aead').value, requireSlh: $('#slh').checked, jitterMs: 150 });
    const r = await client.request(q.name, q.path);
    localStorage.setItem('qttps.pins', JSON.stringify([...pins])); summary(r);
    if (r.status === 404 && !r.record) {
      setLock('err', '✕ name not registered'); frame(dec.decode(r.body));
      showMsg(`<b>${q.name}</b> is not in the QChain-anchored registry. qttps:// never falls back to classical https; type an https:// address yourself if you want a non-PQC page.`);
      return;
    }
    setLock('pqc', '🔒 PQC · ' + r.suite.split('/')[0], `Hybrid key exchange, ML-DSA-65 identity ${r.fingerprint}, AES-256-GCM`);
    if (/html/.test(r.type)) frame(dec.decode(r.body)); else if (/^image\//.test(r.type)) frame(`<img src="data:${r.type};base64,${btoa(String.fromCharCode(...r.body))}">`); else frame('<pre>' + dec.decode(r.body).replace(/</g, '&lt;') + '</pre>');
  } catch (e) { logStep({ step: 'error', message: e.message }); setLock('err', '✕ ' + e.message.slice(0, 40), e.message); showMsg('Connection failed: ' + e.message); }
}
window.qttpsGo = go;
$('#go').onsubmit = (e) => { e.preventDefault(); go($('#addr').value); };
document.querySelectorAll('.shortcuts a').forEach((a) => (a.onclick = (e) => { e.preventDefault(); go(a.dataset.u); }));
$('#back').onclick = () => hi > 0 && go(hist[--hi], false); $('#fwd').onclick = () => hi < hist.length - 1 && go(hist[++hi], false); $('#reload').onclick = () => current && go(current, false);
$('#toggle').onclick = () => $('#side').classList.toggle('hide');
document.querySelectorAll('.tab').forEach((t) => (t.onclick = () => { document.querySelectorAll('.tab,.pane').forEach((x) => x.classList.remove('on')); t.classList.add('on'); $('#' + t.dataset.t).classList.add('on'); }));
// Nexus assistant sidebar
const add = (c, t) => { const d = document.createElement('div'); d.className = 'm ' + c; d.textContent = t; $('#chat').appendChild(d); $('#chat').scrollTop = 1e9; return d; };
add('a', 'Hi, I am the Nexus assistant. Ask me what the lock means, how the handshake works, or about the page you are on.');
$('#chatf').onsubmit = async (e) => {
  e.preventDefault(); const q = $('#chatin').value.trim(); if (!q) return; $('#chatin').value = ''; add('u', q); const out = add('a', '…');
  try {
    const url = desktop ? desktop.assistUrl : '/api/assist';
    const r = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ q, page: current, log: window.__qttpsLog || [] }) });
    const j = await r.json(); out.textContent = j.answer + (j.brain ? `\n\n[brain: ${j.brain}]` : '');
  } catch (err) { out.textContent = 'Assistant unreachable: ' + err.message; }
};
go('qttps://nexus.q/');
