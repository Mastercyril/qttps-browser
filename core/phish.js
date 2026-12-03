// Anti-phishing: lookalike / homograph detection for qttps:// names.
const CONFUSABLE = { '0': 'o', '1': 'l', '3': 'e', '5': 's', '7': 't', 'ı': 'i', 'ӏ': 'l', 'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'у': 'y', 'х': 'x', 'ѕ': 's', 'і': 'i', 'ј': 'j', 'ԁ': 'd', 'ɡ': 'g', 'ο': 'o', 'ν': 'v', 'α': 'a' };
export function skeleton(name) { return [...name.normalize('NFKC').toLowerCase()].map((c) => CONFUSABLE[c] || c).join('').replace(/rn/g, 'm').replace(/vv/g, 'w').replace(/[-_.]/g, ''); }
export function editDistance(a, b) { const d = Array.from({ length: a.length + 1 }, (_, i) => [i, ...Array(b.length).fill(0)]); for (let j = 1; j <= b.length; j++) d[0][j] = j;
  for (let i = 1; i <= a.length; i++) for (let j = 1; j <= b.length; j++) d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1)); return d[a.length][b.length]; }
/** Returns {level:'ok'|'warn'|'block', reasons:[], similarTo?}. `known` = registered names. */
export function checkName(name, known = []) {
  const reasons = []; let level = 'ok'; const up = (l) => { if (l === 'block' || level === 'ok') level = l; };
  if (/[^\x00-\x7f]/.test(name)) { reasons.push('non-ASCII characters (possible homograph)'); up('block'); }
  if (/(^|\.)xn--/.test(name)) { reasons.push('punycode label (xn--), possible homograph'); up('block'); }
  if (!/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*\.q$/.test(name)) { reasons.push('not a valid .q name'); up('block'); }
  if (known.includes(name)) return { level: level === 'block' ? 'block' : 'ok', reasons, registered: true };
  const sk = skeleton(name.replace(/\.q$/, ''));
  for (const k of known) {
    const ks = skeleton(k.replace(/\.q$/, ''));
    if (sk === ks) { reasons.push(`looks identical to registered name ${k}`); up('block'); return { level, reasons, similarTo: k }; }
    if (editDistance(sk, ks) <= 2 && ks.length >= 4) { reasons.push(`one or two characters away from registered name ${k}`); up('warn'); return { level, reasons, similarTo: k }; }
  }
  return { level, reasons };
}
