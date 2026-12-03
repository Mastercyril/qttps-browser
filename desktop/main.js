// Qttps desktop browser (Electron). Registers qttps:// with the OS, runs an embedded QTTPS/1 gateway on loopback
// (or uses QTTPS_GATEWAY), and serves the same browser UI as the web version.
const { app, BrowserWindow, protocol, ipcMain, net } = require('electron');
const path = require('path'); const fs = require('fs');
const { pathToFileURL } = require('url');
protocol.registerSchemesAsPrivileged([{ scheme: 'qttps', privileges: { standard: true, secure: true, supportFetchAPI: true, corsEnabled: true } }]);
let win, gwUrl, esm;
const logPath = path.join(app.getPath('userData'), 'qttps.log');
const log = (...a) => { const l = new Date().toISOString() + ' ' + a.join(' '); try { fs.appendFileSync(logPath, l + '\n'); } catch {} console.log(l); };
const initial = () => (process.argv.find((a) => /^qttps:\/\//i.test(a)) || process.env.QTTPS_START || 'qttps://nexus.q/');
const lock = app.requestSingleInstanceLock();
if (!lock) app.quit();
app.on('second-instance', (_e, argv) => { const u = argv.find((a) => /^qttps:\/\//i.test(a)); if (u && win) { win.show(); win.webContents.executeJavaScript(`window.qttpsGo(${JSON.stringify(u)})`); } });

async function boot() {
  esm = await import(pathToFileURL(path.join(__dirname, 'engine.mjs')).href);
  if (process.env.QTTPS_GATEWAY) gwUrl = process.env.QTTPS_GATEWAY;
  else { const s = await esm.startServer({ log: (...a) => log('[gateway]', ...a) }); gwUrl = s.url; }
  log('gateway', gwUrl);
  // Native qttps:// handler: every navigation to qttps://name/path does the PQC handshake and returns the decrypted page.
  const client = new esm.QttpsClient(gwUrl, { onLog: (e) => { log('[qttps]', JSON.stringify(e)); win && win.webContents.send('qttps-log', e); } });
  protocol.handle('qttps', async (req) => {
    const q = esm.parseQttps(req.url);
    try { const r = await client.request(q.name, q.path); return new Response(r.body, { status: r.status, headers: { 'content-type': r.type } }); }
    catch (e) { return new Response('QTTPS error: ' + e.message, { status: 502 }); }
  });
  ipcMain.on('qttps-info-sync', (e) => { e.returnValue = { gateway: gwUrl, assistUrl: process.env.QTTPS_ASSIST || 'https://qttps-browser.vercel.app/api/assist' }; });
  ipcMain.handle('qttps-info', () => ({ gateway: gwUrl, assistUrl: process.env.QTTPS_ASSIST || 'https://qttps-browser.vercel.app/api/assist' }));
  app.setAsDefaultProtocolClient('qttps');
  win = new BrowserWindow({ width: 1280, height: 820, title: 'Qttps · 13th Chamber Quantum Nexus', backgroundColor: '#f4f7fc', autoHideMenuBar: true,
    webPreferences: { preload: path.join(__dirname, 'preload.js'), webviewTag: true, contextIsolation: true } });
  win.loadFile(path.join(__dirname, 'ui', 'index.html'), { query: { start: initial() } });
  if (process.env.QTTPS_SHOT) {
    win.webContents.on('did-finish-load', () => setTimeout(async () => {
      const shot = process.env.QTTPS_SHOT; await win.webContents.executeJavaScript(`window.qttpsGo(${JSON.stringify(initial())})`);
      setTimeout(async () => { const img = await win.webContents.capturePage(); fs.writeFileSync(shot, img.toPNG()); log('screenshot', shot);
        const lg = await win.webContents.executeJavaScript('JSON.stringify(window.__qttpsLog)'); log('uilog', lg); if (process.env.QTTPS_EXIT) app.quit(); }, 3500);
    }, 1500));
  }
}
app.whenReady().then(boot).catch((e) => { log('boot error', e.stack); app.quit(); });
app.on('window-all-closed', () => app.quit());
