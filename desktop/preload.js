const { contextBridge, ipcRenderer } = require('electron');
// gateway/assist URLs are resolved synchronously via a sync-safe cache primed at load
let info = { gateway: '', assistUrl: '' };
const ready = ipcRenderer.invoke('qttps-info').then((i) => { info = i; });
contextBridge.exposeInMainWorld('qttpsDesktop', { get gateway() { return info.gateway; }, get assistUrl() { return info.assistUrl; }, ready, onLog: (cb) => ipcRenderer.on('qttps-log', (_e, d) => cb(d)) });
