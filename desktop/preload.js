const { contextBridge, ipcRenderer } = require('electron');
const info = ipcRenderer.sendSync('qttps-info-sync');
contextBridge.exposeInMainWorld('qttpsDesktop', { gateway: info.gateway, assistUrl: info.assistUrl, ready: Promise.resolve(), onLog: (cb) => ipcRenderer.on('qttps-log', (_e, d) => cb(d)) });
