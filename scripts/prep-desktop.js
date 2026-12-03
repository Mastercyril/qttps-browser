// Bundles the engine (gateway + client + noble libs) and the UI into desktop/ so electron-builder needs no node_modules.
import { build } from 'esbuild'; import fs from 'node:fs';
await build({ entryPoints: ['desktop/engine.src.mjs'], bundle: true, format: 'esm', outfile: 'desktop/engine.mjs', platform: 'node', target: 'node20', banner: { js: "import{createRequire as __cr}from'module';const require=__cr(import.meta.url);" } });
await build({ entryPoints: ['web/app.js'], bundle: true, format: 'iife', outfile: 'desktop/ui/app.bundle.js', minify: true, platform: 'browser' });
for (const f of ['index.html', 'style.css']) fs.copyFileSync('web/public/' + f, 'desktop/ui/' + f);
fs.writeFileSync('desktop/ui/index.html', fs.readFileSync('desktop/ui/index.html', 'utf8').replace('<script src="app.bundle.js"></script>', '<script>window.qttpsDesktop.ready.then(()=>{const s=document.createElement("script");s.src="app.bundle.js";document.body.appendChild(s)})</script>'));
console.log('desktop prepped');
