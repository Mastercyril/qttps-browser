import { build } from 'esbuild';
await build({ entryPoints: ['web/app.js'], bundle: true, format: 'iife', outfile: 'web/public/app.bundle.js', minify: true, target: 'es2022', platform: 'browser' });
console.log('web bundle built');
