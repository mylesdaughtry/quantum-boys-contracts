#!/usr/bin/env node
// Serves this folder on http://127.0.0.1:8080 (this machine only), for using the wallet locally.
// Browsers won't load the page's modules from a file:// address, so it needs a server; any static
// host works the same (the page makes no requests of its own besides its files).
//
//   node serve.js [--port 8080]
import { createServer } from 'node:http';
import { readFile, stat } from 'node:fs/promises';
import { extname, join, normalize } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = fileURLToPath(new URL('.', import.meta.url));
const i = process.argv.indexOf('--port');
const PORT = i > 0 ? Number(process.argv[i + 1]) : 8080;
const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.json': 'application/json' };
// Only what the page needs: no tests, no key tool, no package sources or docs.
const ALLOWED = /^\/(index\.html|app\.js|config\.js|style\.css|core\/[a-z]+\.js|vendor\/@noble\/[a-z-]+\/[a-z0-9_.\/-]+\.js)$/;

createServer(async (req, res) => {
  let path;
  try {
    path = decodeURIComponent(new URL(req.url, 'http://x').pathname);
  } catch {
    res.writeHead(400).end('bad request');
    return;
  }
  const want = path === '/' ? '/index.html' : path;
  const file = normalize(join(ROOT, want));
  if (req.method !== 'GET' || !ALLOWED.test(want) || want.includes('..') || !file.startsWith(ROOT)) {
    res.writeHead(404).end('not found');
    return;
  }
  try {
    if (!(await stat(file)).isFile()) throw new Error('not a file');
    res.writeHead(200, {
      'content-type': TYPES[extname(file)] ?? 'application/octet-stream',
      'x-content-type-options': 'nosniff',
      'x-frame-options': 'DENY',
      'referrer-policy': 'no-referrer',
      'cache-control': 'no-store',
    });
    res.end(await readFile(file));
  } catch {
    res.writeHead(404).end('not found');
  }
}).listen(PORT, '127.0.0.1', () => console.log(`Seal Wallet: http://127.0.0.1:${PORT}/`));
