// Zero-dependency static file server for local play: `npm start` (or `node tools/serve.mjs 8080`).
// ES modules must be served over HTTP with a JavaScript MIME type, so opening index.html from disk won't work.
// Also importable: `startServer({ port: 0 })` resolves to { server, url } (used by the e2e playtest).
import { createServer } from 'node:http';
import { readFile, stat } from 'node:fs/promises';
import { extname, join, normalize, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(fileURLToPath(new URL('..', import.meta.url)));

const types = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.gif': 'image/gif',
  '.ico': 'image/x-icon',
  '.md': 'text/markdown; charset=utf-8',
};

export function startServer({ port = 8080, host = '127.0.0.1' } = {}) {
  let allowedHosts = new Set();
  const server = createServer(async (req, res) => {
    try {
      // Only answer requests addressed to this server by name, which blocks DNS-rebinding pages
      // from reading files through it.
      if (!allowedHosts.has(String(req.headers.host ?? '').toLowerCase())) {
        res.writeHead(421, { 'Content-Type': 'text/plain' }).end('Misdirected request');
        return;
      }
      const urlPath = decodeURIComponent(new URL(req.url, 'http://localhost').pathname);
      let file = normalize(join(root, urlPath));
      if (file !== root && !file.startsWith(root + sep)) {
        res.writeHead(403).end('Forbidden');
        return;
      }
      // Never serve dotfiles or dot-directories (.git, .github, .env, ...)
      if (file.slice(root.length).split(sep).some((part) => part.startsWith('.'))) {
        res.writeHead(404, { 'Content-Type': 'text/plain' }).end('Not found');
        return;
      }
      if ((await stat(file).catch(() => null))?.isDirectory()) file = join(file, 'index.html');
      const body = await readFile(file);
      res.writeHead(200, {
        'Content-Type': types[extname(file).toLowerCase()] || 'application/octet-stream',
        'Cache-Control': 'no-store',
      });
      res.end(body);
    } catch {
      res.writeHead(404, { 'Content-Type': 'text/plain' }).end('Not found');
    }
  });
  return new Promise((resolveStart, reject) => {
    server.once('error', reject);
    server.listen(port, host, () => {
      const p = server.address().port;
      allowedHosts = new Set([`${host}:${p}`, `localhost:${p}`, `127.0.0.1:${p}`]);
      resolveStart({ server, url: `http://${host}:${p}/` });
    });
  });
}

// Run as a CLI when executed directly.
if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const port = Number(process.argv[2] || process.env.PORT || 8080);
  const { url } = await startServer({ port });
  console.log(`IR Simulator Dojo running at ${url.replace('127.0.0.1', 'localhost')}`);
}
