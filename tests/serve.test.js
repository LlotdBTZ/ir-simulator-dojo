import { test } from 'node:test';
import assert from 'node:assert/strict';
import { request } from 'node:http';
import { startServer } from '../tools/serve.mjs';

/** GET a path with an explicit Host header (fetch can't set Host). */
function get(port, path, host) {
  return new Promise((resolve, reject) => {
    const req = request({ host: '127.0.0.1', port, path, headers: { host } }, (res) => {
      res.resume();
      res.on('end', () => resolve(res.statusCode));
    });
    req.on('error', reject);
    req.end();
  });
}

test('dev server: serves the app to its own host names only, never dotfiles or paths outside the repo', async () => {
  const { server } = await startServer({ port: 0 });
  const { port } = server.address();
  try {
    assert.equal(await get(port, '/index.html', `127.0.0.1:${port}`), 200);
    assert.equal(await get(port, '/', `localhost:${port}`), 200);
    assert.equal(await get(port, '/index.html', `evil.example:${port}`), 421, 'DNS-rebinding host is refused');
    assert.equal(await get(port, '/.git/config', `127.0.0.1:${port}`), 404);
    assert.equal(await get(port, '/.github/workflows/ci-pages.yml', `127.0.0.1:${port}`), 404);
    // Traversal is never served (403 or 404 depending on how the platform resolves the path)
    for (const path of ['/%2e%2e/%2e%2e/etc/passwd', '/..%5c..%5c..%5cWindows%5cwin.ini', '/..%2f..%2fpackage.json']) {
      assert.ok([403, 404].includes(await get(port, path, `127.0.0.1:${port}`)), path);
    }
  } finally {
    server.close();
  }
});
