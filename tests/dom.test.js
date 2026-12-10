import { test } from 'node:test';
import assert from 'node:assert/strict';
import { safeUrl } from '../src/ui/dom.js';

test('safeUrl allows in-app routes, relative paths and https/blob/data:image URLs', () => {
  for (const ok of ['#/identity/users/1', 'assets/favicon.svg', '/x', 'https://github.com/x#readme', 'blob:https://a/b', 'data:image/png;base64,AA==']) {
    assert.equal(safeUrl(ok), ok);
  }
});

test('safeUrl refuses script and document URLs, including whitespace-obfuscated ones', () => {
  for (const bad of ['javascript:alert(1)', 'JaVaScRiPt:alert(1)', ' javascript:alert(1)', 'java\nscript:alert(1)', 'java\tscript:x', '\u0001javascript:x', 'data:text/html,<b>x</b>', 'vbscript:x', 'http://plain.example/']) {
    assert.throws(() => safeUrl(bad), /unsafe URL/, JSON.stringify(bad));
  }
});
