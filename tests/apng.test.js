import { test } from 'node:test';
import assert from 'node:assert/strict';
import { deflateSync, crc32 } from 'node:zlib';
import { assembleApng } from '../tools/demo/apng.mjs';

/** A tiny valid RGB PNG of one solid color. */
function png(w, h, [r, g, b]) {
  const chunk = (type, data) => {
    const len = Buffer.alloc(4); len.writeUInt32BE(data.length);
    const td = Buffer.concat([Buffer.from(type, 'latin1'), data]);
    const crc = Buffer.alloc(4); crc.writeUInt32BE(crc32(td) >>> 0);
    return Buffer.concat([len, td, crc]);
  };
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(w, 0); ihdr.writeUInt32BE(h, 4); ihdr[8] = 8; ihdr[9] = 2; // 8-bit RGB
  const row = Buffer.concat([Buffer.from([0]), Buffer.from(Array.from({ length: w }, () => [r, g, b]).flat())]);
  const raw = Buffer.concat(Array.from({ length: h }, () => row));
  return Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), chunk('IHDR', ihdr), chunk('IDAT', deflateSync(raw)), chunk('IEND', Buffer.alloc(0))]);
}

function chunksOf(buf) {
  const out = [];
  for (let o = 8; o < buf.length;) {
    const len = buf.readUInt32BE(o);
    const type = buf.toString('latin1', o + 4, o + 8);
    const data = buf.subarray(o + 8, o + 8 + len);
    const crcOk = (crc32(buf.subarray(o + 4, o + 8 + len)) >>> 0) === buf.readUInt32BE(o + 8 + len);
    out.push({ type, data, crcOk });
    o += 12 + len;
  }
  return out;
}

test('assembles frames into a valid APNG: chunk order, sequence numbers, delays and CRCs', () => {
  const out = assembleApng([png(4, 3, [255, 0, 0]), png(4, 3, [0, 255, 0]), png(4, 3, [0, 0, 255])], [500, 1000, 2500]);
  const cs = chunksOf(out);
  assert.deepEqual(cs.map((c) => c.type), ['IHDR', 'acTL', 'fcTL', 'IDAT', 'fcTL', 'fdAT', 'fcTL', 'fdAT', 'IEND']);
  assert.ok(cs.every((c) => c.crcOk), 'every chunk CRC is valid');
  assert.deepEqual([cs[1].data.readUInt32BE(0), cs[1].data.readUInt32BE(4)], [3, 0]); // 3 frames, loop forever
  const seqs = cs.filter((c) => c.type === 'fcTL' || c.type === 'fdAT').map((c) => c.data.readUInt32BE(0));
  assert.deepEqual(seqs, [0, 1, 2, 3, 4]);
  const fctl = cs.filter((c) => c.type === 'fcTL');
  assert.deepEqual(fctl.map((c) => [c.data.readUInt32BE(4), c.data.readUInt32BE(8)]), [[4, 3], [4, 3], [4, 3]]);
  assert.deepEqual(fctl.map((c) => c.data.readUInt16BE(20) / c.data.readUInt16BE(22)), [0.5, 1, 2.5]);
});

test('rejects frames of different sizes and non-PNG input', () => {
  assert.throws(() => assembleApng([png(4, 3, [0, 0, 0]), png(5, 3, [0, 0, 0])], [100, 100]), /differs/);
  assert.throws(() => assembleApng([Buffer.from('not a png')], [100]), /Not a PNG/);
  assert.throws(() => assembleApng([], []), /No frames/);
});

test('rejects palette PNGs instead of writing an invalid file', () => {
  const p = png(2, 2, [0, 0, 0]);
  p[8 + 8 + 9] = 3; // IHDR color type → palette (CRC is not checked by the assembler)
  assert.throws(() => assembleApng([p], [100]), /Palette/);
});
