// Minimal APNG (animated PNG) assembler. Zero dependencies.
//
// Every frame is a complete PNG with the same header (same size, bit depth and color type, which
// holds for screenshots of one browser viewport). An APNG is the first frame's header, an acTL
// chunk, then per frame an fcTL chunk and that frame's compressed image data: as IDAT for the
// first frame and as fdAT (sequence-numbered) for the rest. No decoding or re-encoding is needed.
// Spec: https://wiki.mozilla.org/APNG_Specification
import { crc32 } from 'node:zlib';

const SIGNATURE = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

function* chunks(png) {
  if (!png.subarray(0, 8).equals(SIGNATURE)) throw new Error('Not a PNG file');
  let o = 8;
  while (o < png.length) {
    const len = png.readUInt32BE(o);
    const type = png.toString('latin1', o + 4, o + 8);
    yield { type, data: png.subarray(o + 8, o + 8 + len) };
    o += 12 + len;
  }
}

function chunk(type, data) {
  const head = Buffer.alloc(8);
  head.writeUInt32BE(data.length, 0);
  head.write(type, 4, 'latin1');
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(Buffer.concat([head.subarray(4), data])) >>> 0, 0);
  return Buffer.concat([head, data, crc]);
}

const u32 = (...ns) => { const b = Buffer.alloc(4 * ns.length); ns.forEach((n, i) => b.writeUInt32BE(n, 4 * i)); return b; };
const u16 = (...ns) => { const b = Buffer.alloc(2 * ns.length); ns.forEach((n, i) => b.writeUInt16BE(n, 2 * i)); return b; };

/**
 * @param {Buffer[]} frames  PNG files with identical IHDR chunks
 * @param {number[]} delaysMs how long to show each frame
 * @param {{loops?: number}} [o] 0 = loop forever
 */
export function assembleApng(frames, delaysMs, { loops = 0 } = {}) {
  if (!frames.length) throw new Error('No frames');
  const parsed = frames.map((png, i) => {
    let ihdr = null;
    const idat = [];
    for (const c of chunks(png)) {
      if (c.type === 'IHDR') ihdr = c.data;
      else if (c.type === 'IDAT') idat.push(c.data);
      else if (c.type === 'acTL') throw new Error(`Frame ${i} is already animated`);
    }
    if (!ihdr || !idat.length) throw new Error(`Frame ${i} has no image data`);
    return { ihdr, data: Buffer.concat(idat) };
  });
  const { ihdr } = parsed[0];
  // Palette images need their PLTE/tRNS chunks per frame; screenshots are RGB(A), so keep this simple.
  if (ihdr[9] === 3) throw new Error('Palette (color type 3) PNGs are not supported; use RGB or RGBA frames');
  parsed.forEach((f, i) => { if (!f.ihdr.equals(ihdr)) throw new Error(`Frame ${i} differs in size or format from frame 0`); });
  const width = ihdr.readUInt32BE(0);
  const height = ihdr.readUInt32BE(4);

  const out = [SIGNATURE, chunk('IHDR', ihdr), chunk('acTL', u32(parsed.length, loops))];
  let seq = 0;
  parsed.forEach((f, i) => {
    const delay = Math.max(1, Math.min(65535, Math.round(delaysMs[i] ?? 1000)));
    // fcTL: sequence, width, height, x, y, delay_num, delay_den, dispose_op (none), blend_op (source)
    out.push(chunk('fcTL', Buffer.concat([u32(seq++, width, height, 0, 0), u16(delay, 1000), Buffer.from([0, 0])])));
    if (i === 0) out.push(chunk('IDAT', f.data));
    else out.push(chunk('fdAT', Buffer.concat([u32(seq++), f.data])));
  });
  out.push(chunk('IEND', Buffer.alloc(0)));
  return Buffer.concat(out);
}
