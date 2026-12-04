// SPDX-License-Identifier: Apache-2.0
// Placeholder icon generation, dependency-free (node:zlib only). Not final branding.
import { deflateSync } from 'node:zlib';

const BG = [0x14, 0x30, 0x4f];
const FG = [0xff, 0xff, 0xff];

const crcTable = Array.from({ length: 256 }, (_, n) => { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; return c >>> 0; });
const crc32 = (buf) => { let c = 0xffffffff; for (const b of buf) c = crcTable[(c ^ b) & 0xff] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; };
const chunk = (type, data) => {
  const len = Buffer.alloc(4); len.writeUInt32BE(data.length);
  const td = Buffer.concat([Buffer.from(type, 'ascii'), data]);
  const crc = Buffer.alloc(4); crc.writeUInt32BE(crc32(td));
  return Buffer.concat([len, td, crc]);
};

/** Solid-colour square with a centred disc. `disc` is the disc radius as a fraction of size (maskable keeps it <= 0.4). */
export function makePng(size, { disc = 0.32, full = true } = {}) {
  const raw = Buffer.alloc(size * (size * 3 + 1));
  const c = size / 2, r2 = (disc * size) ** 2, cr = size * 0.18; // corner radius for non-full icons
  let o = 0;
  for (let y = 0; y < size; y++) {
    raw[o++] = 0;
    for (let x = 0; x < size; x++) {
      const inDisc = (x + 0.5 - c) ** 2 + (y + 0.5 - c) ** 2 <= r2;
      let outside = false;
      if (!full) { const dx = Math.max(cr - x, x - (size - 1 - cr), 0), dy = Math.max(cr - y, y - (size - 1 - cr), 0); outside = dx * dx + dy * dy > cr * cr; }
      const px = outside ? [255, 255, 255] : inDisc ? FG : BG;
      raw[o++] = px[0]; raw[o++] = px[1]; raw[o++] = px[2];
    }
  }
  const ihdr = Buffer.alloc(13); ihdr.writeUInt32BE(size, 0); ihdr.writeUInt32BE(size, 4); ihdr[8] = 8; ihdr[9] = 2;
  return Buffer.concat([Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]), chunk('IHDR', ihdr), chunk('IDAT', deflateSync(raw)), chunk('IEND', Buffer.alloc(0))]);
}

export const ICON_SVG = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512"><rect width="512" height="512" rx="96" fill="#14304f"/><circle cx="256" cy="256" r="164" fill="#fff"/></svg>\n';

/** @returns {Record<string, Buffer|string>} icon files keyed by dist-relative path */
export function generateIcons() {
  return {
    'icons/icon.svg': ICON_SVG,
    'icons/icon-192.png': makePng(192, { full: false }),
    'icons/icon-512.png': makePng(512, { full: false }),
    'icons/icon-maskable-512.png': makePng(512, { disc: 0.3, full: true }),
  };
}
