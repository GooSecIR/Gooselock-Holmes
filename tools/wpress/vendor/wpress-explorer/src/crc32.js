const table = new Uint32Array(256);

for (let i = 0; i < 256; i += 1) {
  let c = i;
  for (let j = 0; j < 8; j += 1) {
    c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
  }
  table[i] = c >>> 0;
}

export function crc32(buffer, seed = 0) {
  let crc = (seed ^ -1) >>> 0;
  for (const byte of buffer) {
    crc = table[(crc ^ byte) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ -1) >>> 0;
}

export function crc32Hex(buffer, seed = 0) {
  return crc32(buffer, seed).toString(16).padStart(8, '0');
}
