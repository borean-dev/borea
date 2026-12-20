import { maxSize } from './source.ts';

// Read only the root manifest, never unpack paths or start extension code.
export async function extension(bytes: Uint8Array, inflate: (data: Uint8Array) => Promise<Uint8Array> | Uint8Array) {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.length);
  const u16 = (i: number) => view.getUint16(i, true);
  const u32 = (i: number) => view.getUint32(i, true);
  let end = bytes.length - 22;
  while (end >= 0 && end >= bytes.length - 65557 && u32(end) !== 0x06054b50) end--;
  if (end < 0 || end < bytes.length - 65557 || u16(end + 20) + end + 22 !== bytes.length) throw Error('Invalid MCPB ZIP');
  const decoder = new TextDecoder('utf-8', { fatal: true });
  let pos = u32(end + 16), result: string | undefined;
  for (let n = u16(end + 10); n > 0; n--) {
    if (u32(pos) !== 0x02014b50) throw Error('Invalid ZIP directory');
    const length = u16(pos + 28), next = pos + 46 + length + u16(pos + 30) + u16(pos + 32);
    if (decoder.decode(bytes.subarray(pos + 46, pos + 46 + length)) === 'manifest.json') {
      const header = u32(pos + 42), method = u16(pos + 10), size = u32(pos + 24);
      if (result !== undefined || u32(header) !== 0x04034b50 || (u16(pos + 8) & 1) || ![0,8].includes(method) || size > maxSize) throw Error('Unsupported MCPB manifest');
      const start = header + 30 + u16(header + 26) + u16(header + 28);
      const compressed = bytes.subarray(start, start + u32(pos + 20));
      const data = method === 8 ? await inflate(compressed) : compressed;
      if (data.length !== size) throw Error('Invalid manifest size');
      let crc = -1;
      for (const byte of data) {
        crc ^= byte;
        for (let bit = 0; bit < 8; bit++) crc = (crc >>> 1) ^ ((crc & 1) ? 0xedb88320 : 0);
      }
      if ((~crc >>> 0) !== u32(pos + 16)) throw Error('Invalid manifest checksum');
      result = decoder.decode(data);
    }
    pos = next;
  }
  if (result === undefined) throw Error('No root manifest.json');
  return result;
}
