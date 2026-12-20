import type { Source } from './rules.ts';

export function parseConfig(text: string) {
  const settings = new Map<string, { line: number; value: string; raw: string }>();
  for (const [i, raw] of text.split(/\r?\n/).entries()) {
    const m = /^\s*([\w.]+)\s*(?:=\s*|\s+)('(?:''|\\.|[^'\\])*'|"[^"]*"|[^#\s]+)/.exec(raw);
    if (m) settings.set(m[1].toLowerCase(), { line: i + 1, value: m[2].replace(/^(['"])(.*)\1$/, '$2').trim().toLowerCase(), raw });
  }
  return settings;
}

export function parseHba(text: string) {
  const rows = [];
  for (const [i, raw] of text.split(/\r?\n/).entries()) {
    const fields: string[] = [];
    // Commas may separate quoted database or user names with intervening blanks.
    for (const m of raw.matchAll(/#|(?:"[^"]*"|[^\s#"])+/g)) {
      if (m[0] === '#') break;
      if (fields.length && (fields.at(-1)!.endsWith(',') || m[0].startsWith(','))) fields[fields.length - 1] += m[0];
      else fields.push(m[0]);
    }
    const type = fields[0]?.toLowerCase();
    if (!['host', 'hostssl', 'hostnossl', 'local', 'hostgssenc', 'hostnogssenc'].includes(type)) continue;
    const address = type === 'local' ? '' : fields[3]?.toLowerCase();
    let index = type === 'local' ? 3 : 4;
    const mask = index === 4 && /^[\da-fA-F.:]+$/.test(fields[4] ?? '') ? fields[index++] : '';
    if (!fields[index]) continue;
    const method = fields[index].toLowerCase();
    const loopback = address === 'localhost' ||
      /^127(?:\.\d+){3}(?:\/(?:[89]|[12]\d|3[0-2]))?$/.test(address) && (!mask || mask.startsWith('255.')) ||
      /^::1(?:\/128)?$/.test(address) && (!mask || /^(?:ffff:){7}ffff$/i.test(mask));
    const wide = address === 'all' || /\/0+$/.test(address) || mask === '0.0.0.0' || /^0*:[0:]*$/.test(mask);
    rows.push({ line: i + 1, type, address, method, loopback, wide, fields, index, mask });
  }
  return rows;
}

export function kind(source: Source) {
  const name = source.path.split(/[\\/]/).pop()!.toLowerCase();
  if (name.endsWith('.sql')) return 'sql';
  if (name.includes('pg_hba')) return 'hba';
  if (name.includes('postgresql')) return 'config';
  if (name.endsWith('.conf')) return /^\s*(?:host\w*|local)\s+/im.test(source.content) ? 'hba' : 'config';
  throw new Error('Expected a .sql or .conf file');
}
