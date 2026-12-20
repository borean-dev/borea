export const maxSize = 2 * 1024 * 1024;
export const child = (path: string, key: string | number) => `${path}/${String(key).replaceAll('~', '~0').replaceAll('/', '~1')}`;
export const object = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);
export interface Span {
  start: number; end: number; line: number; column: number; endLine: number; endColumn: number;
}

// Index the original JSON tokens instead of reserializing. Offsets are UTF-16,
// matching JS slicing and SARIF's default column kind, even for escaped text.
export function source(text: string) {
  if (text.length > maxSize) throw Error('Manifest exceeds 2 MiB');
  let value: unknown;
  try { value = JSON.parse(text); } catch { throw Error('Invalid JSON'); }
  const tokens = /"(?:[^"\\]|\\.)*"|[\[\]{}]|[^\s,:[\]{}"]+/gy;
  const values = new Map<string, number>(), keys = new Map<string, number>();
  const lines = [0];
  for (const line of text.matchAll(/\r\n?|\n/g)) lines.push(line.index + line[0].length);
  function next() {
    while (/[\s,:]/.test(text[tokens.lastIndex])) tokens.lastIndex++;
    return tokens.exec(text)!;
  }
  function index(path: string, depth: number) {
    if (depth > 64 || values.size >= 100000 || path.length > 8192) throw Error('Manifest too complex');
    const t = next();
    values.set(path, t.index);
    if (t[0] === '{') {
      for (;;) {
        const key = next();
        if (key[0] === '}') break;
        const p = child(path, JSON.parse(key[0]));
        if (keys.has(p)) throw Error('Ambiguous duplicate JSON key');
        keys.set(p, key.index);
        index(p, depth + 1);
      }
    } else if (t[0] === '[') {
      let i = 0;
      for (;;) {
        const item = next();
        if (item[0] === ']') break;
        tokens.lastIndex = item.index;
        index(child(path, i++), depth + 1);
      }
    }
  }
  index('', 0);
  function position(offset: number) {
    let lo = 0, hi = lines.length;
    while (lo + 1 < hi) {
      const mid = (lo + hi) >> 1;
      if (lines[mid] <= offset) lo = mid; else hi = mid;
    }
    return [lo + 1, offset - lines[lo] + 1];
  }
  // Reuse the decoded-to-source cursor for successive matches in one token.
  let token = -1, cursor = 0, decoded = 0;
  function offset(base: number, n: number) {
    if (token !== base || n < decoded) { token = base; cursor = base + 1; decoded = 0; }
    while (decoded < n) {
      cursor += text[cursor] === '\\' ? (text[cursor + 1] === 'u' ? 6 : 2) : 1;
      decoded++;
    }
    return cursor;
  }
  function span(path: string, key = false, range?: [number, number]) {
    const base = (key ? keys : values).get(path) ?? values.get('')!;
    let start = base, end = base + 1;
    if (range) {
      start = offset(base, range[0]);
      end = offset(base, range[1]);
    } else if (text[base] !== '{' && text[base] !== '[') {
      tokens.lastIndex = base;
      end = base + tokens.exec(text)![0].length;
      if (text[base] === '"' && end > base + 2) { start++; end--; }
    }
    const [line, column] = position(start), [endLine, endColumn] = position(end);
    return { start, end, line, column, endLine, endColumn };
  }
  return { value, span };
}
