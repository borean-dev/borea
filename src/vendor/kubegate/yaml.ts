// Bounded YAML 1.2 subset parser with source line metadata and multi-document support.
// No tags, constructors, implicit dates or external loads. Pure TypeScript, no runtime APIs.

export type Scalar = string | number | boolean | null;
export interface YMap {
  kind: 'map';
  entries: YEntry[];
  line: number;
}
export interface YSeq {
  kind: 'seq';
  items: YNode[];
  line: number;
}
export interface YScalar {
  kind: 'scalar';
  value: Scalar;
  line: number;
}
export type YNode = YMap | YSeq | YScalar;
export interface YEntry {
  key: string;
  line: number;
  value: YNode;
}

interface RawLine {
  raw: string;
  no: number;
}

function stripComment(s: string): string {
  let quote = '';
  let depth = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (quote) {
      if (c === '\\' && quote === '"') i++;
      else if (c === quote) {
        if (c === "'" && s[i + 1] === c) i++;
        else quote = '';
      }
    } else if ((c === '"' || c === "'") && (!i || /[\s,:[{]/.test(s[i - 1]))) quote = c;
    else if (c === '[' || c === '{') depth++;
    else if (c === ']' || c === '}') depth--;
    else if (c === '#' && (!i || /\s/.test(s[i - 1]))) return s.slice(0, i).trimEnd();
  }
  return s.trimEnd();
}

function findColon(s: string): number {
  let quote = '';
  let depth = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (quote) {
      if (c === '\\' && quote === '"') i++;
      else if (c === quote) {
        if (c === "'" && s[i + 1] === c) i++;
        else quote = '';
      }
    } else if ((c === '"' || c === "'") && (!i || /[\s,:[{]/.test(s[i - 1]))) quote = c;
    else if (c === '[' || c === '{') depth++;
    else if (c === ']' || c === '}') depth--;
    else if (!depth && c === ':' && (!s[i + 1] || /\s/.test(s[i + 1]))) return i;
  }
  return -1;
}

function flowIncomplete(s: string): boolean {
  let quote = '';
  let depth = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (quote) {
      if (c === '\\' && quote === '"') i++;
      else if (c === quote) {
        if (c === "'" && s[i + 1] === c) i++;
        else quote = '';
      }
    } else if (c === '"' || c === "'") quote = c;
    else if (c === '[' || c === '{') depth++;
    else if (c === ']' || c === '}') depth--;
  }
  return !!quote || depth > 0;
}

function parseFlow(s: string, no: number): unknown {
  let i = 0;
  function fail(msg: string): never {
    throw new Error(`YAML line ${no}: ${msg}`);
  }
  function space() {
    while (i < s.length && /\s/.test(s[i])) i++;
  }
  function read(depth: number, key = false): unknown {
    if (depth > 80) fail('value nested too deeply');
    space();
    const c = s[i];
    if (c === '"' || c === "'") {
      const start = i;
      i++;
      while (i < s.length) {
        if (s[i] === '\\' && c === '"') i += 2;
        else if (s[i] === c) {
          if (c === "'" && s[i + 1] === c) {
            i += 2;
            continue;
          }
          i++;
          const raw = s.slice(start, i);
          if (c === '"') {
            try {
              return JSON.parse(raw);
            } catch {
              fail('invalid double-quoted string');
            }
          }
          return raw.slice(1, -1).replace(/''/g, "'");
        } else i++;
      }
      fail('unclosed quote');
    }
    if (c === '[' || c === '{') {
      const end = c === '[' ? ']' : '}';
      const out: unknown[] | Record<string, unknown> = c === '[' ? [] : Object.create(null);
      i++;
      space();
      while (s[i] !== end) {
        if (i >= s.length) fail('unclosed flow collection');
        if (Array.isArray(out)) out.push(read(depth + 1));
        else {
          const name = read(depth + 1, true);
          space();
          if (typeof name !== 'string' || s[i] !== ':') fail('expected key: value');
          i++;
          out[name] = read(depth + 1);
        }
        space();
        if (s[i] === end) break;
        if (s[i] !== ',') fail('expected comma');
        i++;
        space();
      }
      i++;
      return out;
    }
    const start = i;
    if (key) {
      while (i < s.length && s[i] !== ':' && s[i] !== ',' && s[i] !== '}' && s[i] !== ']') i++;
    } else {
      while (i < s.length && !',]}'.includes(s[i])) i++;
    }
    const token = s.slice(start, i).trim();
    if (!token) fail('missing value');
    if (token.startsWith('*') || token.startsWith('!')) fail('unsupported alias or tag');
    if (key) return token;
    return scalarFromPlain(token);
  }
  const result = read(0);
  space();
  if (i !== s.length) fail('unexpected trailing text');
  return result;
}

function scalarFromPlain(token: string): Scalar {
  if (/^(null|~)$/i.test(token)) return null;
  if (/^(true|yes|on)$/i.test(token)) return true;
  if (/^(false|no|off)$/i.test(token)) return false;
  if (/^[+-]?(?:\d+\.?\d*|\.\d+)(?:e[+-]?\d+)?$/i.test(token)) {
    const n = Number(token);
    if (Number.isFinite(n)) return n;
  }
  return token;
}

function wrap(value: unknown, line: number): YNode {
  if (value === null || typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean')
    return { kind: 'scalar', value: value as Scalar, line };
  if (Array.isArray(value))
    return { kind: 'seq', items: value.map((item) => wrap(item, line)), line };
  if (typeof value === 'object') {
    const entries: YEntry[] = [];
    for (const key of Object.keys(value as Record<string, unknown>))
      entries.push({ key, line, value: wrap((value as Record<string, unknown>)[key], line) });
    return { kind: 'map', entries, line };
  }
  return { kind: 'scalar', value: String(value), line };
}

function parseDocument(raw: RawLine[], filename: string): YNode | null {
  // Reject tabs in indentation for non-empty lines.
  for (const l of raw) {
    const ind = l.raw.search(/\S/);
    if (ind > 0 && l.raw.slice(0, ind).includes('\t'))
      throw new Error(`${filename}:${l.no}: tab indentation is not supported`);
  }
  let pos = 0;
  function fail(message: string, no?: number): never {
    throw new Error(`${filename}:${no ?? raw[pos]?.no ?? 1}: ${message}`);
  }
  function skip() {
    while (pos < raw.length) {
      const t = raw[pos].raw.trim();
      if (!t || t.startsWith('#')) pos++;
      else break;
    }
  }
  function info(): { indent: number; text: string; no: number } | null {
    for (;;) {
      skip();
      if (pos >= raw.length) return null;
      const text = stripComment(raw[pos].raw.trimEnd());
      if (!text.trim()) {
        pos++;
        continue;
      }
      const indent = raw[pos].raw.search(/\S/);
      return { indent, text: text.trim(), no: raw[pos].no };
    }
  }
  function parseKey(keyText: string, no: number): string {
    const k = keyText.trim();
    if (!k) fail('empty mapping key', no);
    if (k.startsWith('"') || k.startsWith("'")) {
      const v = parseFlow(k, no);
      if (typeof v !== 'string') fail('invalid mapping key', no);
      return v;
    }
    return k;
  }
  function balanced(text: string): boolean {
    return !flowIncomplete(text);
  }
  function parseScalarText(text: string, no: number): YNode {
    const t = text.trim();
    if (!t) return { kind: 'scalar', value: null, line: no };
    if (t.startsWith('{') || t.startsWith('[')) {
      let v: unknown;
      try {
        v = parseFlow(t, no);
      } catch (err) {
        throw new Error(err instanceof Error ? err.message : `${filename}:${no}: invalid flow value`);
      }
      return wrap(v, no);
    }
    if (t.startsWith('"')) {
      const v = parseFlow(t, no);
      return { kind: 'scalar', value: v as Scalar, line: no };
    }
    if (t.startsWith("'")) {
      const v = parseFlow(t, no);
      return { kind: 'scalar', value: v as Scalar, line: no };
    }
    return { kind: 'scalar', value: scalarFromPlain(t), line: no };
  }
  function parseBlockScalar(header: string, parentIndent: number, no: number): YNode {
    const style = header[0];
    const chomp = header.includes('-') ? '-' : header.includes('+') ? '+' : '';
    const digit = /([1-9])/.exec(header)?.[1];
    let contentIndent = digit ? parentIndent + Number(digit) : -1;
    const collected: string[] = [];
    while (pos < raw.length) {
      const r = raw[pos].raw;
      const ind = r.search(/\S/);
      if (ind === -1) {
        collected.push('');
        pos++;
        continue;
      }
      if (ind <= parentIndent) break;
      if (contentIndent === -1) contentIndent = ind;
      if (ind < contentIndent) break;
      collected.push(r.slice(contentIndent));
      pos++;
    }
    let trailing = 0;
    while (collected.length && collected[collected.length - 1] === '') {
      collected.pop();
      trailing++;
    }
    let text = collected.join('\n');
    if (style === '>') {
      text = text.replace(/\n(?=[^\s\n])/g, ' ');
    }
    if (chomp === '+') text += '\n'.repeat(trailing + 1);
    else if (chomp === '') text += collected.length ? '\n' : '';
    return { kind: 'scalar', value: text, line: no };
  }
  function parseValue(rest: string, parentIndent: number, no: number): YNode {
    const t = rest.trim();
    if (!t) {
      const cur = info();
      if (!cur) return { kind: 'scalar', value: null, line: no };
      if (cur.indent > parentIndent || (cur.indent === parentIndent && /^-(?:\s|$)/.test(cur.text)))
        return parseBlockAt(cur.indent);
      return { kind: 'scalar', value: null, line: no };
    }
    if (/^[|>][+-]?[1-9]?$/.test(t) || /^[|>][1-9]?[+-]?$/.test(t)) return parseBlockScalar(t, parentIndent, no);
    let text = t;
    while (!balanced(text)) {
      if (pos >= raw.length) fail('unterminated flow value', no);
      const next = stripComment(raw[pos].raw.trim());
      pos++;
      text += ' ' + next;
    }
    return parseScalarText(text, no);
  }
  function parseMapEntries(indent: number, first?: { text: string; no: number }): YMap {
    const entries: YEntry[] = [];
    let startLine = first?.no;
    let pending = first;
    for (;;) {
      let text: string;
      let no: number;
      let already = false;
      if (pending) {
        text = pending.text;
        no = pending.no;
        pending = undefined;
        already = true;
      } else {
        const cur = info();
        if (!cur) break;
        if (cur.indent < indent) break;
        if (cur.indent > indent) fail('unexpected indentation', cur.no);
        if (/^-(?:\s|$)/.test(cur.text)) break;
        text = cur.text;
        no = cur.no;
      }
      if (startLine === undefined) startLine = no;
      const colon = findColon(text);
      if (colon < 0) fail('expected mapping entry', no);
      const key = parseKey(text.slice(0, colon), no);
      const rest = text.slice(colon + 1).trim();
      if (!already) pos++;
      const value = parseValue(rest, indent, no);
      entries.push({ key, line: no, value });
    }
    return { kind: 'map', entries, line: startLine ?? raw[pos]?.no ?? 1 };
  }
  function parseSeq(indent: number): YSeq {
    const items: YNode[] = [];
    const start = info();
    const startLine = start?.no ?? 1;
    for (;;) {
      const cur = info();
      if (!cur) break;
      if (cur.indent < indent) break;
      if (cur.indent > indent) fail('unexpected indentation', cur.no);
      if (!/^-(?:\s|$)/.test(cur.text)) break;
      const no = cur.no;
      const afterDash = cur.text.slice(1);
      const spaces = afterDash.length - afterDash.trimStart().length;
      const content = afterDash.trimStart().trimEnd();
      const contentIndent = indent + 1 + spaces;
      pos++;
      if (!content) {
        const nxt = info();
        if (nxt && nxt.indent > indent) items.push(parseBlockAt(nxt.indent));
        else items.push({ kind: 'scalar', value: null, line: no });
      } else if (!/^[\[{]/.test(content) && findColon(content) >= 0) {
        items.push(parseMapEntries(contentIndent, { text: content, no }));
      } else {
        items.push(parseValue(content, indent, no));
      }
    }
    return { kind: 'seq', items, line: startLine };
  }
  function parseBlockAt(indent: number): YNode {
    const cur = info();
    if (!cur) return { kind: 'scalar', value: null, line: 1 };
    if (cur.indent > indent) fail('unexpected indentation', cur.no);
    if (/^-(?:\s|$)/.test(cur.text)) return parseSeq(cur.indent);
    if (findColon(cur.text) >= 0) return parseMapEntries(cur.indent);
    pos++;
    return parseScalarText(cur.text, cur.no);
  }
  const first = info();
  if (!first) return null;
  const node = parseBlockAt(first.indent);
  const extra = info();
  if (extra) fail('unexpected trailing content', extra.no);
  return node;
}

export function parseYamlDocuments(input: string, filename = 'manifest.yaml'): YNode[] {
  const clean = input.replace(/^\uFEFF/, '').replace(/\r\n?/g, '\n');
  if (!clean.trim()) return [];
  // A document that is pure JSON is valid YAML too.
  const trimmed = clean.trim();
  if (trimmed.startsWith('{')) {
    try {
      const parsed = JSON.parse(trimmed);
      return [wrap(parsed, 1)];
    } catch {
      // fall through to the YAML parser for flow-style YAML with multiple lines
    }
  }
  const rawLines = clean.split('\n').map((line, idx) => ({ raw: line, no: idx + 1 }));
  const docs: YNode[] = [];
  let segment: RawLine[] = [];
  function flush() {
    if (segment.some((l) => l.raw.trim() && !l.raw.trim().startsWith('#'))) {
      const node = parseDocument(segment, filename);
      if (node) docs.push(node);
    }
    segment = [];
  }
  for (const line of rawLines) {
    const t = line.raw.trim();
    if (/^---(?:\s+#.*)?$/.test(t) || /^---\s*$/.test(t)) {
      flush();
      continue;
    }
    if (/^\.\.\.(?:\s+#.*)?$/.test(t)) {
      flush();
      continue;
    }
    segment.push(line);
  }
  flush();
  return docs;
}

export function toJS(node: YNode): unknown {
  if (node.kind === 'scalar') return node.value;
  if (node.kind === 'seq') return node.items.map(toJS);
  const out: Record<string, unknown> = {};
  for (const entry of node.entries) out[entry.key] = toJS(entry.value);
  return out;
}

export function mapGet(node: YNode | undefined, key: string): YNode | undefined {
  if (!node || node.kind !== 'map') return undefined;
  for (let i = node.entries.length - 1; i >= 0; i--) {
    if (node.entries[i].key === key) return node.entries[i].value;
  }
  return undefined;
}

export function mapEntry(node: YNode | undefined, key: string): YEntry | undefined {
  if (!node || node.kind !== 'map') return undefined;
  for (let i = node.entries.length - 1; i >= 0; i--) {
    if (node.entries[i].key === key) return node.entries[i];
  }
  return undefined;
}

export function seqItems(node: YNode | undefined): YNode[] {
  return node && node.kind === 'seq' ? node.items : [];
}

export function scalar(node: YNode | undefined): Scalar | undefined {
  return node && node.kind === 'scalar' ? node.value : undefined;
}

export function asString(node: YNode | undefined): string | undefined {
  const v = scalar(node);
  if (v === null || v === undefined) return undefined;
  if (typeof v === 'string') return v;
  if (typeof v === 'number' || typeof v === 'boolean') return String(v);
  return undefined;
}

export function asNumber(node: YNode | undefined): number | undefined {
  const v = scalar(node);
  if (typeof v === 'number' && Number.isFinite(v)) return v;
  if (typeof v === 'string' && /^[+-]?(?:\d+\.?\d*|\.\d+)$/.test(v.trim())) {
    const n = Number(v);
    if (Number.isFinite(n)) return n;
  }
  return undefined;
}

export function pathGet(node: YNode | undefined, ...keys: string[]): YNode | undefined {
  let current = node;
  for (const key of keys) current = mapGet(current, key);
  return current;
}
