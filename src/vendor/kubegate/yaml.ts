// Bounded YAML 1.2 subset parser with source line metadata and multi-document support.
// No tags, constructors, implicit dates or external loads. Pure TypeScript, no runtime APIs.

import { YamlExpansionBudget, YamlReferences, yamlAnchor, yamlReferenceEnd, type ChargeYamlExpansion } from '../yaml-references.ts';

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
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (quote) {
      if (c === '\\' && quote === '"') i++;
      else if (c === quote) {
        if (c === "'" && s[i + 1] === c) i++;
        else quote = '';
      }
    } else if ((c === '"' || c === "'") && (!i || /[\s,:[{]/.test(s[i - 1]))) quote = c;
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

function scanFlowLine(s: string, state?: { quote: string; depth: number }) {
  let quote = state?.quote ?? '', depth = state?.depth ?? 0;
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
  }
  if (!quote && depth <= 0) return;
  if (!state) return { quote, depth };
  state.quote = quote;
  state.depth = depth;
  return state;
}

function flowError(line: number, message: string): never {
  throw new Error(`YAML line ${line}: ${message}`);
}

function parseFlow(s: string, line: number, refs: YamlReferences<YNode>): YNode {
  let i = 0;
  function advance() {
    if (s[i++] === '\n') line++;
  }
  function space() {
    while (i < s.length && /\s/.test(s[i])) advance();
  }
  function atom(key: boolean): Scalar {
    const start = i, at = line, c = s[i];
    if (c === '"' || c === "'") {
      for (i++; i < s.length;) {
        if (s[i] === '\\' && c === '"') {
          i++;
          advance();
        } else if (s[i] === c) {
          if (c === "'" && s[i + 1] === c) {
            i += 2;
            continue;
          }
          const raw = s.slice(start, ++i).replaceAll('\n', ' ');
          if (c === "'") return raw.slice(1, -1).replaceAll("''", "'");
          try {
            return JSON.parse(raw);
          } catch {
            flowError(at, 'invalid double-quoted string');
          }
        } else advance();
      }
      flowError(at, 'unclosed quote');
    }
    while (i < s.length && !',]}'.includes(s[i]) && !(key && s[i] === ':')) advance();
    const token = s.slice(start, i).trim().replaceAll('\n', ' ');
    if (!token) flowError(at, 'missing value');
    if (/^[&*!]/.test(token) || key && token === '<<') flowError(at, 'unsupported tag, merge or mapping key');
    return key ? token : scalarFromPlain(token);
  }
  function read(depth: number): YNode {
    space();
    const at = line, c = s[i];
    if (depth > 80) flowError(at, 'value nested too deeply');
    if (c === '&' || c === '*') {
      const end = yamlReferenceEnd(s, i, at, flowError), name = s.slice(i + 1, end);
      i = end;
      if (c === '*') return refs.alias(name, at);
      if (s[i] === '{' || s[i] === '[') flowError(at, 'expected whitespace after YAML anchor');
      return refs.anchor(name, at, () => {
        space();
        if (!s[i] || ',]}'.includes(s[i])) return { kind: 'scalar', line: at, value: null };
        if (s[i] === '*' || s[i] === '&') flowError(line, 'invalid YAML anchor value');
        return read(depth);
      });
    }
    if (c !== '[' && c !== '{') return { kind: 'scalar', line: at, value: atom(false) };
    const end = c === '[' ? ']' : '}';
    const out: YSeq | YMap = c === '[' ? { kind: 'seq', line: at, items: [] } : { kind: 'map', line: at, entries: [] };
    i++;
    space();
    while (s[i] !== end) {
      if (i >= s.length) flowError(line, 'unclosed flow collection');
      if (out.kind === 'seq') out.items.push(read(depth + 1));
      else {
        const keyLine = line, name = atom(true);
        space();
        if (typeof name !== 'string' || s[i] !== ':') flowError(line, 'expected key: value');
        i++;
        out.entries.push({ key: name, line: keyLine, value: read(depth + 1) });
      }
      space();
      if (s[i] === end) break;
      if (s[i] !== ',') flowError(line, 'expected comma');
      i++;
      space();
    }
    i++;
    return out;
  }
  const result = read(0);
  space();
  if (i !== s.length) flowError(line, 'unexpected trailing text');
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

function copyAlias(node: YNode, line: number, charge: ChargeYamlExpansion, depth: number): YNode {
  charge(node.kind === 'scalar' && typeof node.value === 'string' ? node.value.length : 0, depth);
  if (node.kind === 'scalar') return { kind: 'scalar', line, value: node.value };
  if (node.kind === 'seq') {
    const items: YNode[] = [];
    for (const item of node.items) items.push(copyAlias(item, line, charge, depth + 1));
    return { kind: 'seq', line, items };
  }
  const entries: YEntry[] = [];
  for (const { key, value } of node.entries) {
    charge(key.length, depth);
    entries.push({ key, line, value: copyAlias(value, line, charge, depth + 1) });
  }
  return { kind: 'map', line, entries };
}

function parseDocument(raw: RawLine[], filename: string, budget: YamlExpansionBudget): YNode | null {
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
  const failReference = (line: number, reason: string): never => fail(reason, line);
  const refs = new YamlReferences(failReference, copyAlias, budget);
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
      const node = parseFlow(k, no, refs);
      if (node.kind !== 'scalar' || typeof node.value !== 'string') fail('invalid mapping key', no);
      return node.value;
    }
    if (/^[&*!]/.test(k) || k === '<<') fail('unsupported tag, merge or mapping key', no);
    return k;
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
  function parseValue(t: string, parentIndent: number, no: number, depth: number, indentless = true): YNode {
    const anchor = yamlAnchor(t, no, failReference);
    if (anchor) return refs.anchor(anchor.name, no, () => parseValue(anchor.rest, parentIndent, no, depth, indentless));
    if (!t) {
      const cur = info();
      if (cur && (cur.indent > parentIndent || indentless && cur.indent === parentIndent && /^-(?:\s|$)/.test(cur.text)))
        return parseBlockAt(cur.indent, depth + 1);
      return { kind: 'scalar', value: null, line: no };
    }
    if (t.startsWith('*')) return refs.aliasToken(t, no);
    if (t.startsWith('!')) fail('unsupported YAML tag', no);
    if (/^[|>][+-]?[1-9]?$/.test(t) || /^[|>][1-9]?[+-]?$/.test(t)) return parseBlockScalar(t, parentIndent, no);
    let text = t;
    let state = scanFlowLine(text);
    if (state) {
      const lines = [text];
      do {
        if (pos >= raw.length) fail('unterminated flow value', no);
        const next = stripComment(raw[pos++].raw.trim());
        lines.push(next);
        state = scanFlowLine(next, state);
      } while (state);
      text = lines.join('\n');
    }
    if (/^[{["']/.test(text)) return parseFlow(text, no, refs);
    return { kind: 'scalar', value: scalarFromPlain(text.replaceAll('\n', ' ')), line: no };
  }
  function parseMapEntries(indent: number, depth: number, first?: { text: string; no: number }): YMap {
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
      const value = parseValue(rest, indent, no, depth);
      entries.push({ key, line: no, value });
    }
    return { kind: 'map', entries, line: startLine ?? raw[pos]?.no ?? 1 };
  }
  function parseSeq(indent: number, depth: number): YSeq {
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
      if (content && findColon(content) >= 0) {
        if (depth >= 80) fail('value nested too deeply', no);
        items.push(parseMapEntries(contentIndent, depth + 1, { text: content, no }));
      } else {
        items.push(parseValue(content, indent, no, depth, false));
      }
    }
    return { kind: 'seq', items, line: startLine };
  }
  function parseBlockAt(indent: number, depth: number): YNode {
    const cur = info();
    if (!cur) return { kind: 'scalar', value: null, line: 1 };
    if (depth > 80) fail('value nested too deeply', cur.no);
    if (cur.indent > indent) fail('unexpected indentation', cur.no);
    if (/^-(?:\s|$)/.test(cur.text)) return parseSeq(cur.indent, depth);
    if (findColon(cur.text) >= 0) return parseMapEntries(cur.indent, depth);
    pos++;
    return parseValue(cur.text, cur.indent, cur.no, depth, false);
  }
  const first = info();
  if (!first) return null;
  const node = parseBlockAt(first.indent, 0);
  const extra = info();
  if (extra) fail('unexpected trailing content', extra.no);
  refs.mark(node);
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
  const budget = new YamlExpansionBudget();
  let segment: RawLine[] = [];
  function flush() {
    if (segment.some((l) => l.raw.trim() && !l.raw.trim().startsWith('#'))) {
      const node = parseDocument(segment, filename, budget);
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
