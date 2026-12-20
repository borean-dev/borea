/**
 * Zero-dependency YAML subset parser sufficient for Kubernetes manifests.
 * Supports multi-document streams, block/flow maps and sequences, quoted and
 * plain scalars, comments, and literal/folded block scalars.
 */

export class YamlParseError extends Error {
  line: number;
  constructor(message: string, line = 1) {
    super(`YAML parse error on line ${line}: ${message}`);
    this.name = 'YamlParseError';
    this.line = line;
  }
}

interface RawLine {
  raw: string;
  indent: number;
  lineNo: number;
}

function makeLines(source: string): RawLine[] {
  const text = source.replace(/^\uFEFF/, '').replace(/\r\n?/g, '\n');
  return text.split('\n').map((raw, idx) => {
    const match = raw.match(/^( *)/);
    return { raw, indent: match ? match[1].length : 0, lineNo: idx + 1 };
  });
}

function isIgnorable(line: RawLine): boolean {
  const trimmed = line.raw.trim();
  return trimmed === '' || trimmed.startsWith('#');
}

function stripComment(text: string): string {
  let quote: '"' | "'" | null = null;
  let escaped = false;
  let depth = 0;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quote === '"') {
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === '"') quote = null;
      continue;
    }
    if (quote === "'") {
      if (ch === "'") {
        if (text[i + 1] === "'") i++;
        else quote = null;
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (ch === '[' || ch === '{') depth++;
    else if (ch === ']' || ch === '}') depth = Math.max(0, depth - 1);
    if (ch === '#' && depth === 0 && (i === 0 || /\s/.test(text[i - 1]))) {
      return text.slice(0, i).replace(/\s+$/, '');
    }
  }
  return text.replace(/\s+$/, '');
}

function unquoteDouble(body: string, lineNo: number): string {
  let out = '';
  for (let i = 0; i < body.length; i++) {
    const ch = body[i];
    if (ch !== '\\') {
      out += ch;
      continue;
    }
    i++;
    if (i >= body.length) throw new YamlParseError('unterminated escape sequence', lineNo);
    const esc = body[i];
    switch (esc) {
      case 'n': out += '\n'; break;
      case 'r': out += '\r'; break;
      case 't': out += '\t'; break;
      case '0': out += '\0'; break;
      case 'b': out += '\b'; break;
      case 'f': out += '\f'; break;
      case '"': out += '"'; break;
      case '\\': out += '\\'; break;
      case '/': out += '/'; break;
      case ' ': out += ' '; break;
      case 'u': {
        const hex = body.slice(i + 1, i + 5);
        if (!/^[0-9a-fA-F]{4}$/.test(hex)) throw new YamlParseError('invalid unicode escape', lineNo);
        out += String.fromCharCode(parseInt(hex, 16));
        i += 4;
        break;
      }
      default:
        out += esc;
    }
  }
  return out;
}

function parseScalarToken(token: string, lineNo: number): unknown {
  const value = token.trim();
  if (value === '' || value === '~' || /^null$/i.test(value)) return null;
  if (/^true$/i.test(value)) return true;
  if (/^false$/i.test(value)) return false;
  if (value.startsWith('"')) {
    if (value.length < 2 || !value.endsWith('"')) throw new YamlParseError('unterminated double-quoted scalar', lineNo);
    return unquoteDouble(value.slice(1, -1), lineNo);
  }
  if (value.startsWith("'")) {
    if (value.length < 2 || !value.endsWith("'")) throw new YamlParseError('unterminated single-quoted scalar', lineNo);
    return value.slice(1, -1).replace(/''/g, "'");
  }
  if (/^[-+]?(?:0|[1-9][0-9]*)$/.test(value)) {
    const n = Number(value);
    if (Number.isSafeInteger(n)) return n;
  }
  if (/^[-+]?(?:(?:[0-9]+\.[0-9]*)|(?:\.[0-9]+))(?:[eE][-+]?[0-9]+)?$/.test(value)) {
    const n = Number(value);
    if (Number.isFinite(n)) return n;
  }
  if (/^[-+]?[0-9]+[eE][-+]?[0-9]+$/.test(value)) {
    const n = Number(value);
    if (Number.isFinite(n)) return n;
  }
  return value;
}

class FlowParser {
  private i = 0;
  private readonly text: string;
  private readonly lineNo: number;
  constructor(text: string, lineNo: number) {
    this.text = text;
    this.lineNo = lineNo;
  }

  private skipWs(): void {
    while (this.i < this.text.length && /\s/.test(this.text[this.i])) this.i++;
  }

  private parseQuoted(): string {
    const quote = this.text[this.i];
    const start = this.i;
    this.i++;
    if (quote === "'") {
      let out = '';
      while (this.i < this.text.length) {
        const ch = this.text[this.i++];
        if (ch === "'") {
          if (this.text[this.i] === "'") {
            out += "'";
            this.i++;
          } else {
            return out;
          }
        } else {
          out += ch;
        }
      }
      throw new YamlParseError('unterminated single-quoted scalar', this.lineNo);
    }
    let escaped = false;
    while (this.i < this.text.length) {
      const ch = this.text[this.i++];
      if (escaped) {
        escaped = false;
      } else if (ch === '\\') {
        escaped = true;
      } else if (ch === '"') {
        return unquoteDouble(this.text.slice(start + 1, this.i - 1), this.lineNo);
      }
    }
    throw new YamlParseError('unterminated double-quoted scalar', this.lineNo);
  }

  private parsePlain(stopAtColon: boolean): unknown {
    const start = this.i;
    while (this.i < this.text.length) {
      const ch = this.text[this.i];
      if (ch === ',' || ch === ']' || ch === '}') break;
      if (stopAtColon && ch === ':') break;
      this.i++;
    }
    return parseScalarToken(this.text.slice(start, this.i), this.lineNo);
  }

  parseValue(): unknown {
    this.skipWs();
    if (this.i >= this.text.length) return null;
    const ch = this.text[this.i];
    if (ch === '{') return this.parseMap();
    if (ch === '[') return this.parseSeq();
    if (ch === '"' || ch === "'") return this.parseQuoted();
    return this.parsePlain(false);
  }

  private parseMap(): Record<string, unknown> {
    this.i++;
    const obj: Record<string, unknown> = {};
    this.skipWs();
    if (this.text[this.i] === '}') {
      this.i++;
      return obj;
    }
    while (this.i < this.text.length) {
      this.skipWs();
      if (this.text[this.i] === '}') {
        this.i++;
        return obj;
      }
      let key: string;
      if (this.text[this.i] === '"' || this.text[this.i] === "'") {
        key = this.parseQuoted();
      } else {
        const start = this.i;
        while (this.i < this.text.length && this.text[this.i] !== ':' && this.text[this.i] !== '}' && this.text[this.i] !== ',') {
          this.i++;
        }
        key = this.text.slice(start, this.i).trim();
      }
      this.skipWs();
      if (this.text[this.i] !== ':') throw new YamlParseError('expected ":" in flow mapping', this.lineNo);
      this.i++;
      this.skipWs();
      let value: unknown = null;
      if (this.text[this.i] !== ',' && this.text[this.i] !== '}') value = this.parseValue();
      obj[key] = value;
      this.skipWs();
      if (this.text[this.i] === ',') {
        this.i++;
        continue;
      }
      if (this.text[this.i] === '}') {
        this.i++;
        return obj;
      }
      if (this.i >= this.text.length) throw new YamlParseError('unterminated flow mapping', this.lineNo);
      throw new YamlParseError('expected "," or "}" in flow mapping', this.lineNo);
    }
    throw new YamlParseError('unterminated flow mapping', this.lineNo);
  }

  private parseSeq(): unknown[] {
    this.i++;
    const arr: unknown[] = [];
    this.skipWs();
    if (this.text[this.i] === ']') {
      this.i++;
      return arr;
    }
    while (this.i < this.text.length) {
      this.skipWs();
      if (this.text[this.i] === ']') {
        this.i++;
        return arr;
      }
      arr.push(this.parseValue());
      this.skipWs();
      if (this.text[this.i] === ',') {
        this.i++;
        continue;
      }
      if (this.text[this.i] === ']') {
        this.i++;
        return arr;
      }
      if (this.i >= this.text.length) throw new YamlParseError('unterminated flow sequence', this.lineNo);
      throw new YamlParseError('expected "," or "]" in flow sequence', this.lineNo);
    }
    throw new YamlParseError('unterminated flow sequence', this.lineNo);
  }

  finish(): unknown {
    const value = this.parseValue();
    this.skipWs();
    if (this.i < this.text.length) throw new YamlParseError(`unexpected trailing content: ${this.text.slice(this.i)}`, this.lineNo);
    return value;
  }
}

function parseInlineValue(text: string, lineNo: number): unknown {
  const trimmed = text.trim();
  if (trimmed === '') return null;
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    return new FlowParser(trimmed, lineNo).finish();
  }
  if (trimmed.startsWith('"') || trimmed.startsWith("'")) {
    // Parse a quoted scalar; reject trailing junk other than whitespace.
    const parser = new FlowParser(trimmed, lineNo);
    const value = parser.finish();
    return value;
  }
  return parseScalarToken(trimmed, lineNo);
}

function findMappingColon(text: string): number {
  let quote: '"' | "'" | null = null;
  let escaped = false;
  let depth = 0;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quote === '"') {
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === '"') quote = null;
      continue;
    }
    if (quote === "'") {
      if (ch === "'") {
        if (text[i + 1] === "'") i++;
        else quote = null;
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (ch === '[' || ch === '{') depth++;
    else if (ch === ']' || ch === '}') depth = Math.max(0, depth - 1);
    else if (ch === ':' && depth === 0) {
      const next = text[i + 1];
      if (next === undefined || next === ' ' || next === '\t') return i;
    }
  }
  return -1;
}

function keyText(rawKey: string, lineNo: number): string {
  const key = rawKey.trim();
  if (key.startsWith('"') || key.startsWith("'")) {
    const parsed = parseInlineValue(key, lineNo);
    return String(parsed);
  }
  return key;
}

function countIndent(raw: string): number {
  const m = raw.match(/^( *)/);
  return m ? m[1].length : 0;
}

class BlockParser {
  private i = 0;
  private readonly lines: RawLine[];
  constructor(lines: RawLine[]) {
    this.lines = lines;
  }

  private nextMeaningful(from: number): number {
    let i = from;
    while (i < this.lines.length && isIgnorable(this.lines[i])) i++;
    return i;
  }

  private currentLine(): RawLine | null {
    const j = this.nextMeaningful(this.i);
    if (j >= this.lines.length) return null;
    return this.lines[j];
  }

  private isSequenceLine(line: RawLine): boolean {
    return /^-($| )/.test(line.raw.slice(line.indent));
  }

  private parseBlockScalar(header: string, parentIndent: number, parentLine: number): string {
    const m = header.match(/^([|>])([+-]?)(\d*)$/);
    if (!m) throw new YamlParseError(`invalid block scalar header: ${header}`, parentLine);
    const style = m[1];
    const chomp = m[2];
    const explicitIndent = m[3] ? Number(m[3]) : 0;
    const startIdx = this.i;
    let j = startIdx;
    const collected: RawLine[] = [];
    while (j < this.lines.length) {
      const line = this.lines[j];
      if (line.raw.trim() === '') {
        collected.push(line);
        j++;
        continue;
      }
      const ind = countIndent(line.raw);
      if (ind <= parentIndent) break;
      collected.push(line);
      j++;
    }
    let trailingBlank = 0;
    while (collected.length > 0 && collected[collected.length - 1].raw.trim() === '') {
      collected.pop();
      trailingBlank++;
    }
    const nonblank = collected.filter((l) => l.raw.trim() !== '');
    let indent = explicitIndent ? parentIndent + explicitIndent : (nonblank.length > 0 ? Math.min(...nonblank.map((l) => countIndent(l.raw))) : parentIndent + 1);
    if (explicitIndent) indent = parentIndent + explicitIndent;
    else if (nonblank.length > 0) indent = Math.min(...nonblank.map((l) => countIndent(l.raw)));
    const outLines = collected.map((l) => {
      const ind = countIndent(l.raw);
      if (l.raw.trim() === '') return '';
      return l.raw.slice(Math.min(ind, indent));
    });
    let out: string;
    if (style === '|') {
      out = outLines.join('\n');
    } else {
      const folded: string[] = [];
      let prevBlank = false;
      for (const line of outLines) {
        if (line === '') {
          folded.push('');
          prevBlank = true;
          continue;
        }
        if (folded.length > 0 && !prevBlank) folded[folded.length - 1] += ' ' + line;
        else folded.push(line);
        prevBlank = false;
      }
      out = folded.join('\n');
    }
    if (chomp === '-') {
      // strip all trailing newlines
    } else if (chomp === '+') {
      out += '\n'.repeat(trailingBlank + 1);
    } else if (out.length > 0) {
      out += '\n';
    }
    this.i = j;
    return out;
  }

  private parseValueFor(rest: string, baseIndent: number, lineNo: number): unknown {
    if (/^[|>][+-]?\d*$/.test(rest)) {
      return this.parseBlockScalar(rest, baseIndent, lineNo);
    }
    return parseInlineValue(stripComment(rest), lineNo);
  }

  private parseNestedValue(baseIndent: number, allowIndentlessSequence: boolean): unknown {
    const j = this.nextMeaningful(this.i);
    if (j >= this.lines.length) return null;
    const next = this.lines[j];
    if (next.indent > baseIndent) {
      this.i = j;
      return this.parseBlock(next.indent);
    }
    if (allowIndentlessSequence && next.indent === baseIndent && this.isSequenceLine(next)) {
      this.i = j;
      return this.parseSequence(baseIndent);
    }
    return null;
  }

  parseMapping(baseIndent: number, initial?: Record<string, unknown>): Record<string, unknown> {
    const obj: Record<string, unknown> = initial ?? {};
    while (true) {
      const j = this.nextMeaningful(this.i);
      if (j >= this.lines.length) break;
      const line = this.lines[j];
      if (line.indent < baseIndent) break;
      if (line.indent > baseIndent) {
        // Continuation consumed by nested structures; unexpected extra indentation.
        throw new YamlParseError('unexpected indentation', line.lineNo);
      }
      const text = line.raw.slice(line.indent);
      if (this.isSequenceLine(line)) break;
      const cleaned = stripComment(text);
      if (cleaned.trim() === '') {
        this.i = j + 1;
        continue;
      }
      const colon = findMappingColon(cleaned);
      if (colon < 0) throw new YamlParseError(`expected "key: value" mapping entry, got "${cleaned.trim()}"`, line.lineNo);
      const key = keyText(cleaned.slice(0, colon), line.lineNo);
      const rest = cleaned.slice(colon + 1).trim();
      this.i = j + 1;
      let value: unknown;
      if (rest !== '') {
        if (/^[|>][+-]?\d*$/.test(rest)) value = this.parseBlockScalar(rest, baseIndent, line.lineNo);
        else value = parseInlineValue(rest, line.lineNo);
      } else {
        value = this.parseNestedValue(baseIndent, true);
      }
      obj[key] = value;
    }
    return obj;
  }

  parseSequence(baseIndent: number): unknown[] {
    const arr: unknown[] = [];
    while (true) {
      const j = this.nextMeaningful(this.i);
      if (j >= this.lines.length) break;
      const line = this.lines[j];
      if (line.indent < baseIndent) break;
      if (line.indent > baseIndent) throw new YamlParseError('unexpected indentation in sequence', line.lineNo);
      const text = line.raw.slice(line.indent);
      if (!this.isSequenceLine(line)) break;
      const contentRaw = text.slice(1);
      const content = stripComment(contentRaw.replace(/^ +/, ''));
      const leadingSpaces = contentRaw.length - contentRaw.replace(/^ +/, '').length;
      const contentIndent = baseIndent + 1 + leadingSpaces;
      this.i = j + 1;
      if (content === '') {
        const next = this.nextMeaningful(this.i);
        if (next < this.lines.length && this.lines[next].indent > baseIndent) {
          this.i = next;
          arr.push(this.parseBlock(this.lines[next].indent));
        } else {
          arr.push(null);
        }
        continue;
      }
      if (content.startsWith('{') || content.startsWith('[') || content.startsWith('"') || content.startsWith("'")) {
        arr.push(parseInlineValue(content, line.lineNo));
        continue;
      }
      const colon = findMappingColon(content);
      if (colon >= 0) {
        const key = keyText(content.slice(0, colon), line.lineNo);
        const rest = content.slice(colon + 1).trim();
        const item: Record<string, unknown> = {};
        let value: unknown;
        if (rest !== '') {
          if (/^[|>][+-]?\d*$/.test(rest)) value = this.parseBlockScalar(rest, contentIndent, line.lineNo);
          else value = parseInlineValue(rest, line.lineNo);
        } else {
          value = this.parseNestedValue(contentIndent, true);
        }
        item[key] = value;
        // Additional keys belonging to this mapping item are aligned at contentIndent.
        this.parseMapping(contentIndent, item);
        arr.push(item);
      } else {
        arr.push(parseInlineValue(content, line.lineNo));
      }
    }
    return arr;
  }

  parseBlock(baseIndent: number): unknown {
    const j = this.nextMeaningful(this.i);
    if (j >= this.lines.length) return null;
    const line = this.lines[j];
    if (line.indent < baseIndent) return null;
    this.i = j;
    if (this.isSequenceLine(line)) return this.parseSequence(baseIndent);
    const cleaned = stripComment(line.raw.slice(line.indent));
    if (findMappingColon(cleaned) >= 0) return this.parseMapping(baseIndent);
    this.i = j + 1;
    return parseInlineValue(cleaned, line.lineNo);
  }

  parseDocument(): unknown {
    const j = this.nextMeaningful(0);
    if (j >= this.lines.length) return undefined;
    this.i = j;
    const value = this.parseBlock(this.lines[j].indent);
    const leftover = this.nextMeaningful(this.i);
    if (leftover < this.lines.length) {
      throw new YamlParseError(`unexpected content "${this.lines[leftover].raw.trim()}"`, this.lines[leftover].lineNo);
    }
    return value;
  }
}

function splitDocuments(source: string): { lines: RawLine[]; startLine: number }[] {
  const lines = makeLines(source);
  const docs: { lines: RawLine[]; startLine: number }[] = [];
  let current: RawLine[] = [];
  let startLine = 1;
  const flush = () => {
    if (current.some((l) => !isIgnorable(l))) docs.push({ lines: current, startLine });
    current = [];
  };
  for (const line of lines) {
    const trimmed = line.raw.trim();
    if (line.indent === 0 && (trimmed === '---' || trimmed.startsWith('--- ') || trimmed.startsWith('---#'))) {
      flush();
      startLine = line.lineNo + 1;
      continue;
    }
    if (line.indent === 0 && (trimmed === '...' || trimmed.startsWith('... '))) {
      flush();
      startLine = line.lineNo + 1;
      continue;
    }
    if (line.indent === 0 && trimmed.startsWith('%')) {
      continue;
    }
    current.push(line);
  }
  flush();
  return docs;
}

export function parseYamlDocuments(source: string): unknown[] {
  if (typeof source !== 'string') throw new YamlParseError('input must be a string');
  const docs: unknown[] = [];
  for (const doc of splitDocuments(source)) {
    try {
      const parser = new BlockParser(doc.lines);
      const value = parser.parseDocument();
      if (value !== undefined && value !== null) docs.push(value);
    } catch (err) {
      if (err instanceof YamlParseError) {
        throw new YamlParseError(err.message.replace(/^YAML parse error on line \d+: /, ''), err.line + doc.startLine - 1);
      }
      throw err;
    }
  }
  return docs;
}
