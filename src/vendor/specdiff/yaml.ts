// A bounded YAML 1.2 subset. No tags, constructors, implicit dates or external loads.
type Dict = Record<string, unknown>;
const map = (): Dict => Object.create(null);
const pair = /^(?:-|$)(?:\s|$)/;

// Find a mapping delimiter or comment outside quotes and nested flow collections.
function boundary(s: string, comment = false) {
  let quote = '', depth = 0;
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
    else if (comment && c === '#' && (!i || /\s/.test(s[i - 1]))) return i;
    else if (!comment && !depth && c === ':' && (!s[i + 1] || /\s/.test(s[i + 1]))) return i;
  }
  return comment ? (quote || depth > 0 ? -1 : s.length) : -1;
}

export function parseYaml(input: string): unknown {
  const lines = input.replace(/^\uFEFF/, '').replace(/\r\n?/g, '\n').split('\n');
  const anchors = new Map<string, unknown>();
  const explicit = new WeakMap<Dict, Set<string>>();
  let row = 0, work = 0;
  function fail(message: string): never { throw new Error(`YAML line ${row + 1}: ${message}`); }
  function budget(depth: number) {
    if (depth > 120 || ++work > 300_000) fail('document too complex');
  }
  function put(obj: Dict, key: string, value: unknown) {
    if (key === '<<') {
      for (const source of Array.isArray(value) ? value : [value]) {
        if (!source || typeof source !== 'object' || Array.isArray(source)) fail('invalid merge');
        for (const name in source) {
          budget(0);
          if (!Object.hasOwn(obj, name)) obj[name] = Reflect.get(source, name);
        }
      }
      return;
    }
    let keys = explicit.get(obj);
    if (!keys) explicit.set(obj, keys = new Set());
    if (keys.has(key)) fail('duplicate mapping key');
    keys.add(key);
    obj[key] = value;
  }
  function flow(s: string, asKey = false) {
    let i = 0;
    function space() { while (i < s.length && /\s/.test(s[i])) i++; }
    function read(depth: number, key = false): unknown {
      budget(depth);
      space();
      const start = i, c = s[i++];
      if (c === '&') {
        const name = /^[\w.-]+/.exec(s.slice(i))?.[0] || fail('missing anchor');
        i += name.length;
        const value = read(depth + 1);
        anchors.set(name, value);
        return value;
      }
      if (c === '"' || c === "'") {
        while (i < s.length) {
          if (s[i] === '\\' && c === '"') i += 2;
          else if (s[i++] === c) {
            if (c === "'" && s[i] === c) { i++; continue; }
            return c === '"' ? JSON.parse(s.slice(start, i)) : s.slice(start + 1, i - 1).replace(/''/g, "'");
          }
        }
        fail('unclosed quote');
      }
      if (c === '[' || c === '{') {
        const end = c === '[' ? ']' : '}';
        const obj: unknown[] | Dict = c === '[' ? [] : map();
        space();
        while (s[i] !== end) {
          if (i >= s.length) fail('unclosed collection');
          if (Array.isArray(obj)) obj.push(read(depth + 1));
          else {
            const name = read(depth + 1, true);
            space();
            if (typeof name !== 'string' || s[i++] !== ':') fail('expected key: value');
            put(obj, name, read(depth + 1));
          }
          space();
          if (s[i] === end) break;
          if (s[i++] !== ',') fail('expected comma');
          space();
        }
        i++;
        return obj;
      }
      if (depth) while (i < s.length && !',]}'.includes(s[i]) && !(key && s[i] === ':')) i++;
      else i = s.length;
      const token = s.slice(start, i).trim();
      if (!token || token.startsWith('!')) fail('missing value or unsupported tag');
      if (key) return token;
      if (token.startsWith('*')) {
        if (!anchors.has(token.slice(1))) fail('unknown alias');
        return anchors.get(token.slice(1));
      }
      if (/^(null|~)$/i.test(token)) return null;
      if (/^(true|false)$/i.test(token)) return token.toLowerCase() === 'true';
      if (/^[+-]?(?:\d+\.?\d*|\.\d+)(?:e[+-]?\d+)?$/i.test(token)) return Number(token);
      return token;
    }
    const result = read(0, asKey);
    space();
    if (i !== s.length) fail('unexpected trailing text');
    return result;
  }
  function peek() {
    while (row < lines.length && /^\s*(?:#.*)?$/.test(lines[row])) row++;
    if (row === lines.length) return -1;
    const n = lines[row].search(/\S/);
    if (lines[row].slice(0, n).includes('\t')) fail('tab indentation');
    return n;
  }
  function line() {
    const s = lines[row++].trim();
    const cut = boundary(s, true);
    if (cut < 0) {
      const parts = [s];
      // Join continued flow collections without repeatedly scanning the prefix.
      let depth = 0, quote = '';
      for (;;) {
        const part = parts.at(-1)!;
        for (let j = 0; j < part.length; j++) {
          const c = part[j];
          if (quote) {
            if (c === '\\' && quote === '"') j++;
            else if (c === quote) quote = '';
          } else if (c === '"' || c === "'") quote = c;
          else if (c === '[' || c === '{') depth++;
          else if (c === ']' || c === '}') depth--;
          else if (c === '#' && (!j || /\s/.test(part[j - 1]))) { parts[parts.length - 1] = part.slice(0, j); break; }
        }
        if (!quote && depth <= 0) break;
        if (row >= lines.length) fail('unterminated value');
        parts.push(lines[row++].trim());
      }
      return parts.join(' ').trimEnd();
    }
    return s.slice(0, cut).trimEnd();
  }
  function value(text: string, parent: number, depth: number, indentless = false): unknown {
    budget(depth);
    const anchor = /^&([\w.-]+)(?:\s+|$)/.exec(text);
    if (anchor) text = text.slice(anchor[0].length);
    let result: unknown;
    if (!text) {
      const next = peek();
      result = next > parent || (indentless && next === parent && pair.test(lines[row].trim())) ? block(next, depth + 1) : null;
    } else if (/^[|>][+-]?$/.test(text)) {
      const chunks: string[] = [];
      let indent = -1;
      while (row < lines.length) {
        const raw = lines[row], n = raw.search(/\S/);
        if (n !== -1 && (n <= parent || (indent !== -1 && n < indent))) break;
        if (indent === -1) indent = n;
        chunks.push(n < 0 ? '' : raw.slice(indent));
        row++;
      }
      let literal = chunks.join('\n') + (lines.at(-1) === '' && row === lines.length ? '' : '\n');
      if (text[0] === '>') literal = literal.replace(/([^\n])\n(?=[^ \n])/g, '$1 ').replace(/\n\n(?=\S)/g, '\n');
      result = text[1] === '+' ? literal : literal.replace(/\n+$/, text[1] === '-' ? '' : '\n');
    } else {
      if (!/^["'[{*]/.test(text) && peek() > parent) {
        const parts = [text];
        while (peek() > parent) parts.push(line());
        text = parts.join(' ');
      }
      result = flow(text);
    }
    if (anchor) anchors.set(anchor[1], result);
    return result;
  }
  function block(indent: number, depth: number, first?: string): unknown {
    budget(depth);
    let s = first ?? line();
    const sequence = pair.test(s);
    if (!sequence && boundary(s) < 0) return value(s, indent, depth);
    const out: unknown[] | Dict = sequence ? [] : map();
    for (;;) {
      if (Array.isArray(out)) {
        const tail = s.slice(1).trimStart();
        out.push(tail && (boundary(tail) >= 0 || pair.test(tail))
          ? block(indent + s.length - tail.length, depth + 1, tail) : value(tail, indent, depth));
      } else {
        const colon = boundary(s);
        if (colon < 1) fail('expected mapping');
        const name = flow(s.slice(0, colon).trim(), true);
        if (typeof name !== 'string') fail('invalid key');
        put(out, name, value(s.slice(colon + 1).trim(), indent, depth, true));
      }
      if (peek() !== indent || pair.test(lines[row].trim()) !== sequence || lines[row].trim() === '...') break;
      s = line();
    }
    return out;
  }
  peek();
  if (/^---(?:\s+#.*)?$/.test(lines[row])) row++;
  const indent = peek();
  if (indent < 0) fail('empty document');
  const doc = block(indent, 0);
  if (peek() >= 0 && lines[row].trim() === '...') row++;
  if (peek() >= 0) fail('unexpected indentation or multiple documents');
  return doc;
}
