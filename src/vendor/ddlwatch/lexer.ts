export interface Token {
  raw: string;
  word: string; // Only unquoted words can be keywords.
  line: number;
  start: number;
  end: number;
}

/** standard_conforming_strings=on. Offsets retain original SQL for rewrites. */
export function* statements(sql: string): Generator<Token[]> {
  const ident = /[a-zA-Z_\u0080-\uffff][\w$\u0080-\uffff]*/y;
  const tag = /\$(?:[a-zA-Z_\u0080-\uffff][\w\u0080-\uffff]*)?\$/y;
  let row: Token[] = [], line = 1, depth = 0, i = 0;
  while (i < sql.length) {
    const start = i, at = line, c = sql[i++];
    const fail = (what: string): never => { throw new SyntaxError(`Line ${at}: ${what}`); };
    let word = '', skip = false;
    if (/\s/.test(c)) skip = true;
    else if (c === '-' && sql[i] === '-') {
      while (i < sql.length && sql[i] !== '\n' && sql[i] !== '\r') i++;
      skip = true;
    } else if (c === '/' && sql[i] === '*') {
      i++;
      let level = 1;
      while (level && i < sql.length) {
        if (sql.startsWith('/*', i)) { level++; i += 2; }
        else if (sql.startsWith('*/', i)) { level--; i += 2; }
        else i++;
      }
      if (level) fail('unterminated comment');
      skip = true;
    } else if (c === ';') {
      if (depth) fail('unclosed parentheses');
      if (row.length) yield row;
      row = [];
      continue;
    } else if (c === '"' || c === "'" || ((c === 'E' || c === 'e') && sql[i] === "'")) {
      const escaped = c === 'E' || c === 'e', quote = escaped ? sql[i++] : c;
      for (;;) {
        if (i >= sql.length) fail('unterminated quote');
        const ch = sql[i++];
        if (escaped && ch === '\\') i++;
        else if (ch === quote) {
          if (sql[i] !== quote) break;
          i++;
        }
      }
    } else if (c === '$') {
      tag.lastIndex = start;
      const marker = tag.exec(sql)?.[0];
      if (marker) {
        const close = sql.indexOf(marker, start + marker.length);
        if (close < 0) fail('unterminated dollar quote');
        i = close + marker.length;
      }
    } else {
      ident.lastIndex = start;
      const match = ident.exec(sql);
      if (match) { word = match[0].toUpperCase(); i = ident.lastIndex; }
      else if (c === '(' || c === '[') depth++;
      else if ((c === ')' || c === ']') && --depth < 0) fail('unexpected closing bracket');
      else if (/\d/.test(c)) while (i < sql.length && /[\d.]/.test(sql[i])) i++;
    }
    for (let p = start; p < i; p++) if (sql[p] === '\n' || (sql[p] === '\r' && sql[p+1] !== '\n')) line++;
    if (!skip) row.push({ raw: sql.slice(start, i), word, line: at, start, end: i });
  }
  if (depth) throw new SyntaxError(`Line ${line}: unclosed parentheses`);
  if (row.length) yield row;
}

export function parts(tokens: Token[]) {
  const groups: Token[][] = [];
  let start = 0, level = 0;
  for (const [i, { raw }] of tokens.entries()) {
    if (raw === '(' || raw === '[') level++;
    if (raw === ')' || raw === ']') level--;
    if (!level && raw === ',') { groups.push(tokens.slice(start, i)); start = i + 1; }
  }
  groups.push(tokens.slice(start));
  return groups;
}

export function nameAt(tokens: Token[], i: number) {
  const first = tokens[i];
  if (!first || !(first.word || first.raw.startsWith('"'))) throw new SyntaxError(`Expected identifier at line ${tokens[0]?.line}`);
  let name = first.raw;
  while (tokens[++i]?.raw === '.' && tokens[i + 1]) name += '.' + tokens[++i].raw;
  return { name, next: i };
}

export function canonical(name: string) {
  return name.replace(/"(?:[^"]|"")*"|[^".]+/g, s => {
    if (!s.startsWith('"')) return s.toLowerCase();
    return /^"[a-z_][a-z0-9_$]*"$/.test(s) ? s.slice(1,-1) : s;
  });
}
