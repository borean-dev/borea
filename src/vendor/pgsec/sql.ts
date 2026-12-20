import type { RuleId, Source } from './rules.ts';

type Token = { raw: string; word: string; line: number; start: number; end: number };
export type Change = { start: number; end: number; text: string };
export type Report = (file: number, line: number, id: RuleId, fix: string) => void;

// Keep quoted bodies opaque: PL/pgSQL, strings and nested comments contain SQL-looking text.
export function* parseSql(text: string) {
  const lex = /\s+|--[^\n]*|\/\*|\$(?:[a-z_]\w*)?\$|[a-z_\u0080-\uffff][\w$\u0080-\uffff]*|./iy;
  let line = 1, start = 0, statement: Token[] = [];
  while (start < text.length) {
    lex.lastIndex = start;
    const head = lex.exec(text)![0];
    let end = lex.lastIndex;
    const comment = head === '/*' || head.startsWith('--');
    if (head === '/*') {
      let depth = 1;
      while (depth && end < text.length) {
        if (text.startsWith('/*', end)) { depth++; end += 2; }
        else if (text.startsWith('*/', end)) { depth--; end += 2; }
        else end++;
      }
      if (depth) throw new Error(`Unclosed SQL comment on line ${line}`);
    } else if (head === "'" || head === '"') {
      const escapes = head === "'" && statement.at(-1)?.word === 'e' && statement.at(-1)?.end === start;
      for (;;) {
        if (end >= text.length) throw new Error(`Unclosed SQL quote on line ${line}`);
        if (escapes && text[end] === '\\') { end += 2; continue; }
        if (text[end++] !== head) continue;
        if (text[end] !== head) break;
        end++;
      }
    } else if (head.startsWith('$') && head.length > 1) {
      const close = text.indexOf(head, end);
      if (close < 0) throw new Error(`Unclosed SQL body on line ${line}`);
      end = close + head.length;
    }
    if (!comment && !/^\s/.test(head)) {
      const raw = text.slice(start, end);
      statement.push({ raw, word: raw.toLowerCase(), line, start, end });
      if (head === ';') { yield statement; statement = []; }
    }
    for (; start < end; start++) if (text[start] === '\n') line++;
  }
  if (statement.length) yield statement;
}

function identifier(t: Token) {
  return t.raw.startsWith('"') ? t.raw.slice(1, -1).replaceAll('""', '"') : t.word;
}
function tableName(t: Token[], i: number) {
  if (!t[i]) return;
  let name = t[i].raw;
  const parts = [identifier(t[i])];
  while (t[i + 1]?.word === '.' && t[i + 2]) {
    name += '.' + t[i + 2].raw;
    parts.push(identifier(t[i + 2]));
    i += 2;
  }
  return { name, key: JSON.stringify(parts), next: i + 1 };
}

// Match the entire parenthesized predicate, never a prefix of a conditional expression.
function unconditionalEnd(w: string[], open: number) {
  let i = open;
  while (w[i] === '(') i++;
  let depth = i - open;
  if (!depth) return;
  if (w[i] === 'true') i++;
  else if (w[i] === '1' && w[i + 1] === '=' && w[i + 2] === '1') i += 3;
  else return;
  while (depth--) {
    if (w[i] === ':' && w[i + 1] === ':' && ['boolean', 'bool'].includes(w[i + 2])) i += 3;
    if (w[i++] !== ')') return;
  }
  return i - 1;
}

type Table = { file: number; line: number; name: string; enabled: boolean; forced: boolean; tenant: boolean };
export function sqlAudit(files: Source[], indexes: number[], report: Report, edits: Change[][]) {
  const tables = new Map<string, Table>();
  for (const file of indexes) for (const t of parseSql(files[file].content)) {
    const w = t.map(x => x.word);
    const at = (i: number, ...words: string[]) => words.every((word, j) => w[i + j] === word);
    const replace = (i: number, j: number, text: string) => edits[file].push({ start: t[i].start, end: t[j].end, text });
    const flag = (id: RuleId, fix: string, i = 0) => report(file, t[i].line, id, fix);
    const create = w[0] === 'create', alter = w[0] === 'alter';
    let k = at(1, 'or', 'replace') ? 3 : 1;
    if (w[k] === 'trusted') k++;
    if (w[k] === 'procedural') k++;
    const language = k + (at(k + 1, 'if', 'not', 'exists') ? 4 : 1);
    if (w[0] === 'copy' && w.some((x, i) => x === 'program' && ['to', 'from'].includes(w[i - 1])) ||
        create && ['extension', 'language'].includes(w[k]) && t[language] && /^pl(?:python[23]?u|perlu|v8|java|r)$/.test(identifier(t[language]))) {
      const fix = '-- Removed privileged server operation.';
      flag('PG014', fix);
      replace(0, t.length - 1, fix + '\n');
      continue;
    }
    if (w[0] === 'grant') {
      const on = w.indexOf('on'), to = w.indexOf('to', on + 1);
      if (on > 0 && w[on + 1] === 'schema' && w.slice(1, on).some(x => ['all', 'create'].includes(x)) &&
          t.slice(on + 2, to).some(x => identifier(x) === 'public') && to > on && w.includes('public', to + 1)) {
        const fix = 'REVOKE CREATE ON SCHEMA public FROM PUBLIC;';
        flag('PG010', fix);
        // Split mixed grants so unrelated schemas, recipients and USAGE survive.
        const end = w.indexOf('with', to + 1);
        const schemas = t.slice(on + 2, to).filter(x => x.word !== ',');
        const recipients = t.slice(to + 1, end < 0 ? undefined : end).filter(x => ![',', ';'].includes(x.word));
        const keep: string[] = [];
        const grant = (priv: string, names: Token[], roles: Token[]) => {
          if (priv && names.length && roles.length) keep.push(`GRANT ${priv} ON SCHEMA ${names.map(x => x.raw).join(', ')} TO ${roles.map(x => x.raw).join(', ')}${end < 0 ? '' : ' WITH GRANT OPTION'};`);
        };
        const priv = w[1] === 'all' ? 'ALL' : w.slice(1, on).filter(x => x !== ',').join(', ').toUpperCase();
        grant(priv, schemas.filter(x => identifier(x) !== 'public'), recipients);
        const pub = schemas.filter(x => identifier(x) === 'public');
        grant(priv, pub, recipients.filter(x => x.word !== 'public'));
        if (priv === 'ALL' || priv.includes('USAGE')) grant('USAGE', pub, recipients.filter(x => x.word === 'public'));
        replace(0, t.length - 1, [...keep, fix].join('\n'));
      }
      continue;
    }
    if (!create && !alter && w[0] !== 'drop') continue;
    if (['temp', 'temporary', 'unlogged'].includes(w[k])) k++;
    if (w[k] === 'table') {
      k++;
      if (at(k, 'if', 'not', 'exists')) k += 3;
      if (at(k, 'if', 'exists')) k += 2;
      if (w[k] === 'only') k++;
      const ref = tableName(t, k);
      if (!ref) continue;
      if (w[0] === 'drop') { tables.delete(ref.key); continue; }
      const state: Table = (!create && tables.get(ref.key)) || { file, line: t[0].line, name: ref.name, enabled: false, forced: false, tenant: false };
      let depth = 0;
      for (let i = ref.next; i < t.length; i++) {
        if (w[i] === '(') depth++;
        if (w[i] === ')') depth--;
        if (['tenant_id', 'org_id', 'workspace_id'].includes(identifier(t[i]).toLowerCase()) &&
            (create ? depth === 1 && ['(', ','].includes(w[i - 1]) : ['column', 'add', 'exists'].includes(w[i - 1]) && w[i - 2] !== 'drop')) state.tenant = true;
        if (alter && at(i + 1, 'row', 'level', 'security')) {
          if (['enable', 'disable'].includes(w[i])) state.enabled = w[i] === 'enable';
          if (w[i] === 'force') state.forced = w[i - 1] !== 'no';
        }
      }
      tables.set(ref.key, state);
      continue;
    }
    if (w[0] === 'drop') continue;
    if (['function', 'procedure'].includes(w[k])) {
      const sec = w.findIndex((_, i) => at(i, 'security', 'definer'));
      if (sec < 0) continue;
      const path = w.findLastIndex((_, i) => w[i] === 'set' && ['search_path', '"search_path"'].includes(w[i + 1]));
      const fix = 'SET search_path = pg_catalog, pg_temp';
      if (path < 0) {
        flag('PG009', fix, sec);
        edits[file].push({ start: t[sec].start, end: t[sec].start, text: fix + ' ' });
      } else {
        let last = path + 3;
        while (w[last + 1] === ',' && t[last + 2]) last += 2;
        const value = t.slice(path + 3, last + 1).map(x => x.raw.startsWith("'") ? x.raw.slice(1, -1) : identifier(x)).join('');
        if (w[path + 2] === 'from' || !/^(?:pg_catalog(?:,\s*pg_temp)?)?$/.test(value)) {
          flag('PG009', fix, sec);
          replace(path, Math.min(last, w.length - 1), fix);
        }
      }
    } else if (['role', 'user', 'group'].includes(w[k]) && t[k + 1] && identifier(t[k + 1]) !== 'postgres') {
      const deny = [];
      for (let i = k + 2; i < w.length && !['set', 'reset', 'rename', 'in', 'role', 'admin'].includes(w[i]); i++) {
        if (!['superuser', 'bypassrls', 'createrole'].includes(w[i])) continue;
        const option = 'NO' + w[i].toUpperCase();
        replace(i, i, option);
        deny.push(option);
      }
      if (deny.length) flag('PG011', `ALTER ROLE ${t[k + 1].raw} ${deny.join(' ')};`);
    } else if (w[k] === 'policy') {
      let clause = k + 4; // POLICY name ON [schema.]table
      while (w[clause] === '.') clause += 2;
      if (at(clause, 'as', 'restrictive')) continue;
      if (at(clause, 'as', 'permissive')) clause += 2;
      if (at(clause, 'for', 'select')) continue;
      const fixes = [];
      for (let i = clause; i < w.length; i++) {
        if (w[i] !== 'using' && !(w[i] === 'check' && w[i - 1] === 'with')) continue;
        const end = unconditionalEnd(w, i + 1);
        if (end === undefined) continue;
        replace(i + 2, end - 1, 'false');
        fixes.push((w[i] === 'using' ? 'USING' : 'WITH CHECK') + ' (false)');
      }
      if (fixes.length) flag('PG013', fixes.join(' '));
    }
  }
  for (const s of tables.values()) {
    if (!s.tenant || s.enabled && s.forced) continue;
    const fix = [!s.enabled && 'ENABLE', !s.forced && 'FORCE'].filter(Boolean).map(action => `ALTER TABLE ${s.name} ${action} ROW LEVEL SECURITY;`).join('\n');
    report(s.file, s.line, 'PG012', fix);
    const file = indexes.at(-1)!;
    const end = files[file].content.trimEnd().length;
    edits[file].push({ start: end, end, text: `\n${files[file].content[end - 1] === ';' ? '' : ';\n'}${fix}\n` });
  }
}
