import { canonical, nameAt, parts, type Token } from './lexer.ts';
import { modes, type Mode, type RuleId } from './rules.ts';
import { generated, enforce, expand, convert } from './rewrite.ts';

export interface Operation {
  table: string;
  line: number;
  mode: Mode;
  issues: RuleId[];
  rewrite: string;
  typeObject?: boolean;
  referenced?: string;
}
export type Proofs = Map<string, { column: string; valid: boolean }>;
const exclusive = 'ACCESS EXCLUSIVE', online = 'SHARE UPDATE EXCLUSIVE';
const key = (table: string, constraint: string) => JSON.stringify([canonical(table), canonical(constraint)]);
function span(sql: string, tokens: Token[], start = 0, end = tokens.length) {
  return start >= end ? '' : sql.slice(tokens[start].start, tokens[end - 1].end);
}
function volatile(tokens: Token[]) {
  return tokens.some((t, i) => tokens[i + 1]?.raw === '(' && (t.word || t.raw[0] === '"') &&
    !['NOW','TRANSACTION_TIMESTAMP','STATEMENT_TIMESTAMP','CURRENT_TIMESTAMP','LOCALTIME','LOCALTIMESTAMP','CAST','COALESCE','VARCHAR','NUMERIC','TIMESTAMP','TIMESTAMPTZ'].includes(t.word));
}

function alter(sql: string, t: Token[], table: string, proofs: Proofs, pg: number): Operation {
  const w = t.map(x => x.word), text = (a: number, b?: number) => span(sql, t, a, b);
  const op: Operation = { table, line: t[0].line, mode: exclusive, issues: [], rewrite: '' };
  const add = (id: RuleId, rewrite: string) => { op.issues.push(id); op.rewrite = rewrite; };
  const prefix = `ALTER TABLE ${table}`;
  if (w[0] === 'VALIDATE' && w[1] === 'CONSTRAINT') {
    op.mode = online;
    const id = key(table, t[2].raw), proof = proofs.get(id);
    if (proof) proofs.set(id, { ...proof, valid: true });
  } else if (w[0] === 'DROP' && w[1] === 'CONSTRAINT') {
    proofs.delete(key(table, t[w[2] === 'IF' ? 4 : 2].raw));
  } else if (w[0] === 'DROP' && !['DEFAULT','IDENTITY','EXPRESSION'].includes(w[1])) {
    add('DW020', '-- Retire consumers and archive this column before a separately reviewed drop.');
  } else if (w[0] === 'ALTER') {
    const i = w[1] === 'COLUMN' ? 2 : 1, col = t[i].raw;
    const kind = w.slice(i + 1).join(' ');
    if (kind === 'SET NOT NULL') {
      const proof = [...proofs.values()].some(x => x.valid && x.column === key(table, col));
      if (!proof) add('DW006', enforce(table, col));
    } else if (kind.startsWith('TYPE ') || kind.startsWith('SET DATA TYPE ')) {
      const using = w.indexOf('USING', i + 1);
      add('DW004', convert(table, col, text(w.indexOf('TYPE', i + 1) + 1, using < 0 ? t.length : using), using < 0 ? '' : text(using + 1)));
    }
  } else if (w[0] === 'ADD') {
    const named = w[1] === 'CONSTRAINT', i = named ? 3 : 1;
    const kind = w[i];
    const name = named ? t[2].raw : generated(table, text(i), 'constraint');
    const notValid = w.at(-2) === 'NOT' && w.at(-1) === 'VALID';
    if (kind === 'FOREIGN' || kind === 'CHECK') {
      if (kind === 'FOREIGN') {
        op.mode = 'SHARE ROW EXCLUSIVE';
        const ref = w.indexOf('REFERENCES');
        if (ref >= 0) op.referenced = nameAt(t, ref + 1).name;
      } else if (named) {
        const check = t.slice(i + 1, notValid ? -2 : undefined).filter(x => x.raw !== '(' && x.raw !== ')');
        if (check.length === 4 && check.slice(1).map(x => x.word).join(' ') === 'IS NOT NULL') {
          proofs.set(key(table, name), { column: key(table, check[0].raw), valid: !notValid });
        }
      }
      if (!notValid) add(kind === 'CHECK' ? 'DW015' : 'DW007', `${prefix} ADD CONSTRAINT ${name} ${text(i)} NOT VALID;\n-- Commit before validating.\n${prefix} VALIDATE CONSTRAINT ${name};`);
    } else if (kind === 'UNIQUE' || kind === 'PRIMARY') {
      const afterKind = i + (kind === 'PRIMARY' ? 2 : 1);
      if (!(w[afterKind] === 'USING' && w[afterKind + 1] === 'INDEX')) {
        const begin = t.findIndex(x => x.raw === '('), idx = generated(table, name, 'idx');
        const distinct = w.includes('NULLS') ? ' NULLS NOT DISTINCT' : '';
        let depth = 0, end = begin;
        if (begin < 0) throw new SyntaxError('Expected index columns');
        do {
          if (t[end].raw === '(') depth++;
          if (t[end].raw === ')') depth--;
          end++;
        } while (depth && end < t.length);
        const proof = kind === 'PRIMARY' ? parts(t.slice(begin + 1, end - 1)).map(p => enforce(table, p[0].raw)).join('\n') + '\n' : '';
        if (w[end] === 'INCLUDE') {
          const close = t.findIndex((x, k) => k > end && x.raw === ')');
          if (close < 0) throw new SyntaxError('Expected included columns');
          end = close + 1;
        }
        const columns = text(begin, end);
        let options = '';
        if (w[end] === 'WITH') {
          const close = t.findIndex((x, k) => k > end && x.raw === ')');
          if (close < 0) throw new SyntaxError('Expected index parameters');
          options = ' ' + text(end, close + 1);
          end = close + 1;
        }
        if (w[end] === 'USING' && w[end + 2] === 'TABLESPACE') {
          options += ' ' + text(end + 2, end + 4);
          end += 4;
        }
        add('DW008', `${proof}CREATE UNIQUE INDEX CONCURRENTLY ${idx} ON ${table} ${columns}${distinct}${options};\n${prefix} ADD CONSTRAINT ${name} ${kind === 'PRIMARY' ? 'PRIMARY KEY' : 'UNIQUE'} USING INDEX ${idx}${end < t.length ? ' ' + text(end) : ''};`);
      }
    } else {
      let j = w[1] === 'COLUMN' ? 2 : 1;
      if (w[j] === 'IF') j += 3;
      const col = t[j].raw, d = w.indexOf('DEFAULT', j + 1);
      const required = w.some((s, k) => s === 'NOT' && w[k + 1] === 'NULL');
      const boundary = (start: number) => {
        let depth = 0;
        for (let k = start; k < t.length; k++) {
          if (t[k].raw === '(') depth++;
          if (t[k].raw === ')') depth--;
          if (depth === 0 && ['NOT','CONSTRAINT','CHECK','PRIMARY','UNIQUE','REFERENCES','DEFAULT','GENERATED'].includes(w[k])) return k;
        }
        return t.length;
      };
      const type = text(j + 1, boundary(j + 1));
      const end = d < 0 ? 0 : boundary(d + 1);
      if (d >= 0 && volatile(t.slice(d + 1, end))) add('DW005', expand(table, col, type, text(d + 1, end), required));
      else if (required && (d < 0 || w[d + 1] === 'NULL') && !w.includes('GENERATED')) add('DW018', expand(table, col, type, '', true));
    }
  }
  if (pg < 15 && w.join(' ').includes('NULLS NOT DISTINCT')) { op.issues.push('DW016'); op.rewrite = '-- NULLS NOT DISTINCT requires PostgreSQL 15 or newer.'; }
  return op;
}

export function parse(sql: string, t: Token[], transaction: boolean, proofs: Proofs, pg: number): Operation[] {
  const w = t.map(x => x.word), first = w[0], line = t[0].line;
  const operation = (table: string, mode: Mode, issues: RuleId[] = [], rewrite = ''): Operation => ({ table, line, mode, issues, rewrite });
  const create = first === 'CREATE', drop = first === 'DROP';
  if (first === 'ALTER' && w[1] === 'TYPE') {
    const { name, next } = nameAt(t, 2);
    if (w[next] === 'ADD' && w[next + 1] === 'VALUE') {
      return [{ ...operation(`TYPE ${name}`, 'EXCLUSIVE'), typeObject: true }];
    }
  }
  if (create) {
    const trigger = w[1] === 'OR' && w[2] === 'REPLACE' ? 3 : 1;
    if (w[trigger] === 'TRIGGER' || (w[trigger] === 'CONSTRAINT' && w[trigger + 1] === 'TRIGGER')) {
      const on = w.indexOf('ON', trigger + 1);
      if (on < 0) throw new SyntaxError(`Line ${line}: missing ON`);
      return [operation(nameAt(t, on + 1).name, 'SHARE ROW EXCLUSIVE')];
    }
  }
  const index = create && w[1] === 'UNIQUE' ? 2 : 1;
  if ((create || drop) && w[index] === 'INDEX') {
    const concurrent = w[index + 1] === 'CONCURRENTLY';
    const issues: RuleId[] = concurrent ? (transaction ? ['DW003'] : []) : [create ? 'DW001' : 'DW002'];
    const mode = concurrent ? online : create ? 'SHARE' : exclusive;
    const outside = '-- Autocommit only; disable the migration transaction.\n';
    if (drop) {
      let j = concurrent ? 3 : 2;
      const exists = w[j] === 'IF';
      if (exists) j += 2;
      return parts(t.slice(j)).map(piece => {
        const { name } = nameAt(piece, 0);
        return operation(name, mode, issues, issues.length ? outside + `DROP INDEX CONCURRENTLY ${exists ? 'IF EXISTS ' : ''}${name};` : '');
      });
    }
    const on = w.indexOf('ON', index + 1);
    if (on < 0) throw new SyntaxError(`Line ${line}: missing ON`);
    const { name } = nameAt(t, on + (w[on + 1] === 'ONLY' ? 2 : 1));
    const op = operation(name, mode, issues, issues.length ? outside + span(sql, t, 0, index + 1) + ' CONCURRENTLY ' + span(sql, t, index + (concurrent ? 2 : 1)) + ';' : '');
    if (pg < 15 && w.join(' ').includes('NULLS NOT DISTINCT')) { issues.push('DW016'); op.rewrite = '-- NULLS NOT DISTINCT requires PostgreSQL 15 or newer.'; }
    return [op];
  }
  if (first === 'ALTER' && w[1] === 'TABLE') {
    let i = w[2] === 'IF' ? 4 : 2;
    if (w[i] === 'ONLY') i++;
    const { name, next } = nameAt(t, i);
    if (w[next] === 'ATTACH' && w[next + 1] === 'PARTITION') {
      return [operation(name, online), operation(nameAt(t, next + 2).name, exclusive)];
    }
    const clauses = parts(t.slice(next));
    if (clauses.length > 1024 || name.length > 512) throw new SyntaxError(`Line ${line}: ALTER TABLE too large`);
    const ops = clauses.map(p => alter(sql, p, name, proofs, pg));
    // PostgreSQL takes the strongest required lock for the entire ALTER.
    const strongest = ops.reduce((a, b) => modes.indexOf(a) < modes.indexOf(b.mode) ? b.mode : a, online as Mode);
    for (const op of ops) op.mode = strongest;
    return ops;
  }
  if ((drop && w[1] === 'TABLE') || first === 'TRUNCATE') {
    const start = drop ? (w[2] === 'IF' ? 4 : 2) : w[1] === 'TABLE' ? 2 : 1;
    return parts(t.slice(start)).map(p => operation(nameAt(p, p[0].word === 'ONLY' ? 1 : 0).name, exclusive, [drop ? 'DW013' : 'DW014'], '-- No lossless automatic replacement. Verify backups and schedule removal separately.'));
  }
  if (first === 'LOCK') {
    const pos = w.indexOf('IN'), mode = pos < 0 ? exclusive : w.slice(pos + 1, w.indexOf('MODE')).join(' ') as Mode;
    if (!modes.includes(mode)) throw new SyntaxError(`Line ${line}: invalid lock mode`);
    const conflict = modes.indexOf(mode) >= modes.indexOf('SHARE');
    return parts(t.slice(w[1] === 'TABLE' ? 2 : 1, pos >= 0 ? pos : undefined)).map(p => {
      const table = nameAt(p, p[0].word === 'ONLY' ? 1 : 0).name;
      return operation(table, mode, conflict ? ['DW012'] : [], conflict ? `-- Inside the shortest possible transaction only:\nLOCK TABLE ${table} IN ${mode} MODE NOWAIT;` : '');
    });
  }
  if (first === 'VACUUM' || first === 'CLUSTER') {
    let i = 1;
    if (t[i]?.raw === '(') i = t.findIndex(x => x.raw === ')') + 1;
    else while (['FULL','FREEZE','VERBOSE','ANALYZE','ANALYSE'].includes(w[i])) i++;
    const full = w.indexOf('FULL');
    if (first === 'VACUUM' && (full < 0 || full >= i || ['OFF','FALSE','0'].includes(t[full+1]?.raw.toUpperCase()))) return [];
    return (i < t.length ? parts(t.slice(i)) : [[]]).map(p => {
      const table = p.length ? nameAt(p, 0).name : '*';
      return first === 'CLUSTER' ? operation(table, exclusive, ['DW011'], '-- No online equivalent. Schedule CLUSTER during maintenance.') :
        operation(table, exclusive, ['DW010'], `-- For routine cleanup only; not physical compaction.\nVACUUM (ANALYZE)${table === '*' ? '' : ' ' + table};`);
    });
  }
  return [];
}
