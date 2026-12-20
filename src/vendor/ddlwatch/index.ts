import { statements } from './lexer.ts';
import { parse, type Proofs } from './parser.ts';
import { validVersion, matches, type Policy, type Waiver } from './policy.ts';
import { rules, blocked, levels, type Severity, type RuleId, type Mode } from './rules.ts';
import { timeout } from './rewrite.ts';

export interface Lock {
  table: string; line: number; mode: Mode; blocked: string[]; start: number; end: number;
  transaction: boolean; lockTimeout: string | null; statementTimeout: string | null;
}
export interface Finding {
  id: RuleId; severity: Severity; line: number; table: string; mode: Mode | 'NONE'; blocked: string[];
  title: string; message: string; rewrite: string; waived?: string;
}
export interface Report {
  file: string; pg: number; statements: number; timeline: Lock[]; findings: Finding[]; rewrite: string; failed: boolean;
}
export interface Options {
  file?: string; pg?: number; policy?: Policy; waivers?: Waiver[]; now?: number;
}
function duration(raw: string) {
  const value = raw.replace(/^'|'$/g, '').trim();
  return /^\d+(?:\.\d+)?\s*(?:us|ms|s|min|h|d)?$/i.test(value) && parseFloat(value) > 0 ? value : null;
}
interface Settings { lock_timeout: string | null; statement_timeout: string | null }
const defaults: Settings = { lock_timeout: null, statement_timeout: null };

export function analyze(sql: string, options: Options = {}): Report {
  const { file = 'migration.sql', pg = 16, policy = {}, waivers = [], now } = options;
  if (!validVersion(pg)) throw new TypeError('PostgreSQL version must be 14–17');
  if (waivers.length && now === undefined) throw new TypeError('Waivers require an evaluation time');
  let session = { ...defaults }, effective = { ...session }, proofs: Proofs = new Map();
  let tx: { session: Settings; proofs: Proofs; firstLock: number } | undefined;
  const timeline: Lock[] = [], findings: Finding[] = [], plans: string[] = [];
  let step = 0, needsTimeout = false, needsStatement = false;
  const tableRules = Object.entries(policy.tables ?? {});
  function release() {
    if (tx) for (let i = tx.firstLock; i < timeline.length; i++) timeline[i].end = step;
  }
  for (const tokens of statements(sql)) {
    step++;
    const first = tokens[0].word, second = tokens[1]?.word;
    if (tokens.length > 50000) throw new SyntaxError('Statement exceeds 50,000 tokens');
    if (first === 'BEGIN' || (first === 'START' && second === 'TRANSACTION')) {
      tx ??= { session: { ...session }, proofs: new Map(proofs), firstLock: timeline.length };
      continue;
    }
    if (['COMMIT','END','ROLLBACK','ABORT'].includes(first)) {
      if (second === 'TO') throw new SyntaxError('Savepoint rollback is not supported; analyze each branch separately');
      release();
      if (tx && (first === 'ROLLBACK' || first === 'ABORT')) { session = tx.session; proofs = tx.proofs; }
      effective = { ...session };
      tx = tokens.at(-1)?.word === 'CHAIN' && tokens.at(-2)?.word === 'AND' ? { session: { ...session }, proofs: new Map(proofs), firstLock: timeline.length } : undefined;
      continue;
    }
    if (first === 'SET' || first === 'RESET') {
      const local = second === 'LOCAL', pos = local || second === 'SESSION' ? 2 : 1;
      const setting = tokens[pos]?.word.toLowerCase();
      if (setting === 'transaction_timeout' && pg < 17) {
        const severity = policy.rules?.DW016 ?? rules.DW016.severity;
        if (severity !== 'off') {
          const rewrite = '-- Use statement_timeout on PostgreSQL 14–16.';
          findings.push({ id: 'DW016', title: rules.DW016.title, severity, line: tokens[0].line, table: 'session', mode: 'NONE', blocked: [], message: 'transaction_timeout requires PostgreSQL 17.', rewrite });
          plans.push(rewrite);
        }
      }
      if (first === 'RESET' && setting === 'all') { session = { ...defaults }; effective = { ...defaults }; }
      if ((setting === 'lock_timeout' || setting === 'statement_timeout') && (!local || tx)) {
        effective[setting] = first === 'RESET' ? null : duration(tokens[pos + 2]?.raw ?? '');
        if (!local) session[setting] = effective[setting];
      }
      continue;
    }
    for (const op of parse(sql, tokens, !!tx, proofs, pg)) {
      const { line, mode, table, issues } = op;
      if (timeline.length >= 10000) throw new SyntaxError('Split migrations larger than 10,000 locks');
      const lock: Lock = { line, mode, table, blocked: op.typeObject ? [] : blocked(mode), start: step, end: step, transaction: !!tx,
        lockTimeout: effective.lock_timeout, statementTimeout: effective.statement_timeout };
      timeline.push(lock);
      if (op.referenced) timeline.push({ ...lock, table: op.referenced, mode: 'SHARE ROW EXCLUSIVE', blocked: blocked('SHARE ROW EXCLUSIVE') });
      if (!effective.lock_timeout) issues.push('DW009');
      if (policy.requireStatementTimeout && !effective.statement_timeout) issues.push('DW019');
      const protectedTable = policy.protectedTables?.find(target => table === '*' || matches(table, target) || (op.referenced && matches(op.referenced, target)));
      if (protectedTable) issues.push('DW017');
      const overrides = tableRules.find(([target]) => matches(table, target))?.[1];
      let include = false;
      for (const id of issues) {
        const rule = rules[id];
        const severity = id === 'DW017' ? 'high' : overrides?.[id] ?? policy.rules?.[id] ?? rule.severity;
        if (severity === 'off') continue;
        const relation = id === 'DW017' ? protectedTable! : table;
        const waiver = waivers.find(w => w.rule === id && matches(relation, w.table) && Date.parse(w.expiresAt) > now!);
        const rewrite = id === 'DW009' ? timeout : id === 'DW019' ? "SET statement_timeout = '15min';" : op.rewrite;
        findings.push({ id, severity, table: relation, line, mode, blocked: lock.blocked, title: rule.title, message: rule.why, rewrite, ...(waiver && { waived: waiver.reason }) });
        if (id === 'DW009') needsTimeout = true;
        else if (id === 'DW019') needsStatement = true;
        else if (rewrite) include = true;
      }
      if (include) plans.push(`-- Line ${line}\n${op.rewrite}`);
    }
  }
  release();
  const failed = findings.some(f => !f.waived && levels.indexOf(f.severity) >= levels.indexOf(policy.failOn ?? 'high'));
  const rewrite = [plans.length ? '-- Run phases separately in a dedicated autocommit session. Review each stop.' : '',
    needsTimeout || plans.length ? timeout : '', needsStatement ? "SET statement_timeout = '15min';" : '', ...plans].filter(Boolean).join('\n\n');
  return { file, pg, statements: step, timeline, findings, rewrite, failed };
}
