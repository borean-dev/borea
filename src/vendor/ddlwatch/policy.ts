import { levels, rules, type Severity, type RuleId } from './rules.ts';
import { canonical } from './lexer.ts';

type Overrides = Partial<Record<RuleId, Severity | 'off'>>;
export interface Policy {
  failOn?: Severity;
  requireStatementTimeout?: boolean;
  rules?: Overrides;
  tables?: Record<string, Overrides>;
  protectedTables?: string[];
}
export interface Waiver { rule: RuleId; table: string; expiresAt: string; reason: string }
export function object(x: unknown): x is Record<string, unknown> { return x !== null && typeof x === 'object' && !Array.isArray(x); }
export function validVersion(x: unknown): x is number { return Number.isInteger(x) && Number(x) >= 14 && Number(x) <= 17; }
export function validTable(x: unknown): x is string { return typeof x === 'string' && x.length > 0 && x.length <= 256 && !/[\x00-\x1f]/.test(x); }
function overrides(x: unknown) {
  return object(x) && Object.entries(x).every(([id, level]) => Object.hasOwn(rules, id) && (level === 'off' || levels.some(l => l === level)));
}
export function policy(input: unknown): Policy {
  if (!object(input) || Object.keys(input).some(k => !['failOn','requireStatementTimeout','rules','tables','protectedTables'].includes(k)) ||
      ('failOn' in input && !levels.some(l => l === input.failOn)) ||
      ('requireStatementTimeout' in input && typeof input.requireStatementTimeout !== 'boolean') ||
      ('rules' in input && !overrides(input.rules)) ||
      ('tables' in input && (!object(input.tables) || !Object.entries(input.tables).every(([table, value]) => validTable(table) && overrides(value)))) ||
      ('protectedTables' in input && (!Array.isArray(input.protectedTables) || !input.protectedTables.every(validTable)))) throw new TypeError('Invalid policy');
  return input;
}
export function matches(table: string, target: string) {
  const t = canonical(table), key = canonical(target);
  return t === key || (!key.includes('.') && t.endsWith('.' + key));
}
