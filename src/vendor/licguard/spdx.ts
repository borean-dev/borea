import licenses from './licenses.json';
import exceptions from './exceptions.json';

export class InputError extends Error {}
export const disclaimer = 'Technical license metadata & SPDX analysis, not legal advice.';
export const presets = ['commercial-strict', 'saas-no-agpl', 'permissive-only'] as const;
export type Preset = (typeof presets)[number];
export interface Approval {
  name: string;
  version: string;
  license: string;
  expires: string;
}
export interface Policy {
  preset: Preset;
  allow: string[];
  deny: string[];
  exceptions: Approval[];
}
type Expression =
  | { op: 'license'; id: string; exception?: string }
  | { op: 'AND' | 'OR'; left: Expression; right: Expression };
const ids = new Map(licenses.map((id) => [id.toLowerCase(), id]));
const exceptionIds = new Map(exceptions.map((id) => [id.toLowerCase(), id]));
const ref = /^(?:DocumentRef-[A-Za-z0-9.-]+:)?LicenseRef-[A-Za-z0-9.-]+$/;
function invalid(): never {
  throw new InputError('Invalid SPDX license expression');
}
export function parse(source: string): Expression {
  if (typeof source !== 'string' || source.length > 4096) invalid();
  const tokens = source.match(/[^\s()]+|[()]/g) ?? [];
  if (tokens.length > 512) invalid();
  let i = 0;
  function primary(): Expression {
    const token = tokens[i++];
    if (token === '(') {
      const expr = or();
      if (tokens[i++] !== ')') invalid();
      return expr;
    }
    if (!token) invalid();
    const plus = token.endsWith('+');
    const id = ref.test(token) ? token : ids.get((plus ? token.slice(0, -1) : token).toLowerCase());
    if (!id) invalid();
    let exception: string | undefined;
    if (tokens[i] === 'WITH') {
      i++;
      exception = exceptionIds.get(tokens[i++]?.toLowerCase());
      if (!exception) invalid();
    }
    return { op: 'license', id: id + (plus ? '+' : ''), exception };
  }
  function and() {
    let left = primary();
    while (tokens[i] === 'AND') {
      i++;
      left = { op: 'AND', left, right: primary() };
    }
    return left;
  }
  function or() {
    let left = and();
    while (tokens[i] === 'OR') {
      i++;
      left = { op: 'OR', left, right: and() };
    }
    return left;
  }
  const expr = or();
  if (i !== tokens.length) invalid();
  return expr;
}
function atom(e: Extract<Expression, { op: 'license' }>) {
  return e.exception ? `${e.id} WITH ${e.exception}` : e.id;
}
function format(e: Expression): string {
  return e.op === 'license' ? atom(e) : `(${format(e.left)} ${e.op} ${format(e.right)})`;
}
function rules(value: unknown) {
  if (value === undefined) return [];
  if (!Array.isArray(value) || value.length > 256)
    throw new InputError('Expected up to 256 license rules');
  return value.map((s) => {
    const e = parse(s);
    if (e.op !== 'license') throw new InputError('Use one license per rule');
    return atom(e);
  });
}
export function policy(input: unknown = 'commercial-strict'): Policy {
  const p = typeof input === 'string' ? { preset: input } : (input as Policy);
  if (!p || !presets.includes(p.preset as Preset)) throw new InputError('Unknown policy preset');
  const approvals = 'exceptions' in p ? p.exceptions : [];
  if (!Array.isArray(approvals) || approvals.length > 500)
    throw new InputError('Expected up to 500 exceptions');
  return {
    preset: p.preset as Preset,
    allow: rules('allow' in p ? p.allow : undefined),
    deny: rules('deny' in p ? p.deny : undefined),
    exceptions: approvals.map((a) => {
      if (
        !a ||
        ![a.name, a.version, a.license, a.expires].every(
          (v) => typeof v === 'string' && v.length && v.length <= 512,
        ) ||
        !/^\d{4}-\d\d-\d\d(?:T\d\d:\d\d:\d\d(?:\.\d+)?Z)?$/.test(a.expires) ||
        !Number.isFinite(Date.parse(a.expires)) ||
        new Date(a.expires).toISOString().slice(0, 10) !== a.expires.slice(0, 10)
      )
        throw new InputError('Exceptions require name, version, license and UTC expiry');
      return { name: a.name, version: a.version, license: a.license, expires: a.expires };
    }),
  };
}
const permissive = new Set(
  'MIT Apache-2.0 ISC BSD-2-Clause BSD-3-Clause Unlicense CC0-1.0 0BSD Zlib BlueOak-1.0.0 Python-2.0 BSL-1.0 WTFPL'.split(
    ' ',
  ),
);
function family(id: string) {
  if (permissive.has(id)) return 'permissive';
  if (/^(MPL|LGPL|EPL|CDDL)-/.test(id)) return 'weak copyleft';
  if (/^GPL-/.test(id)) return 'strong copyleft';
  if (/^AGPL-/.test(id)) return 'network copyleft';
  if (id === 'SSPL-1.0' || id === 'BSL-1.1') return 'source available';
  if (id === 'CC-BY-4.0') return 'attribution';
  return 'manual review';
}
interface Decision {
  allowed: boolean;
  reason: string;
  expression?: string;
}
function evaluate(e: Expression, p: Policy): Decision {
  if (e.op !== 'license') {
    const a = evaluate(e.left, p),
      b = evaluate(e.right, p);
    return {
      allowed: e.op === 'AND' ? a.allowed && b.allowed : a.allowed || b.allowed,
      reason: `(${a.reason} ${e.op} ${b.reason})`,
    };
  }
  const name = atom(e),
    group = family(e.id.replace(/\+$/, ''));
  const matches = (list: string[]) => list.includes(e.id) || list.includes(name);
  const denied = matches(p.deny),
    granted = matches(p.allow);
  const allowed =
    !denied &&
    (granted ||
      group === 'permissive' ||
      (p.preset !== 'permissive-only' && ['weak copyleft', 'attribution'].includes(group)) ||
      (p.preset === 'saas-no-agpl' && group === 'strong copyleft'));
  return {
    allowed,
    reason: `${name}: ${allowed ? 'allow' : 'block'} (${denied ? 'deny rule' : granted ? 'allow rule' : group})`,
  };
}
export function explain(source: string, p: Policy): Decision {
  let expr: Expression;
  try {
    expr = parse(source);
  } catch (err) {
    if (!(err instanceof InputError)) throw err;
    return {
      allowed: false,
      reason:
        source === 'NOASSERTION'
          ? 'Missing license metadata'
          : 'Invalid or unrecognized SPDX expression',
    };
  }
  return { ...evaluate(expr, p), expression: format(expr) };
}
