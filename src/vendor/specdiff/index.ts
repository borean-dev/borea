import { isObject, list, object, parseOpenAPI, resolver, type Obj } from './parser.ts';
import { policy, rules, type Rule, type Severity } from './rules.ts';
export { parseOpenAPI, resolver, rules, policy };

export interface Change {
  rule: Rule;
  severity: Severity;
  operation: string;
  location: string;
  message: string;
  migration: string;
  waived?: string;
}
export interface Report {
  bump: 'major' | 'minor' | 'patch' | 'none';
  counts: Record<Severity, number>;
  operations: string[];
  changes: Change[];
}
export function summarize(changes: Change[]): Report {
  const counts = { BREAKING: 0, RISKY: 0, COMPATIBLE: 0 };
  let feature = false;
  for (const c of changes) {
    if (c.waived) continue;
    counts[c.severity]++;
    if (c.severity === 'COMPATIBLE' && c.rule !== 'SD025') feature = true;
  }
  const bump = counts.BREAKING ? 'major' : feature ? 'minor' : counts.COMPATIBLE || counts.RISKY ? 'patch' : 'none';
  return { bump, counts, operations: [...new Set(changes.map(c => c.operation))].sort(), changes };
}

const methods = ['delete', 'get', 'head', 'options', 'patch', 'post', 'put', 'trace'];
const empty: Obj = Object.freeze(Object.create(null));
const keys = (a: Obj, b: Obj) => [...new Set([...Object.keys(a), ...Object.keys(b)])].sort();
const own = (o: Obj, k: string) => Object.hasOwn(o, k) ? o[k] : undefined;
function strings(value: unknown) {
  const values = list(value);
  if (!values.every(v => typeof v === 'string')) throw new Error('Expected a list of strings');
  return values;
}
function types(schema: Obj) {
  const set = new Set(typeof schema.type === 'string' ? [schema.type] : strings(schema.type));
  if (!set.size && schema.properties) set.add('object');
  if (!set.size && schema.items) set.add('array');
  if (schema.nullable === true) set.add('null');
  return [...set].sort();
}
function canonical(value: unknown, unordered = false) {
  let visits = 0;
  function visit(v: unknown, depth: number): string {
    if (++visits > 50000 || depth > 120) throw new Error('Value too complex');
    if (Array.isArray(v)) {
      const items = v.map(x => visit(x, depth + 1));
      return '[' + (unordered ? items.sort() : items).join(',') + ']';
    }
    if (isObject(v)) return '{' + Object.keys(v).sort().map(k => JSON.stringify(k) + ':' + visit(v[k], depth + 1)).join(',') + '}';
    return JSON.stringify(v) ?? 'unset';
  }
  return visit(value, 0);
}
type Resolve = (value: unknown) => Obj;
function parameters(path: Obj, op: Obj, resolve: Resolve) {
  const result: Obj = Object.create(null);
  for (const raw of [...list(path.parameters), ...list(op.parameters)]) {
    const p = resolve(raw);
    if (typeof p.name !== 'string' || typeof p.in !== 'string') throw new Error('Invalid parameter');
    result[`${p.in} ${p.in === 'header' ? p.name.toLowerCase() : p.name}`] = p;
  }
  return result;
}
function security(doc: Obj, op: Obj, resolve: Resolve) {
  const requirements = list(op.security ?? doc.security);
  const definitions: Obj = Object.create(null);
  const schemes = object(object(doc.components).securitySchemes);
  for (const requirement of requirements) {
    for (const name of Object.keys(object(requirement))) {
      const { description, ...scheme } = resolve(own(schemes, name));
      definitions[name] = scheme;
    }
  }
  return { requirements: canonical(requirements, true), definitions };
}

export function diff(oldSource: unknown, newSource: unknown, overrides: unknown = {}) {
  const before = parseOpenAPI(oldSource), after = parseOpenAPI(newSource);
  const left = resolver(before), right = resolver(after);
  const changes: Change[] = [], config = policy(overrides);
  let operation = 'API', examined = 0, size = 0;
  function emit(rule: Rule, location: string, detail = '') {
    const [severity, title, migration] = rules[rule];
    const message = detail ? `${title}: ${detail}` : title;
    size += operation.length + location.length + message.length + migration.length;
    if (size > 4_000_000 || changes.length >= 10000) throw new Error('Too many changes');
    changes.push({ rule, severity: config[rule] ?? severity, operation, location, message, migration });
  }
  function metadata(a: Obj, b: Obj, at: string) {
    if (!a.deprecated && b.deprecated) emit('SD015', at);
    if (a.description !== b.description || a.summary !== b.summary || (a.deprecated && !b.deprecated)) emit('SD025', at);
  }
  const stack = new Map<Obj, Set<Obj>>();
  function schema(x: unknown, y: unknown, at: string, request: boolean, depth = 0) {
    if (++examined > 150000 || depth > 100 || at.length > 16000) throw new Error('Schema comparison too complex');
    if (typeof x === 'boolean' || typeof y === 'boolean') {
      if (x !== y) emit(request ? 'SD008' : 'SD009', at, `${canonical(x)} → ${canonical(y)}`);
      return;
    }
    const a = x === undefined ? empty : left(x), b = y === undefined ? empty : right(y);
    let seen = stack.get(a);
    if (seen?.has(b)) return;
    if (!seen) stack.set(a, seen = new Set());
    seen.add(b);
    metadata(a, b, at);
    const oldTypes = types(a), newTypes = types(b);
    if (canonical(oldTypes) !== canonical(newTypes)) {
      const [narrow, wide] = request ? [oldTypes, newTypes] : [newTypes, oldTypes];
      const allows = new Set(wide);
      const compatible = !wide.length || (narrow.length && narrow.every(t => allows.has(t) || (t === 'integer' && allows.has('number'))));
      emit(compatible ? (request ? 'SD018' : 'SD028') : request ? 'SD008' : 'SD009', at, `${oldTypes.join('|') || 'any'} → ${newTypes.join('|') || 'any'}`);
    }
    if (a.format !== b.format) emit('SD026', at, `${canonical(a.format)} → ${canonical(b.format)}`);
    for (const key of ['minLength', 'maxLength', 'minimum', 'maximum', 'minItems', 'maxItems', 'exclusiveMinimum', 'exclusiveMaximum', 'pattern', 'additionalProperties']) {
      const from = a[key], to = b[key];
      if (from === to) continue;
      if (key === 'additionalProperties' && (isObject(from) || isObject(to))) {
        schema(from, to, `${at}.*`, request, depth + 1);
        continue;
      }
      const stricter = key === 'additionalProperties' ? to === false : to !== undefined && (from === undefined || key === 'pattern' || (typeof to === 'boolean' ? to : /max/i.test(key) ? Number(to) < Number(from) : Number(to) > Number(from)));
      emit(request ? stricter ? 'SD010' : 'SD018' : 'SD021', at, `${key} ${canonical(from)} → ${canonical(to)}`);
    }
    if (a.enum || b.enum || 'const' in a || 'const' in b) {
      const values = (s: Obj) => new Set(('const' in s ? [s.const] : list(s.enum)).map(v => canonical(v)));
      const orig = values(a), next = values(b);
      const lost = [...orig].filter(v => !next.has(v)).sort(), added = [...next].filter(v => !orig.has(v)).sort();
      const narrowed = next.size && (!orig.size || lost.length), widened = orig.size && (!next.size || added.length);
      if (request && narrowed) emit('SD011', at, orig.size ? `removed ${lost.join(', ')}` : `allowed ${added.join(', ')}`);
      else if (!request && widened) emit('SD012', at, next.size ? `added ${added.join(', ')}` : 'now unrestricted');
      else if (narrowed || widened) emit(request ? 'SD018' : 'SD028', at, `${[...orig].sort().join(', ')} → ${[...next].sort().join(', ')}`);
    }
    if (a.items !== undefined || b.items !== undefined) schema(a.items, b.items, at + '[]', request, depth + 1);
    for (const key of ['allOf', 'oneOf', 'anyOf']) {
      const orig = list(a[key]), next = list(b[key]);
      if (orig.length !== next.length) emit('SD024', `${at}.${key}`, `${orig.length} → ${next.length} variants`);
      for (let i = 0; i < Math.min(orig.length, next.length); i++) schema(orig[i], next[i], `${at}.${key}[${i}]`, request, depth + 1);
    }
    const ap = object(a.properties), bp = object(b.properties);
    const ar = new Set(strings(a.required)), br = new Set(strings(b.required));
    for (const name of [...new Set([...keys(ap, bp), ...ar, ...br])].sort()) {
      const loc = `${at}.${name}`;
      const hidden = request ? 'readOnly' : 'writeOnly';
      const av = own(ap, name), bv = own(bp, name);
      const had = (av !== undefined || ar.has(name)) && !(isObject(av) && left(av)[hidden]);
      const has = (bv !== undefined || br.has(name)) && !(isObject(bv) && right(bv)[hidden]);
      if (has && request && br.has(name) && (!had || !ar.has(name))) emit('SD004', loc);
      else if (has && !had) emit('SD017', loc);
      else if (had && !has) emit(request ? 'SD019' : 'SD006', loc);
      else if (has && ar.has(name) !== br.has(name)) emit(request ? 'SD018' : br.has(name) ? 'SD028' : 'SD020', loc);
      if (had && has) schema(av, bv, loc, request, depth + 1);
    }
    seen.delete(b);
  }
  function content(a: Obj, b: Obj, at: string, request: boolean) {
    const ac = object(a.content), bc = object(b.content);
    for (const media of keys(ac, bc)) {
      const loc = `${at} ${media}`;
      if (!Object.hasOwn(bc, media)) emit('SD014', loc);
      else if (!Object.hasOwn(ac, media)) emit('SD018', loc);
      else schema(object(ac[media]).schema, object(bc[media]).schema, loc, request);
    }
  }
  for (const group of ['paths', 'webhooks']) {
    const a = object(before[group]), b = object(after[group]);
    for (const path of keys(a, b)) {
      if (path.startsWith('x-')) continue;
      const prev = left(own(a, path)), next = right(own(b, path));
      const label = group === 'paths' ? path : `webhook ${path}`;
      for (const method of methods) {
        if (!(method in prev) && !(method in next)) continue;
        operation = `${method.toUpperCase()} ${label}`;
        if (!(method in next)) { emit(Object.hasOwn(b, path) ? 'SD002' : 'SD001', label); continue; }
        if (!(method in prev)) { emit('SD016', label); continue; }
        const from = object(prev[method]), to = object(next[method]);
        metadata(from, to, 'operation');
        if (from.operationId !== to.operationId) emit('SD023', 'operation', `${canonical(from.operationId)} → ${canonical(to.operationId)}`);
        const sa = security(before, from, left), sb = security(after, to, right);
        if (sa.requirements !== sb.requirements) emit('SD013', 'security', `${sa.requirements} → ${sb.requirements}`);
        for (const name of Object.keys(sa.definitions).sort()) {
          if (Object.hasOwn(sb.definitions, name) && canonical(sa.definitions[name]) !== canonical(sb.definitions[name])) emit('SD027', `security ${name}`);
        }
        const p = parameters(prev, from, left), q = parameters(next, to, right);
        for (const key of keys(p, q)) {
          const x = object(p[key]), y = object(q[key]);
          if (!(key in q)) { emit('SD019', key); continue; }
          if ((y.required || y.in === 'path') && !(x.required || x.in === 'path')) emit('SD003', key);
          else if (!(key in p)) emit('SD017', key);
          else if (x.required && !y.required) emit('SD018', key);
          if (key in p) {
            metadata(x, y, key);
            schema(x.schema, y.schema, key, true);
            content(x, y, key, true);
          }
        }
        const ra = left(from.requestBody), rb = right(to.requestBody);
        if (!ra.required && rb.required) emit('SD005', 'request body');
        else if (ra.required && !rb.required && to.requestBody) emit('SD018', 'request body');
        if (from.requestBody && !to.requestBody) emit('SD019', 'request body');
        else content(ra, rb, 'request', true);
        const responses = object(from.responses), target = object(to.responses);
        for (const code of keys(responses, target)) {
          if (code.startsWith('x-')) continue;
          const loc = `response ${code}`;
          if (!Object.hasOwn(target, code)) emit('SD007', loc);
          else if (!Object.hasOwn(responses, code)) emit('SD022', loc);
          else {
            const x = left(responses[code]), y = right(target[code]);
            metadata(x, y, loc);
            content(x, y, loc, false);
          }
        }
      }
    }
  }
  operation = 'API';
  metadata(object(before.info), object(after.info), 'info');
  return summarize(changes);
}
