import { parseProto, type Schema, type Field, type Declaration, type Rpc } from './parser.ts';
import { rules, type Rule } from './rules.ts';

export type Severity = 'breaking' | 'risky' | 'compatible';
export type Finding = {
  rule: Rule | 'ADD' | 'RESERVED';
  severity: Severity;
  path: string;
  message: string;
  line: number;
  fix: string;
};
export type Report = {
  summary: Record<Severity, number>;
  findings: Finding[];
  matrix: { path: string; before: string; after: string; status: Severity | 'unchanged' }[];
};
export function fails(report: Pick<Report, 'summary'>, threshold: 'breaking' | 'risky' = 'breaking') {
  return report.summary.breaking > 0 || (threshold === 'risky' && report.summary.risky > 0);
}
function reserved(d: Declaration, start: number, end = start) {
  let low = 0,
    high = d.ranges.length;
  while (low < high) {
    const mid = (low + high) >>> 1;
    if (d.ranges[mid].start <= start) low = mid + 1;
    else high = mid;
  }
  return low > 0 && d.ranges[low - 1].end >= end;
}
const scalars: Record<string, number> = {
  bool: 0,
  int32: 0,
  int64: 0,
  uint32: 0,
  uint64: 0,
  sint32: 0,
  sint64: 0,
  fixed64: 1,
  sfixed64: 1,
  double: 1,
  string: 2,
  bytes: 2,
  fixed32: 5,
  sfixed32: 5,
  float: 5,
};
const wireNames = ['varint', '64-bit', 'length-delimited', '', '', '32-bit'];
function resolve(s: Schema, scope: string, name: string) {
  if (Object.hasOwn(scalars, name)) return name;
  const absolute = name.startsWith('.');
  const bare = absolute ? name.slice(1) : name;
  if (!absolute) {
    while (scope) {
      const local = scope + '.' + bare;
      if (s.types.has(local)) return local;
      const dot = scope.lastIndexOf('.');
      scope = dot < 0 ? '' : scope.slice(0, dot);
    }
  }
  return s.package && bare.startsWith(s.package + '.') ? bare.slice(s.package.length + 1) : bare;
}
function describe(s: Schema, owner: string, f: Field) {
  const type = resolve(s, owner, f.type);
  const wire = f.key
    ? 2
    : Object.hasOwn(scalars, type)
      ? scalars[type]
      : s.types.get(type)?.kind === 'enum'
        ? 0
        : 2;
  const packable = f.label === 'repeated' && wire !== 2;
  const packed = packable && (f.options.get('packed') ?? String(s.syntax === 'proto3')) === 'true';
  const display = f.key
    ? `map<${f.key},${f.type}>`
    : [f.oneof ? 'oneof ' + f.oneof : f.label, f.type].filter(Boolean).join(' ');
  return { type, wire, text: `${display} · ${packed ? 'packed ' : ''}${wireNames[wire]}` };
}
function signature(s: Schema, rpc: Rpc) {
  const input = resolve(s, '', rpc.request),
    output = resolve(s, '', rpc.response);
  return `(${rpc.clientStream ? 'stream ' : ''}${input}) returns (${rpc.serverStream ? 'stream ' : ''}${output})`;
}
export function diffProto(oldSource: string, newSource: string): Report {
  const old = parseProto(oldSource),
    next = parseProto(newSource);
  const report: Report = { summary: { breaking: 0, risky: 0, compatible: 0 }, findings: [], matrix: [] };
  function add(
    rule: Finding['rule'],
    path: string,
    line: number,
    message: string,
    severity: Severity = 'breaking',
  ) {
    const fix = rule === 'ADD' || rule === 'RESERVED' ? '' : rules[rule][1];
    report.findings.push({ rule, path, line, message, severity, fix });
    report.summary[severity]++;
  }
  if (old.package !== next.package)
    add('PD011', 'package', next.packageLine, `${old.package || '(root)'} → ${next.package || '(root)'}`);
  for (const [name, d] of old.types) {
    const n = next.types.get(name);
    if (!n || n.kind !== d.kind) {
      if (d.kind === 'message') add('PD001', name, 1, 'Message removed');
      else add('PD007', name, 1, 'Enum and its values removed');
      continue;
    }
    for (const { start, end } of d.ranges) {
      if (!reserved(n, start, end))
        add(
          'PD013',
          name,
          n.line,
          `Reservation ${start}${start === end ? '' : ' to ' + end} no longer fully covered`,
        );
    }
    for (const key of d.reservedNames.keys())
      if (!n.reservedNames.has(key)) add('PD013', name, n.line, `Reserved name ${key} dropped`);
    for (const [key, v] of d.values) {
      const nv = n.values.get(key);
      if (nv?.number !== v.number)
        add(
          'PD007',
          name + '.' + key,
          nv?.line ?? n.line,
          nv ? `Enum number ${v.number} → ${nv.number}` : `Enum value ${v.number} removed`,
        );
    }
  }
  for (const [name, n] of next.types) {
    const prev = old.types.get(name),
      d = prev?.kind === n.kind ? prev : undefined;
    if (!d) add('ADD', name, n.line, `New ${n.kind}`, 'compatible');
    function conflict(key: string, number: number, line: number) {
      if (
        reserved(n, number) ||
        n.reservedNames.has(key) ||
        (d && (reserved(d, number) || d.reservedNames.has(key)))
      ) {
        add('PD013', name + '.' + key, line, `Tag ${number} or name ${key} conflicts with a reservation`);
        return true;
      }
      return false;
    }
    for (const [key, v] of n.values) {
      if (!conflict(key, v.number, v.line) && d && !d.values.has(key))
        add('ADD', name + '.' + key, v.line, `Enum value ${v.number} added`, 'compatible');
    }
    if (d)
      for (const [tag, f] of d.fields) {
        if (n.fields.has(tag)) continue;
        const safe = reserved(n, tag),
          path = `${name}.${f.name} #${tag}`;
        const status = safe ? 'compatible' : 'breaking';
        add(
          safe ? 'RESERVED' : 'PD002',
          path,
          n.line,
          safe ? 'Removed; number reserved' : 'Removed without reserving the tag',
          status,
        );
        report.matrix.push({
          path,
          before: describe(old, name, f).text,
          after: safe ? 'reserved' : 'removed',
          status,
        });
      }
    for (const [tag, g] of n.fields) {
      const f = d?.fields.get(tag),
        path = `${name}.${g.name} #${tag}`;
      const after = describe(next, name, g),
        before = f && describe(old, name, f);
      const { breaking, risky, compatible } = report.summary;
      const violation = conflict(g.name, tag, g.line);
      const required = next.syntax === 'proto2' && g.label === 'required' && f?.label !== 'required';
      if (required && d) add('PD014', path, g.line, 'Old writers cannot supply a required field');
      if (!f || !before) {
        if (d && !violation && !required) add('ADD', path, g.line, 'New field on a fresh tag', 'compatible');
      } else {
        if (f.name !== g.name)
          add('PD003', path, g.line, `Tag ${tag} reassigned from ${f.name} to ${g.name}`);
        if (f.key && g.key) {
          if (f.key !== g.key || before.type !== after.type)
            add('PD015', path, g.line, `${before.text} → ${after.text}`);
        } else if (!f.key && !g.key && (before.type !== after.type || before.wire !== after.wire)) {
          add(
            'PD004',
            path,
            g.line,
            `${before.text} → ${after.text}`,
            before.wire === after.wire ? 'risky' : 'breaking',
          );
        }
        if (f.label !== g.label && !required) {
          const presence =
            !['repeated', 'map', 'required'].includes(f.label) &&
            !['repeated', 'map', 'required'].includes(g.label);
          add(
            'PD005',
            path,
            g.line,
            `${f.label || 'singular'} → ${g.label || 'singular'}`,
            presence ? 'risky' : 'breaking',
          );
        }
        if (f.oneof !== g.oneof)
          add('PD006', path, g.line, `Oneof: ${f.oneof || 'none'} → ${g.oneof || 'none'}`);
        if (f.jsonName !== g.jsonName)
          add('PD012', path, g.line, `JSON: ${f.jsonName} → ${g.jsonName}`, 'risky');
      }
      const status =
        report.summary.breaking > breaking
          ? 'breaking'
          : report.summary.risky > risky
            ? 'risky'
            : !f || report.summary.compatible > compatible
              ? 'compatible'
              : 'unchanged';
      report.matrix.push({ path, before: before?.text ?? 'Not present', after: after.text, status });
    }
  }
  for (const [name, s] of old.services) {
    const service = next.services.get(name);
    if (!service) {
      add('PD008', name, 1, 'Service removed');
      continue;
    }
    for (const [key, rpc] of s.methods) {
      const method = service.methods.get(key),
        path = name + '.' + key;
      if (!method) {
        add('PD009', path, service.line, 'RPC removed');
        continue;
      }
      const a = signature(old, rpc),
        b = signature(next, method);
      if (a !== b) add('PD010', path, method.line, `${a} → ${b}`);
    }
  }
  for (const [name, s] of next.services) {
    const prev = old.services.get(name);
    if (!prev) add('ADD', name, s.line, 'New service', 'compatible');
    else
      for (const [key, rpc] of s.methods)
        if (!prev.methods.has(key)) add('ADD', name + '.' + key, rpc.line, 'New RPC', 'compatible');
  }
  return report;
}
