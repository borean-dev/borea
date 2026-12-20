import { kind, parseConfig, parseHba } from './config.ts';
import { sqlAudit, type Report, type Change } from './sql.ts';
import { rules, levels, type Finding, type Source } from './rules.ts';
export { parseConfig, parseHba } from './config.ts';
export { parseSql } from './sql.ts';
export * from './rules.ts';

export function audit(files: Source[]) {
  const findings: Finding[] = [];
  const hardened = files.map(f => ({ ...f }));
  const edits: Change[][] = files.map(() => []);
  const sql: number[] = [];
  const types = files.map(kind);
  const report: Report = (file, line, ruleId, fix) => {
    const { severity, title } = rules[ruleId];
    findings.push({ ruleId, severity, title, path: files[file].path, line, fix });
  };
  let hasHba = false, restricted = true;
  for (const [i, file] of files.entries()) {
    if (types[i] !== 'hba') continue;
    const lines = file.content.split('\n');
    for (const row of parseHba(file.content)) {
      hasHba = true;
      if (row.method === 'reject') continue;
      const { line, method, fields, index, wide, address, type } = row;
      const plain = ['host', 'hostnossl', 'hostnogssenc'].includes(type) && !row.loopback;
      const weak = ['trust', 'md5', 'password'].includes(method);
      if (!weak && !wide && !plain) continue;
      if (plain || wide && type === 'host') fields[0] = 'hostssl';
      if (weak) fields[index] = 'scram-sha-256';
      if (wide) {
        restricted = false;
        fields.splice(3, row.mask ? 2 : 1, address.includes(':') ? '::1/128' : '127.0.0.1/32');
      }
      const fix = fields.join(' ');
      if (weak) report(i, line, method === 'trust' ? 'PG001' : 'PG002', fix);
      if (plain) report(i, line, 'PG003', fix);
      if (wide) report(i, line, 'PG004', fix);
      lines[line - 1] = fix;
    }
    hardened[i].content = lines.join('\n');
  }
  for (const [i, file] of files.entries()) {
    if (types[i] === 'sql') sql.push(i);
    if (types[i] !== 'config') continue;
    const settings = parseConfig(file.content);
    const tls = /^(on|true|yes|1)$/.test(settings.get('ssl')?.value ?? '');
    const lines = file.content.split('\n');
    for (const [key, { line, value }] of settings) {
      const off = /^(off|false|no|0)$/.test(value);
      let id: 'PG005' | 'PG006' | 'PG007' | 'PG008';
      let replacement = 'on';
      if (key === 'ssl' && off) id = 'PG005';
      else if (key === 'password_encryption' && value === 'md5') { id = 'PG006'; replacement = "'scram-sha-256'"; }
      else if (key === 'listen_addresses' && value.split(',').some(x => ['*', '0.0.0.0', '::'].includes(x.trim())) && !(tls && hasHba && restricted)) {
        id = 'PG007'; replacement = "'localhost'";
      } else if (['log_connections', 'log_disconnections'].includes(key) && off) id = 'PG008';
      else continue;
      const fix = `${key} = ${replacement}`;
      lines[line - 1] = fix;
      report(i, line, id, fix);
    }
    hardened[i].content = lines.join('\n');
  }
  sqlAudit(files, sql, report, edits);
  for (const i of sql) {
    if (!edits[i].length) continue;
    const content = files[i].content;
    let result = '', pos = 0;
    for (const edit of edits[i].sort((a, b) => a.start - b.start)) {
      result += content.slice(pos, edit.start) + edit.text;
      pos = edit.end;
    }
    hardened[i].content = result + content.slice(pos);
  }
  findings.sort((a, b) => levels[b.severity] - levels[a.severity] || a.line - b.line || a.ruleId.localeCompare(b.ruleId));
  return { findings, hardened };
}
