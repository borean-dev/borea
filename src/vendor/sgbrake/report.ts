import type { Audit } from './index.ts';
import { rules, type Finding } from './rules.ts';

export const formats = ['text', 'json', 'markdown', 'sarif', 'github', 'csv', 'hardened'] as const;
export type Format = typeof formats[number];

function message(f: Finding) {
  return `${f.title}: ${f.resource} ${f.direction} ${f.protocol}:${f.ports} ${f.source}. ${f.remediation}`;
}

function escapeCommand(value: string) {
  return value.replaceAll('%', '%25').replaceAll('\r', '%0D').replaceAll('\n', '%0A');
}

function csv(value: string) {
  const prefix = /^[\s\u0000-\u001f]*[=+@\-＝＋＠－]|^[\t\r\n]/u.test(value) ? "'" : '';
  return `"${prefix}${value.replaceAll('"', '""')}"`;
}

function markdown(value: string) {
  return value.replace(/[\r\n]/g, ' ').replace(/[^a-zA-Z0-9 .:/_-]/gu, c => `&#${c.codePointAt(0)};`);
}

export function render(report: Audit, format: Exclude<Format, 'hardened'>, file = 'security-groups.tf') {
  const { findings, scanned } = report;
  const summary = `${findings.length} findings across ${scanned} permissions`;
  switch (format) {
    case 'json': return JSON.stringify(report, null, 2);
    case 'text': return [`SGBrake: ${summary}`, ...findings.map(f =>
      `${file}:${f.line} ${f.severity} ${f.id} ${message(f)}`)].join('\n');
    case 'markdown': return [`## SGBrake · ${summary}`, '', `File: ${markdown(file)}`, '',
      '| Rule | Severity | Line | Exposure and remediation |', '| --- | --- | ---: | --- |',
      ...findings.map(f => `| ${f.id} | ${f.severity} | ${f.line} | ${markdown(message(f))} |`)].join('\n');
    case 'csv': return [['Rule', 'Severity', 'File', 'Line', 'Resource', 'Direction', 'Protocol', 'Ports', 'Peer', 'Title', 'Remediation'],
      ...findings.map(f => [f.id, f.severity, file, String(f.line), f.resource, f.direction, f.protocol, f.ports,
        f.source, f.title, f.remediation])].map(row => row.map(csv).join(',')).join('\r\n');
    case 'github': {
      const path = escapeCommand(file).replaceAll(':', '%3A').replaceAll(',', '%2C');
      return findings.map(f => {
        const level = ['critical', 'high'].includes(f.severity) ? 'error' : f.severity === 'medium' ? 'warning' : 'notice';
        return `::${level} file=${path},line=${f.line},title=${f.id}::${escapeCommand(message(f))}`;
      }).join('\n');
    }
    case 'sarif': {
      const uri = file.split('/').map(encodeURIComponent).join('/');
      return JSON.stringify({ $schema: 'https://json.schemastore.org/sarif-2.1.0.json', version: '2.1.0', runs: [{
        tool: { driver: { name: 'SGBrake', rules: rules.map(([id, , title, , detail, fix]) => ({
          id, shortDescription: { text: title }, fullDescription: { text: detail }, help: { text: fix },
        })) } },
        results: findings.map(f => ({ ruleId: f.id, level: f.severity === 'low' ? 'note' : f.severity === 'medium' ? 'warning' : 'error',
          message: { text: message(f) }, locations: [{ physicalLocation: { artifactLocation: { uri }, region: { startLine: f.line } } }],
        })),
      }] }, null, 2);
    }
  }
}
