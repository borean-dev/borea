import { byId, invisible, rules, type Report } from './index.ts';

export const formats = ['text', 'json', 'markdown', 'sarif', 'github'];
export const visible = (s: string) => s.replace(invisible, c => `\\u{${c.codePointAt(0)!.toString(16)}}`);
const safe = (s: string) => s.replace(/[\u0000-\u001f\u007f]/g, '?').replace(invisible, '?');
const property = (s: string) => safe(s).replaceAll('%','%25').replaceAll(',', '%2C').replaceAll(':','%3A');
export function format(report: Report, kind: string, file = 'tools.json') {
  const { findings } = report;
  const summary = `MCPGuard: ${findings.length} findings in ${report.tools} tools across ${report.servers.length} servers`;
  const error = (s: string) => s === 'critical' || s === 'high';
  if (kind === 'json') return JSON.stringify(report, null, 2);
  if (kind === 'sarif') return JSON.stringify({
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json', version: '2.1.0',
    runs: [{ tool: { driver: { name: 'MCPGuard', version: '1.0.0', rules: rules.map(r => ({ id: r.id, shortDescription: { text: r.title }, help: { text: r.fix } })) } },
      results: findings.map(f => ({ ruleId: f.ruleId, level: error(f.severity) ? 'error' : 'warning', message: { text: f.message }, locations: [{ physicalLocation: {
        artifactLocation: { uri: file.split('/').map(encodeURIComponent).join('/') },
        region: { startLine: f.line, startColumn: f.column, endLine: f.endLine, endColumn: f.endColumn }
      } }] })) }]
  }, null, 2);
  if (kind === 'github') return findings.map(f => `::${error(f.severity) ? 'error' : 'warning'} file=${property(file)},line=${f.line},col=${f.column},endLine=${f.endLine},endColumn=${f.endColumn},title=${f.ruleId} ${f.severity.toUpperCase()}::${f.message}`).join('\n');
  if (kind === 'markdown') return [`## ${summary}`, '', '| Severity | Rule | Line | Finding | Remediation |','|---|---|---:|---|---|', ...findings.map(f => `| ${f.severity.toUpperCase()} | ${f.ruleId} | ${f.line}:${f.column} | ${f.message} | ${byId.get(f.ruleId)!.fix} |`)].join('\n');
  if (kind !== 'text') throw Error('Unknown output format');
  return [summary, ...findings.map(f => `${safe(file)}:${f.line}:${f.column} ${f.severity.toUpperCase()} ${f.ruleId} ${f.message} [${safe(f.server)}/${safe(f.tool)}]`)].join('\n');
}
