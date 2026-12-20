import type { Report, Finding } from './index.ts';
import { rules } from './rules.ts';
export const formats = ['text','json','markdown','github','sarif'] as const;
export type Format = typeof formats[number];
const level = { high: 'error', medium: 'warning', low: 'notice' };
function summary(f: Finding) {
  return `${f.title} (${f.table}, ${f.mode}; blocks ${f.blocked.join('/') || 'no ordinary reads/writes'}). ${f.message}`;
}
function escapeCommand(value: string) {
  return value.replaceAll('%','%25').replaceAll('\r','%0D').replaceAll('\n','%0A').replaceAll(':','%3A').replaceAll(',','%2C');
}
function md(value: string) {
  return value.replace(/[&<>`|*_[\]\\\r\n]/g, c => `&#${c.charCodeAt(0)};`);
}
export function format(reports: Report[], kind: Format) {
  if (kind === 'json') return JSON.stringify(reports, null, 2);
  if (kind === 'sarif') return JSON.stringify({
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json', version: '2.1.0', runs: [{
      tool: { driver: { name: 'DDLWatch', version: '1.0.0', rules: Object.entries(rules).map(([id,r]) => ({ id, shortDescription: { text: r.title }, help: { text: r.why } })) } },
      results: reports.flatMap(r => r.findings.map(f => ({ ruleId: f.id, level: f.severity === 'low' ? 'note' : level[f.severity],
        message: { text: summary(f) }, locations: [{ physicalLocation: { artifactLocation: { uri: r.file.split('/').map(encodeURIComponent).join('/') }, region: { startLine: f.line } } }],
        properties: { rewrite: f.rewrite }, ...(f.waived && { suppressions: [{ kind: 'external', justification: f.waived }] }) })))
    }]
  }, null, 2);
  return reports.map(r => {
    if (kind === 'github') return r.findings.filter(f => !f.waived).map(f => `::${level[f.severity]} file=${escapeCommand(r.file)},line=${f.line},title=${f.id}::${escapeCommand(summary(f))}`).join('\n');
    if (kind === 'markdown') return `### DDLWatch · ${md(r.file)} · ${r.failed ? 'Fail' : 'Pass'}\n\n` +
      (r.findings.map(f => `- **${f.id} ${f.waived ? 'waived' : f.severity}** L${f.line}: ${md(summary(f))}`).join('\n') || 'No findings.') +
      (r.rewrite ? `\n\n<details><summary>Phased SQL</summary>\n\n<pre>${md(r.rewrite).replaceAll('&#10;', '\n')}</pre>\n</details>` : '');
    return [`${r.file} · PG ${r.pg} · ${r.failed ? 'FAIL' : 'PASS'}`, ...r.findings.map(f => `  L${f.line} ${f.id} ${f.waived ? 'waived' : f.severity} ${summary(f)}`), r.rewrite].filter(Boolean).join('\n');
  }).join('\n\n');
}
