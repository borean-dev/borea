import { rules, type Change, type Report } from './index.ts';

function markdownText(s: string) {
  return s.replace(/[\r\n\t]/g, ' ').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/[\\`*_{}[\]()|~]/g, '\\$&');
}
export function markdown(report: Report, brand = 'SpecDiff') {
  const { bump, counts, changes } = report;
  const rows = changes.map(c => `| ${c.waived ? 'WAIVED' : c.severity} · ${c.rule} | ${markdownText(c.operation)} | ${markdownText(c.location)} | ${markdownText(c.message)} | ${markdownText(c.migration + (c.waived ? ` Approval: ${c.waived}` : ''))} |`);
  return [`## ${markdownText(brand)}: ${bump.toUpperCase()}`, '', `${counts.BREAKING} breaking · ${counts.RISKY} risky · ${counts.COMPATIBLE} compatible`, '', '### Consumer migration notes', '', ...(rows.length ? ['| Impact | Operation | Location | Change | Migration |', '| --- | --- | --- | --- | --- |', ...rows] : ['No contract changes.'])].join('\n');
}
function message(c: Change) {
  return `${c.operation} · ${c.location}: ${c.message}. ${c.migration}`;
}
export function sarif(report: Report, file: string) {
  const ids = [...new Set(report.changes.map(c => c.rule))].sort();
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json', version: '2.1.0',
    runs: [{ tool: { driver: { name: 'SpecDiff', semanticVersion: '1.0.0', rules: ids.map(id => ({ id, shortDescription: { text: rules[id][1] }, help: { text: rules[id][2] } })) } },
      results: report.changes.map(c => ({ ruleId: c.rule, level: c.severity === 'BREAKING' ? 'error' : c.severity === 'RISKY' ? 'warning' : 'note', message: { text: message(c) },
        locations: [{ physicalLocation: { artifactLocation: { uri: file.split('/').map(encodeURIComponent).join('/') } }, logicalLocations: [{ name: c.operation, fullyQualifiedName: `${c.operation} ${c.location}` }] }],
        ...(c.waived ? { suppressions: [{ kind: 'external', justification: c.waived }] } : {}) })) }],
  };
}
function escapeCommand(s: string) {
  return s.replaceAll('%', '%25').replaceAll('\r', '%0D').replaceAll('\n', '%0A');
}
export function format(report: Report, kind: string, file = 'openapi.yaml') {
  switch (kind) {
    case 'json': return JSON.stringify(report, null, 2);
    case 'sarif': return JSON.stringify(sarif(report, file), null, 2);
    case 'markdown': return markdown(report);
    case 'github': {
      const path = escapeCommand(file).replaceAll(':', '%3A').replaceAll(',', '%2C');
      return report.changes.map(c => `::${c.waived ? 'notice' : c.severity === 'BREAKING' ? 'error' : c.severity === 'RISKY' ? 'warning' : 'notice'} file=${path},title=SpecDiff ${c.rule}::${escapeCommand(message(c))}`).join('\n');
    }
    case 'text': return [`SpecDiff: ${report.bump.toUpperCase()} - ${report.counts.BREAKING} breaking, ${report.counts.RISKY} risky, ${report.counts.COMPATIBLE} compatible`, ...report.changes.map(c => `${c.severity} ${c.rule} ${message(c).replace(/[\x00-\x1f]/g, ' ')}`)].join('\n');
    default: throw new Error('Unknown output format');
  }
}
