import { rules, type Report } from './index.ts'
export const formats = ['text', 'json', 'rewrite', 'markdown', 'sarif', 'github'] as const
export type Format = typeof formats[number]
function escapeCommand(v: string) {
  return v.replaceAll('%', '%25').replaceAll('\r','%0D').replaceAll('\n','%0A')
}
export function format(report: Report, kind: Format, file = 'policy.json'): string {
  const { findings } = report
  const summary = `IAMLeast: ${findings.length} finding${findings.length === 1 ? '' : 's'}`
  if (kind === 'json' || kind === 'rewrite') return JSON.stringify(kind === 'json' ? report : report.rewrite, null, 2)
  if (kind === 'markdown') return [`## ${summary}`, ...findings.map(f => `### ${f.severity.toUpperCase()} · ${f.id} ${f.title}\nStatement [${f.statement}], line ${f.line}: ${f.message}\n\n**Remediation:** ${f.fix}`), ...report.notes, `### Proposed policy (review before use)\n\n\`\`\`json\n${format(report, 'rewrite').replaceAll('`','\\u0060')}\n\`\`\``].join('\n\n')
  if (kind === 'github') {
    const path = escapeCommand(file).replaceAll(',', '%2C').replaceAll(':','%3A')
    return findings.map(f => `::${['high','critical'].includes(f.severity) ? 'error' : 'warning'} file=${path},line=${f.line},title=IAMLeast ${f.id}::${escapeCommand(`${f.title}: ${f.message} ${f.fix}`)}`).join('\n')
  }
  if (kind === 'sarif') return JSON.stringify({
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json', version: '2.1.0', runs: [{
      tool: { driver: { name: 'IAMLeast', version: '1.0.0', rules: rules.map(r => ({ id: r.id, shortDescription: { text: r.title }, fullDescription: { text: r.risk }, help: { text: r.fix }, properties: { 'security-severity': { critical:'9.5', high:'8.0', medium:'5.0', low:'2.0' }[r.severity] } })) } },
      results: findings.map(f => ({ ruleId: f.id, level: ['critical','high'].includes(f.severity) ? 'error' : 'warning', message: { text: `${f.message} ${f.fix}` }, locations: [{ physicalLocation: { artifactLocation: { uri: file.split('/').map(encodeURIComponent).join('/') }, region: { startLine: f.line } } }] }))
    }]
  }, null, 2)
  return [summary, ...findings.map(f => `${file}:${f.line} ${f.severity.toUpperCase()} ${f.id} ${f.title}\n  ${f.message}\n  ${f.fix}`)].join('\n')
}
