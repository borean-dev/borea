import { rules, type Report } from './index.ts'
export const formats = ['text', 'json', 'markdown', 'sarif', 'annotations', 'csv']
export function format(report: Report, style = 'text', file = 'zone.txt'): string {
  const { findings, domain, lookups } = report
  const title = `DMARCLint · ${domain} · ${findings.length} findings · SPF ${lookups}/10 lookups`
  const severity = (s: string) => ['critical','high'].includes(s) ? 'error' : s === 'medium' ? 'warning' : 'note'
  if (style === 'json') return JSON.stringify(report, null, 2)
  if (style === 'sarif') return JSON.stringify({
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json', version: '2.1.0',
    runs: [{ tool: { driver: { name: 'DMARCLint', version: '1.0.0', rules: rules.map(r => ({ id: r.id, shortDescription: { text: r.title }, help: { text: r.fix } })) } },
      results: findings.map(f => ({ ruleId: f.id, level: severity(f.severity), message: { text: `${f.owner}: ${f.message}. ${f.fix}` }, locations: [{ physicalLocation: { artifactLocation: { uri: encodeURI(file) }, region: { startLine: f.line } } }] })) }]
  }, null, 2)
  if (style === 'csv') {
    const cell = (s: string) => `"${/^(?:[\t\r\n]|\s*[=+@-])/.test(s) ? "'" : ''}${s.replaceAll('"','""')}"`
    return [['rule','severity','owner','line','message','fix'], ...findings.map(f => [f.id, f.severity, f.owner, String(f.line), f.message, f.fix])].map(row => row.map(cell).join(',')).join('\r\n')
  }
  if (style === 'markdown') {
    const escape = (s: string) => s.replace(/[\\|`*_<>\[\]]/g, '\\$&').replace(/[\r\n]/g, ' ')
    return [`## ${escape(title)}`, '', '| Risk | Rule | Owner : line | Finding | Remediation |','|---|---|---|---|---|', ...findings.map(f => `| ${f.severity.toUpperCase()} | ${f.id} | ${escape(f.owner)} : ${f.line} | ${escape(f.message)} | ${escape(f.fix)} |`)].join('\n')
  }
  if (style === 'annotations' || style === 'github') {
    const escape = (s: string) => s.replaceAll('%','%25').replaceAll('\r','%0D').replaceAll('\n','%0A')
    return findings.map(f => `::${severity(f.severity) === 'note' ? 'notice' : severity(f.severity)} file=${escape(file).replaceAll(':','%3A').replaceAll(',','%2C')},line=${f.line},title=${f.id}::${escape(`${f.owner}: ${f.message}. ${f.fix}`)}`).join('\n')
  }
  if (style !== 'text') throw new Error(`Unknown format. Choose ${formats.join(', ')}`)
  return [title, ...report.keys.map(k => `DKIM ${k.owner}: ${k.algorithm} ${k.bits ? `${k.bits} bits` : '(modulus not measured)'}`), ...report.bimi.map(v => `BIMI: ${v}`), ...findings.map(f => `${file}:${f.line} ${f.severity.toUpperCase()} ${f.id} ${f.owner} ${f.message}\n  ${f.fix}`)].join('\n')
}
