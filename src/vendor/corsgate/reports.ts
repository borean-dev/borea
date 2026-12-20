import { rules, type Report } from './index.ts'
export const formats = ['text', 'json', 'markdown', 'sarif', 'github', 'nginx', 'express', 'caddy']
export function format(report: Report, kind: string, file = 'cors.json'): string {
  const { findings, highest, rewrites } = report
  if (kind === 'json') return JSON.stringify(report, null, 2)
  if (kind === 'express' || kind === 'nginx' || kind === 'caddy') return rewrites[kind]
  const heading = `CORSGate · ${findings.length} findings · highest: ${highest}`
  if (kind === 'sarif') return JSON.stringify({
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json', version: '2.1.0',
    runs: [{ tool: { driver: { name: 'CORSGate', version: '1.0.0', rules: rules.map(r => ({ id: r.id, shortDescription: { text: r.title }, help: { text: r.fix } })) } },
      results: findings.map(f => ({ ruleId: f.id, level: ['critical','high'].includes(f.severity) ? 'error' : 'warning',
        message: { text: `${f.title}. Origin: ${f.origin}. ${f.fix}` }, locations: [{ physicalLocation: { artifactLocation: { uri: encodeURI(file) }, region: { startLine: f.line } } }] })) }]
  }, null, 2)
  if (kind === 'github') {
    const escape = (s: string) => s.replaceAll('%','%25').replaceAll('\r','%0D').replaceAll('\n','%0A')
    const property = (s: string) => escape(s).replaceAll(':','%3A').replaceAll(',','%2C')
    return findings.map(f => `::${['high','critical'].includes(f.severity) ? 'error' : 'warning'} file=${property(file)},line=${f.line},title=${f.id} ${property(f.title)}::${escape(`${f.severity}: ${f.fix} Origin: ${f.origin}`)}`).join('\n')
  }
  if (kind === 'markdown') return [`## ${heading}`, ...findings.map(f => `**${f.severity.toUpperCase()} ${f.id} · ${f.title}** (line ${f.line})  \n${f.matched ? 'Matched' : 'Test'} Origin: \`${f.origin.replace(/[`<>\r\n]/g, '')}\`  \n${f.fix}`)].join('\n\n')
  if (kind !== 'text') throw Error(`Expected format: ${formats.join(', ')}`)
  return [heading, ...findings.map(f => `${file}:${f.line} ${f.id} ${f.severity.toUpperCase()} ${f.title}\n  ${f.matched ? 'Matched' : 'Test'} Origin: ${f.origin}\n  ${f.fix}`)].join('\n')
}
