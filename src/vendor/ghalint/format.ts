import { rules, type Report, type Finding } from './index.ts'
export const formats = ['text','json','markdown','sarif','annotations','yaml']
const blocking = (f: Finding) => f.severity === 'high' || f.severity === 'critical'
function escapeCommand(s: string) { return s.replaceAll('%','%25').replaceAll('\r','%0D').replaceAll('\n','%0A') }
export function format(reports: Report[], type: string) {
  if (type === 'json') return JSON.stringify(reports.length === 1 ? reports[0] : reports,null,2)
  if (type === 'yaml') return reports.map(r => r.hardened.trimEnd()).join('\n---\n')
  if (type === 'sarif') return JSON.stringify({
    $schema:'https://json.schemastore.org/sarif-2.1.0.json', version:'2.1.0', runs:[{
      tool:{ driver:{ name:'GHALint',version:'1.0.0',rules:Object.entries(rules).map(([id,[severity,title,scenario,fix]]) => ({
        id,shortDescription:{text:title},fullDescription:{text:scenario},help:{text:fix},properties:{tags:['security',severity]}
      })) } },
      results:reports.flatMap(r => r.findings.map(f => ({
        ruleId:f.rule, level:blocking(f)?'error':'warning',message:{text:`${f.title}. ${f.scenario} ${f.fix}`},
        locations:[{physicalLocation:{ artifactLocation:{uri:r.file.split('/').map(encodeURIComponent).join('/')},region:{startLine:f.line} }}]
      })))
    }]
  },null,2)
  if (type === 'annotations' || type === 'github') return reports.flatMap(r => r.findings.map(f => {
    const file = escapeCommand(r.file).replaceAll(':','%3A').replaceAll(',','%2C')
    return `::${blocking(f)?'error':'warning'} file=${file},line=${f.line},title=${f.rule} ${f.title}::${escapeCommand(f.scenario+' '+f.fix)}`
  })).join('\n')
  if (type === 'markdown') return reports.map(r => `## GHALint · ${r.findings.length} findings\n\n\`${r.file.replace(/[`\r\n]/g,'_')}\`\n\n`+r.findings.map(f => `- **${f.severity.toUpperCase()} ${f.rule}** · L${f.line}: ${f.title}\n  ${f.scenario} **Fix:** ${f.fix}`).join('\n')).join('\n\n')
  if (type !== 'text') throw new Error('Unknown format. Choose '+formats.join(', '))
  return reports.map(r => r.findings.length ? r.findings.map(f => `${r.file}:${f.line} ${f.severity.toUpperCase()} ${f.rule} ${f.title}: ${f.fix}`).join('\n') : `${r.file}: no findings`).join('\n')
}
