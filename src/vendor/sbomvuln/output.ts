import { rules, vexTemplate, type Audit } from './index'

export const formats = ['text','json','markdown','sarif','github','diff','vex']
const escapeCommand = (s: string) => s.replaceAll('%','%25').replaceAll('\r','%0D').replaceAll('\n','%0A')
const md = (s:string) => s.replace(/[\r\n]/g,' ').replace(/[\\`*_{}\[\]()<>#+.!|@-]/g,'\\$&')
export function render(result: Audit, format: string, file = 'sbom.json') {
  const {findings,score} = result
  const title = `SBOMVuln · ${result.format} ${result.version} · NTIA ${score}% · ${findings.length} findings`
  const level = (s:string) => ['critical','high'].includes(s) ? 'error' : 'warning'
  switch (format) {
    case 'text': return [title,...findings.map(f => `${f.severity.toUpperCase()} ${f.rule} [${f.target}] ${f.message}: ${f.fix}`)].join('\n')
    case 'json': return JSON.stringify(result,null,2)
    case 'markdown': return [`## ${md(title)}`,'','| Severity | Rule | Target | Finding & action |','|---|---|---|---|',...findings.map(f => `| ${f.severity.toUpperCase()} | ${f.rule} | ${md(f.target)} | ${f.message}. ${f.fix} |`)].join('\n')
    case 'github': return findings.map(f => `::${level(f.severity)} file=${escapeCommand(file).replaceAll(':','%3A').replaceAll(',','%2C')},title=${f.rule} ${f.severity}::${escapeCommand(`${f.target}: ${f.message}. ${f.fix}`)}`).join('\n')
    case 'sarif': return JSON.stringify({version:'2.1.0',$schema:'https://json.schemastore.org/sarif-2.1.0.json',runs:[{
      tool:{driver:{name:'SBOMVuln',version:'1.0.0',rules:rules.map(([id,,,title,fix]) => ({id,shortDescription:{text:title},help:{text:fix}}))}},
      results:findings.map(f => ({ruleId:f.rule,level:level(f.severity),message:{text:`${f.target}: ${f.message}. ${f.fix}`},locations:[{physicalLocation:{artifactLocation:{uri:encodeURI(file)},region:{startLine:1}}}]}))
    }]},null,2)
    case 'diff': return ['CycloneDX ↔ SPDX  |  input → comparison',...result.diff.map(d => `${d.cyclonedx} ↔ ${d.spdx}: ${d.value || 'missing'}${d.comparison === undefined ? '' : d.value === d.comparison ? ' (same)' : ' → ' + (d.comparison || 'missing')}`)].join('\n')
    case 'vex': return JSON.stringify({statements:findings.filter(f => f.rule === 'SB010').map(f => ({vulnerability:{name:f.target},products:[],status:'under_investigation'})),
      justificationExample:vexTemplate},null,2)
    default: throw new Error(`Select format: ${formats.join(', ')}`)
  }
}
