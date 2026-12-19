import type { Finding, Tool } from './rules.ts'

const home = (tool: Tool) => `https://${tool.toLowerCase()}.borean.dev`
const uri = (file: string) => file.split('/').map(encodeURIComponent).join('/')

function sarif(findings: Finding[]) {
  // CronLint and CertLint both use the CL prefix.
  const rules = new Map<string, object>()
  const results = findings.map(f => {
    const id = `${f.tool}/${f.ruleId}`
    const level = f.severity === 'low' ? 'note' : f.severity === 'medium' ? 'warning' : 'error'
    if (!rules.has(id)) rules.set(id, {
      id, shortDescription: { text: f.message }, helpUri: home(f.tool), help: { text: f.fix },
      defaultConfiguration: { level }, properties: { severity: f.severity, tool: f.tool, ruleId: f.ruleId },
    })
    return {
      ruleId: id, level, message: { text: `${f.message} ${f.fix}` },
      locations: [{ physicalLocation: { artifactLocation: { uri: uri(f.file) }, region: { startLine: f.line } } }],
    }
  })
  return JSON.stringify({
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json', version: '2.1.0',
    runs: [{ tool: { driver: { name: 'Borea', informationUri: 'https://borean.dev', rules: [...rules.values()] } }, results }],
  })
}

function markdown(findings: Finding[], repo?: string) {
  const rows = [`## Borea: ${findings.length} finding${findings.length === 1 ? '' : 's'}`]
  const groups = new Map<Tool, Finding[]>()
  for (const f of findings) {
    if (!groups.has(f.tool)) groups.set(f.tool, [])
    groups.get(f.tool)!.push(f)
  }
  for (const [tool, group] of groups) {
    rows.push('', `### [${tool}](${home(tool)})`, '', '| Severity | Rule | Location | Risk | Fix |', '| --- | --- | --- | --- | --- |')
    for (const f of group) {
      const label = `\`${f.file.replace(/[\x00-\x1f`|]/g, encodeURIComponent)}:${f.line}\``
      const where = repo ? `[${label}](${repo}/${uri(f.file).replaceAll('(', '%28').replaceAll(')', '%29')}#L${f.line})` : label
      rows.push(`| ${f.severity} | \`${f.ruleId}\` | ${where} | ${f.message} | ${f.fix} [Fix ↗](${home(tool)}) |`)
    }
  }
  return rows.join('\n')
}

export function format(findings: Finding[], kind = 'text', repo?: string): string {
  switch (kind) {
    case 'json': return JSON.stringify(findings, null, 2)
    case 'sarif': return sarif(findings)
    case 'markdown': return markdown(findings)
    case 'pr-comment': return markdown(findings, repo)
    case 'text': return findings.length ? findings.map(f => `${f.file}:${f.line} ${f.severity} ${f.tool} ${f.ruleId} ${f.message} Fix: ${f.fix}`).join('\n') : 'No findings.'
    default: throw Error('Expected --format text, json, sarif, markdown or pr-comment.')
  }
}
