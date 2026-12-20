import { rules, type Report } from './index.ts'

const md = (value: string) => value.replace(/[\\`*_[\]|<>]/g, '\\$&').replace(/[\r\n]+/g, ' ')
const command = (value: string) => value.replaceAll('%', '%25').replaceAll('\r', '%0D').replaceAll('\n', '%0A')
export const formats = ['text', 'json', 'markdown', 'sarif', 'github']
export function format(report: Report, type: string): string {
  const { jobs, findings } = report
  if (type === 'json') return JSON.stringify(report, null, 2)
  if (type === 'sarif') return JSON.stringify({ version: '2.1.0', runs: [{
    tool: { driver: { name: 'CronLint', version: '1.0.0', rules: Object.entries(rules).map(([id, [title, text]]) => ({ id, shortDescription: { text: title }, help: { text } })) } },
    results: findings.map(f => {
      const job = jobs[f.job]
      return { ruleId: f.code, level: f.severity, message: { text: `${rules[f.code][0]}: ${f.message}` }, locations: [{ physicalLocation: {
        artifactLocation: { uri: encodeURI(job.file ?? 'crontab').replaceAll('#', '%23') }, region: { startLine: job.line ?? 1 },
      } }] }
    }),
  }] }, null, 2)
  if (type === 'github') return findings.map(f => {
    const job = jobs[f.job]
    const path = command(job.file ?? 'crontab').replaceAll(',', '%2C').replaceAll(':', '%3A')
    return `::${f.severity} file=${path},line=${job.line ?? 1},title=${f.code} ${rules[f.code][0]}::${command(f.message)}`
  }).join('\n')
  const markdown = type === 'markdown'
  const clean = markdown ? md : (value: string) => value
  const lines = [`${markdown ? '# ' : ''}CronLint · ${jobs.length} schedule(s) · ${findings.length} finding(s)`]
  for (const [i, job] of jobs.entries()) {
    lines.push('', `${markdown ? '## ' : ''}${clean(job.name)}: ${clean(job.cron)}`, clean(job.explanation))
    for (const f of findings) if (f.job === i) lines.push(`- ${f.code} ${rules[f.code][0]}: ${clean(f.message)}`)
    if (job.runs.length) lines.push('', 'Next runs:', ...job.runs.map(r => `- ${r.local} ${r.offset} (${r.utc})`))
  }
  return lines.join('\n')
}
