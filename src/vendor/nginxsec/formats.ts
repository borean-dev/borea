import { rules, severities, type Report, type Severity } from './index.ts'

export const formats = ['text', 'json', 'markdown', 'sarif', 'github', 'hardened'] as const
export function fails(report: Report, threshold: Severity | 'none') {
  return (
    threshold !== 'none' &&
    report.findings.some((f) => severities.indexOf(f.severity) <= severities.indexOf(threshold))
  )
}
export function format(report: Report, kind: string): string {
  const { file, findings } = report
  const level = (s: Severity) => (s === 'low' ? 'note' : s === 'medium' ? 'warning' : 'error')
  const escape = (s: string) => s.replaceAll('%', '%25').replaceAll('\r', '%0D').replaceAll('\n', '%0A')
  switch (kind) {
    case 'hardened':
      return report.hardened
    case 'json':
      return JSON.stringify(report, null, 2)
    case 'sarif':
      return JSON.stringify(
        {
          $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
          version: '2.1.0',
          runs: [
            {
              tool: {
                driver: {
                  name: 'NginxSec',
                  version: '1.0.0',
                  rules: rules.map((r) => ({
                    id: r.id,
                    shortDescription: { text: r.title },
                    help: { text: r.remedy },
                  })),
                },
              },
              results: findings.map((f) => ({
                ruleId: f.id,
                level: level(f.severity),
                message: { text: `${f.description} ${f.fix}` },
                locations: [
                  {
                    physicalLocation: {
                      artifactLocation: { uri: file.split('/').map(encodeURIComponent).join('/') },
                      region: { startLine: f.line },
                    },
                  },
                ],
              })),
            },
          ],
        },
        null,
        2,
      )
    case 'github':
      return findings
        .map(
          (f) =>
            `::${f.severity === 'low' ? 'notice' : level(f.severity)} file=${escape(file).replaceAll(':', '%3A').replaceAll(',', '%2C')},line=${f.line},title=${f.id} ${f.severity}::${escape(f.title + '. ' + f.fix)}`,
        )
        .join('\n')
    case 'markdown':
      return (
        `## NginxSec · ${findings.length} findings\n\n` +
        (findings.length
          ? `| Severity | Rule | Line | Remediation |\n|---|---|---:|---|\n` +
            findings
              .map((f) => `| ${f.severity.toUpperCase()} | ${f.id} ${f.title} | ${f.line} | ${f.fix} |`)
              .join('\n')
          : 'No issues detected.')
      )
    case 'text':
      return [
        `NginxSec · ${file} · ${findings.length} findings`,
        ...findings.map(
          (f) => `${file}:${f.line} ${f.severity.toUpperCase()} ${f.id} ${f.title}\n  ${f.fix}`,
        ),
      ].join('\n')
    default:
      throw new Error(`Format must be one of ${formats.join(', ')}`)
  }
}
