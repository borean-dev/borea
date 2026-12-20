import { expect, test } from 'bun:test'
import { resolve } from 'node:path'
import { complianceForRule, complianceFrameworks, formatReport, listRules, scanContent, summarizeCompliance } from '../src/core/index.ts'

const cli = resolve('dist/cli.js')
const migration = 'CREATE INDEX users_email ON users(email);'
const when = new Date('2027-01-01T12:00:00.000Z')
const ddl = { only: ['DDLWatch'] as const, now: when }

function run(args: string[]) {
  const result = Bun.spawnSync(['node', cli, ...args], { stdout: 'pipe', stderr: 'pipe' })
  return { code: result.exitCode, out: result.stdout.toString(), err: result.stderr.toString() }
}

test('the entire catalog maps to real framework controls, including engine and rule overrides', () => {
  const rules = listRules()
  expect(rules).toHaveLength(389)
  expect(complianceFrameworks).toEqual(['soc2', 'iso27001', 'hipaa', 'pci'])
  for (const rule of rules) {
    expect(Object.keys(rule.compliance)).toEqual(complianceFrameworks)
    for (const framework of complianceFrameworks) expect(rule.compliance[framework].length).toBeGreaterThan(0)
  }
  expect(complianceForRule('SRIHash', 'SR001').pci).toContain('6.4.3')
  expect(complianceForRule('NginxSec', 'NG005')).toMatchObject({ soc2: ['CC6.7'], pci: ['4.2.1'] })
  expect(complianceForRule('IAMLeast', 'IL001')).toMatchObject({ soc2: expect.arrayContaining(['CC6.1']), iso27001: expect.arrayContaining(['A.5.15']) })
  expect(complianceForRule('GHALint', 'GA003').iso27001).toEqual(['A.8.25', 'A.8.32'])
  expect(complianceForRule('CronLint', 'CL001').soc2).toEqual(['CC8.1'])
  expect(complianceForRule('CertLint', 'CL001').soc2).toEqual(['CC6.7'])
})

test('evidence reports active and waived checks and does not mark unchecked controls as passed', () => {
  const timeouts = `SET lock_timeout = '2s';\n`
  const reset = '\nRESET lock_timeout;'
  const waiver = `-- borea-ignore: DW001 -- Reviewed replacement\n${migration}`
  const report = scanContent('users.sql', `${timeouts}${waiver}\n\n${migration}${reset}`, ddl)
  const options = { compliance: ['soc2'] as const, generatedAt: when }
  const [soc2] = summarizeCompliance(report, options.compliance)
  expect(soc2.controls.find(row => row.id === 'CC8.1')).toMatchObject({ checkedEngines: ['DDLWatch'], status: 'FAIL', activeFindings: 1, suppressedFindings: 1 })
  const html = formatReport(report, 'html', options)
  expect(html.indexOf('Auditor-Ready Compliance Evidence Packet')).toBeLessThan(html.indexOf('<article>'))
  expect(html).toContain('Suppressed/Waived Count')
  expect(html).toContain('Borea version 2.1.0')
  expect(html).toContain(when.toISOString())
  expect(html).toContain('<td>FAIL</td><td>1</td><td>1</td>')
  expect(html).not.toContain('PCI DSS 4.0.1')
  const onlyWaived = scanContent('users.sql', `${timeouts}${waiver}${reset}`, ddl)
  expect(formatReport(onlyWaived, 'html', options)).toContain('<td>PASS</td><td>0</td><td>1</td>')
  const clean = scanContent('users.sql', `${timeouts}${migration.replace('INDEX', 'INDEX CONCURRENTLY')}${reset}`, ddl)
  expect(summarizeCompliance(clean, ['soc2'])[0].controls.find(row => row.id === 'CC8.1')).toMatchObject({ checkedEngines: ['DDLWatch'], status: 'PASS', activeFindings: 0 })
  const disabledEngine = scanContent('users.sql', migration, { exclude: ['DDLWatch', 'PGSec'] })
  expect(summarizeCompliance(disabledEngine, ['soc2'])[0].controls).toEqual([])
  expect(formatReport(report, 'html')).not.toContain('Auditor-Ready Compliance Evidence Packet')
})

test('selected controls appear in text, Markdown, JSON and SARIF without unrelated framework tags', () => {
  const report = scanContent('users.sql', migration, ddl)
  const options = { compliance: ['soc2'] as const }
  expect(formatReport(report, 'text', options)).toContain('controls: soc2:CC6.1, soc2:CC7.2, soc2:CC8.1')
  expect(formatReport(report, 'markdown', options)).toContain('`soc2:CC8.1`')
  expect(JSON.parse(formatReport(report, 'json', options)).findings[0].compliance).toEqual({ soc2: ['CC6.1', 'CC7.2', 'CC8.1'] })
  const sarif = JSON.parse(formatReport(report, 'sarif', options)).runs[0]
  expect(sarif.tool.driver.rules[0].properties.tags).toContain('soc2:CC8.1')
  expect(sarif.results[0].properties.tags).not.toContain('pci:6.5.1')
  const rules = run(['rules', '--engine', 'SRIHash', '--compliance', 'pci', '--json'])
  expect(rules.code).toBe(0)
  expect(JSON.parse(rules.out)).toContainEqual(expect.objectContaining({ id: 'SR001', compliance: { pci: ['6.4.3'] } }))
  expect(run(['scan', '--compliance', 'unknown']).code).toBe(1)
})

test('agent actions contain catalog guidance, never interpolated source values, patches, or waiver details', () => {
  const file = 'nginx.conf'
  const source = 'server {\n  server_tokens on;\n  # private-fixture-source\n}'
  const scan = scanContent(file, source, { only: ['NginxSec'] })
  const original = scan.findings.find(f => f.ruleId === 'NG007')!
  expect(original).toBeDefined()
  const formatted = formatReport({ ...scan, parseError: 'private-fixture-error', findings: [{ ...original,
    message: 'private-fixture-message', fix: 'private-fixture-fix',
  }, { ...original, suppressed: { reason: 'private-fixture-waiver' } }] }, 'agent', {
    sources: new Map([[file, source]]), compliance: ['soc2'],
  })
  expect(formatted).not.toContain('private-fixture')
  expect(formatted).not.toContain('\n')
  const output = JSON.parse(formatted)
  expect(output).toMatchObject({ version: '2.1.0', status: 'fail', summary: scan.summary })
  expect(output.actions).toEqual([{
    file, line: 2, engine: 'NginxSec', ruleId: 'NG007', severity: 'low', compliance: { soc2: ['CC6.1', 'CC6.6'] },
    message: expect.stringContaining('Nginx version'), fix: expect.stringContaining('server_tokens off'), autofixable: true,
  }])
  expect(JSON.parse(formatReport(scanContent('readme.txt', 'Plain text.'), 'agent'))).toMatchObject({ status: 'pass', actions: [] })
})
