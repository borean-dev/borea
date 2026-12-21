import { expect, test } from 'bun:test'
import { resolve } from 'node:path'
import { traditionalComplianceFrameworks } from '../src/core/compliance.ts'
import { complianceForRule, complianceFrameworks, formatReport, listRules, parseComplianceFrameworks, scanContent, summarize, summarizeCompliance, VERSION } from '../src/core/index.ts'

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
  expect(rules.length).toBeGreaterThanOrEqual(389)
  expect(traditionalComplianceFrameworks).toEqual(['soc2', 'iso27001', 'hipaa', 'pci'])
  expect(complianceFrameworks).toEqual([...traditionalComplianceFrameworks, 'owasp-llm', 'mitre-atlas', 'avid'])
  for (const rule of rules) {
    for (const framework of traditionalComplianceFrameworks) expect(rule.compliance[framework].length).toBeGreaterThan(0)
    if (rule.category === 'ai-mcp' || rule.engine === 'SecretGuard') {
      expect(rule.compliance.owaspLlm?.length).toBeGreaterThan(0)
      expect(rule.compliance.avid?.length).toBeGreaterThan(0)
    } else {
      expect(Object.keys(rule.compliance)).toEqual([...traditionalComplianceFrameworks])
    }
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
  expect(html.indexOf('<h2 id="compliance">Compliance Evidence Packet</h2>')).toBeGreaterThan(-1)
  expect(html.indexOf('Compliance Evidence Packet')).toBeLessThan(html.indexOf('<article>'))
  expect(html).toContain('Suppressed/Waived Count')
  expect(html).toContain(`Borea version ${VERSION}`)
  expect(html).toContain(when.toISOString())
  expect(html).toContain('<td>FAIL</td><td>1</td><td>1</td>')
  expect(html).not.toContain('PCI DSS 4.0.1')
  const onlyWaived = scanContent('users.sql', `${timeouts}${waiver}${reset}`, ddl)
  expect(formatReport(onlyWaived, 'html', options)).toContain('<td>PASS</td><td>0</td><td>1</td>')
  const clean = scanContent('users.sql', `${timeouts}${migration.replace('INDEX', 'INDEX CONCURRENTLY')}${reset}`, ddl)
  expect(summarizeCompliance(clean, ['soc2'])[0].controls.find(row => row.id === 'CC8.1')).toMatchObject({ checkedEngines: ['DDLWatch'], status: 'PASS', activeFindings: 0 })
  const disabledEngine = scanContent('users.sql', migration, { exclude: ['DDLWatch', 'PGSec'] })
  expect(summarizeCompliance(disabledEngine, ['soc2'])[0].controls).toEqual([])
  expect(formatReport(report, 'html')).not.toContain('Compliance Evidence Packet')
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
  expect(output).toMatchObject({ version: VERSION, status: 'fail', summary: scan.summary, coverage: scan.coverage })
  expect(output.actions).toEqual([{
    file, line: 2, engine: 'NginxSec', ruleId: 'NG007', severity: 'low', compliance: { soc2: ['CC6.1', 'CC6.6'] },
    message: expect.stringContaining('Nginx version'), fix: expect.stringContaining('server_tokens off'), autofixable: true,
  }])
  expect(JSON.parse(formatReport(scanContent('readme.txt', 'Plain text.'), 'agent'))).toMatchObject({ status: 'pass', actions: [] })
})

test('the new AI rules carry taxonomy tags for the behavior they check', () => {
  const byId = new Map(listRules().map(rule => [rule.id, rule]))
  const mappings = {
    MG015: { owaspLlm: ['LLM05:2025'], avid: ['AVID-SEC-S0100'] },
    MG016: { owaspLlm: ['LLM01:2025'], mitreAtlas: ['AML.T0051', 'AML.T0068'], avid: ['AVID-SEC-S0403'] },
    MG017: { owaspLlm: ['LLM06:2025'], mitreAtlas: ['AML.T0053'], avid: ['AVID-SEC-S0401'] },
    LG015: { owaspLlm: ['LLM01:2025'], mitreAtlas: ['AML.T0051'], avid: ['AVID-SEC-S0403'] },
    LG016: { owaspLlm: ['LLM02:2025', 'LLM05:2025'], mitreAtlas: ['AML.T0077'], avid: ['AVID-SEC-S0301'] },
    LG017: { owaspLlm: ['LLM01:2025', 'LLM05:2025'], mitreAtlas: ['AML.T0051', 'AML.T0068'], avid: ['AVID-SEC-S0403', 'AVID-SEC-S0100'] },
  }
  for (const [id, mapping] of Object.entries(mappings)) {
    expect(byId.get(id)?.compliance).toMatchObject(mapping)
  }
  expect(byId.get('LG003')?.compliance).toMatchObject({ owaspLlm: ['LLM07:2025'], mitreAtlas: ['AML.T0056'] })
  expect(byId.get('LG014')?.compliance.mitreAtlas).toContain('AML.T0054')
  expect(byId.get('MG013')?.compliance.avid).toEqual(['AVID-SEC-S0202'])
})

const mcpSource = JSON.stringify({
  tools: [{ name: 'lookup', description: 'Fixture-private\u200b\u001b[0m', inputSchema: { type: 'object', additionalProperties: false } }],
})
const mcpOnly = { only: ['MCPGuard'] as const }

test('AI selectors use CLI names in tags and summaries and camelCase finding keys', () => {
  const report = scanContent('mcp-tools.json', mcpSource, mcpOnly)
  const frameworks = parseComplianceFrameworks(' OWASP-LLM, mitre-atlas, OWASP-LLM ')
  expect(frameworks).toEqual(['owasp-llm', 'mitre-atlas'])
  expect(parseComplianceFrameworks('all')).toEqual([...complianceFrameworks])
  const options = { compliance: frameworks, generatedAt: when }
  const json = JSON.parse(formatReport(report, 'json', options))
  const unicode = json.findings.find(({ ruleId }: { ruleId: string }) => ruleId === 'MG003')
  expect(unicode.compliance).toEqual({ owaspLlm: ['LLM01:2025'], mitreAtlas: ['AML.T0051', 'AML.T0068'] })
  expect(json.compliance.map(({ framework }: { framework: string }) => framework)).toEqual(frameworks)
  expect(json.compliance[0].controls).toContainEqual(expect.objectContaining({
    id: 'LLM01:2025', name: 'Prompt Injection', checkedEngines: ['MCPGuard'], status: 'FAIL',
  }))
  const sarif = JSON.parse(formatReport(report, 'sarif', options)).runs[0]
  expect(sarif.results.find(({ ruleId }: { ruleId: string }) => ruleId === 'MCPGuard/MG003').properties.tags)
    .toEqual(['owasp-llm:LLM01:2025', 'mitre-atlas:AML.T0051', 'mitre-atlas:AML.T0068'])
  const noAi = scanContent('users.sql', migration, ddl)
  expect(summarizeCompliance(noAi, frameworks).every(({ controls }) => !controls.length)).toBe(true)
  const html = formatReport(report, 'html', { ...options, context: 'Fixture\u2014Example' })
  expect(html).toContain('OWASP LLM Top 10 2025 Framework Summary')
  expect(html).not.toContain('\u2014')
  expect(html).not.toContain('AVID Framework Summary')

  const rules = run(['rules', '--engine', 'MCPGuard', '--compliance', 'avid', '--json'])
  expect(rules.code).toBe(0)
  expect(JSON.parse(rules.out)).toContainEqual(expect.objectContaining({
    id: 'MG003', compliance: { avid: ['AVID-SEC-S0403'] },
  }))
})

test('AVID includes its report sections and all taxonomy tags without copying scanned data', () => {
  const scan = scanContent('mcp-tools.json', mcpSource, mcpOnly)
  const unicode = scan.findings.find(f => f.ruleId === 'MG003')!
  const terminal = scan.findings.find(f => f.ruleId === 'MG015')!
  expect(unicode).toBeDefined()
  expect(terminal).toBeDefined()
  const privateData = {
    title: 'Fixture-private\u2014title', file: 'Fixture-private.json', url: 'https://example.test/Fixture-private',
    message: 'Fixture-private message', fix: 'Fixture-private fix', fingerprint: 'Fixture-private fingerprint',
  }
  const report = summarize([
    { ...terminal, ...privateData },
    { ...unicode, ...privateData, cwe: 'Fixture-private CWE',
      compliance: { ...unicode.compliance, avid: [...unicode.compliance.avid!, 'Fixture-private taxonomy'] } },
    { ...unicode, ...privateData, suppressed: { reason: 'Fixture-private waiver' } },
  ])
  const formatted = formatReport({ ...report, parseError: 'Fixture-private error' }, 'avid', {
    generatedAt: when, compliance: ['soc2'], context: 'Fixture-private context', sources: new Map([['mcp-tools.json', mcpSource]]),
  })
  expect(formatted).not.toContain('Fixture-private')
  expect(formatted).not.toContain('\u2014')
  expect(JSON.parse(formatted)).toMatchObject({
    data_type: 'AVID',
    data_version: '0.3.3',
    metadata: { generated_at: when.toISOString(), tool: { version: VERSION }, status: 'error' },
    affects: { developer: [], deployer: [], artifacts: [] },
    problemtype: { classof: 'Third-party Report', type: 'Detection', description: { lang: 'eng', value: expect.stringContaining('2 active') } },
    impact: {
      avid: { risk_domain: ['Security'], sep_view: ['S0100: Software Vulnerability', 'S0403: Adversarial Example'] },
      atlas: [{ technique: 'AML.T0051' }, { technique: 'AML.T0068' }],
      owaspLlm: ['LLM01:2025', 'LLM05:2025'],
      cwe: [{ cweId: 'CWE-150' }],
      tags: ['LLM01:2025', 'LLM05:2025', 'AML.T0051', 'AML.T0068', 'AVID-SEC-S0100', 'AVID-SEC-S0403', 'CWE-150'],
    },
    findings: [
      { engine: 'MCPGuard', ruleId: 'MG015', suppressed: false, tags: ['LLM05:2025', 'AVID-SEC-S0100', 'CWE-150'] },
      { engine: 'MCPGuard', ruleId: 'MG003', suppressed: false, tags: ['LLM01:2025', 'AML.T0051', 'AML.T0068', 'AVID-SEC-S0403'] },
      { engine: 'MCPGuard', ruleId: 'MG003', suppressed: true },
    ],
  })
  expect(JSON.parse(formatReport(summarize([]), 'avid', { generatedAt: when }))).toMatchObject({
    metadata: { status: 'clean' }, impact: { tags: [] }, findings: [],
  })
})

test('agent guidance distinguishes live MCP lock drift from missing tool annotations', () => {
  const source = JSON.stringify({ tools: [{ name: 'read_file', inputSchema: { type: 'object', additionalProperties: false } }] })
  const scan = scanContent('mcp-tools.json', source, mcpOnly)
  const staticFinding = scan.findings.find(f => f.ruleId === 'MG007')!
  expect(staticFinding.severity).toBe('high')
  const report = summarize([
    staticFinding,
    { ...staticFinding, severity: 'critical' },
    { ...staticFinding, severity: 'critical', compliance: complianceForRule('MCPGuard', 'MG013'), message: 'Fixture-private message', fix: 'Fixture-private fix' },
  ])
  const formatted = formatReport(report, 'agent')
  expect(formatted).not.toContain('Fixture-private')
  expect(JSON.parse(formatted).actions).toEqual([
    expect.objectContaining({ severity: 'high', fix: expect.stringContaining('Declare readOnlyHint') }),
    expect.objectContaining({ severity: 'critical', fix: expect.stringContaining('Declare readOnlyHint') }),
    expect.objectContaining({ severity: 'critical', message: expect.stringContaining('approved lockfile'), fix: expect.stringContaining('only after approval') }),
  ])
})
