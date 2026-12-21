import { expect, test } from 'bun:test'
import { VERSION } from '../src/core/version.ts'
import { formatReport, reportFormats } from '../src/core/formatters.ts'
import { complianceForRule } from '../src/core/compliance.ts'
import type { Finding, ScanResult } from '../src/core/types.ts'

const file = '.github/workflows/review #nightly.yml'
const finding: Finding = {
  engine: 'GHALint', tool: 'GHALint', ruleId: 'GA001', title: 'Untrusted PR checkout',
  file, line: 2, column: 3, severity: 'critical', category: 'ci-cd',
  message: 'Build & test only trusted code', fix: 'Check out the base revision',
  url: 'https://ghalint.borean.dev/', fingerprint: '0011223344556677',
  compliance: complianceForRule('GHALint', 'GA001'),
}
const suppressed: Finding = {
  ...finding, line: 3, message: 'Previously accepted checkout', fingerprint: '8899aabbccddeeff',
  suppressed: { reason: 'baseline' },
}
const result: ScanResult = {
  coverage: { status: 'complete', scannedFiles: 1, skippedFiles: 0, enginesRun: ['GHALint'], skippedEngines: [], reasons: [] },
  findings: [finding, suppressed], suppressedCount: 1,
  summary: { total: 1, critical: 1, high: 0, medium: 0, low: 0, info: 0 },
}

test('report formats are selectable by their CLI names', () => {
  expect(reportFormats).toEqual(expect.arrayContaining(['text', 'json', 'sarif', 'markdown', 'html', 'junit', 'github', 'agent', 'avid', 'aibom', 'oscal']))
})

test('text displays the active diagnostic, its code frame, and optional color', () => {
  const sources = new Map([[file, 'name: Review\r\n  uses: actions/checkout@v4\r\n  uses: actions/checkout@v3']])
  const text = formatReport(result, 'text', { sources })
  expect(text).toContain('[critical] Untrusted PR checkout (GHALint/GA001)')
  expect(text).toContain(`${file}:2:3`)
  expect(text).toContain('2 |   uses: actions/checkout@v4\n  |   ^')
  expect(text).toContain('fix: Check out the base revision')
  expect(text).toContain('1 active (1 critical, 0 high, 0 medium, 0 low, 0 info), 1 suppressed')
  expect(text).not.toContain('Previously accepted checkout')
  expect(text).not.toContain('\x1b')
  expect(formatReport(result, 'text', { color: true })).toContain('\x1b[31m[critical]\x1b[0m')
})

test('text does not emit terminal controls or print sensitive source values', () => {
  const engines = ['EnvGuard', 'CertLint', 'JWTLint', 'PlanBrake', 'GHALint'] as const
  const examples = ['OTHER=fixture-value', 'PEM-FIXTURE-DATA', 'eyJfixture.eyJfixture.fixture', '"before": {"name":"fixture-private"}', 'run: consume fixture-value']
  const sources = new Map(examples.map((source, index) => [`fixture-${index}`, source]))
  const text = formatReport({
    ...result,
    findings: engines.map((engine, index) => ({ ...finding, engine, tool: engine, file: `fixture-${index}`, line: 1, message: '\x1b[2J\r\nnew line\u202E' })),
  }, 'text', { sources })
  for (const source of examples) expect(text).not.toContain(source)
  expect(text).toContain('1 | [source omitted]\n  | ^')
  expect(text).toContain('\\u001b[2J\\u000d\\u000anew line\\u202e')
  expect(text).not.toContain('\x1b')
})

test('JSON round trips diagnostic values and includes the suppressed state', () => {
  const reason = '<review> "accepted"\nnext line'
  const input = { ...result, findings: [finding, { ...suppressed, suppressed: { reason, expires: '2027-01-01' } }], parseError: 'Invalid "input"' }
  expect(JSON.parse(formatReport(input, 'json'))).toEqual({ version: VERSION, ...input })
})

test('SARIF uses catalog descriptions, valid locations, and accepted baseline suppressions', () => {
  const report = JSON.parse(formatReport(result, 'sarif'))
  expect(report.version).toBe('2.1.0')
  expect(report.$schema).toContain('sarif-2.1.0')
  const [run] = report.runs
  expect(run.tool.driver.rules[0]).toMatchObject({
    shortDescription: { text: 'Untrusted PR checkout' }, helpUri: 'https://ghalint.borean.dev/',
    properties: { tags: expect.arrayContaining(['GHALint', 'ci-cd']) },
  })
  expect(run.tool.driver.rules[0].fullDescription.text).toContain('A fork controls')
  const [active, skipped] = run.results
  expect(run.tool.driver.rules[active.ruleIndex].id).toBe(active.ruleId)
  expect(active.locations[0].physicalLocation).toEqual({
    artifactLocation: { uri: '.github/workflows/review%20%23nightly.yml' },
    region: { startLine: 2, startColumn: 3 },
  })
  expect(active.partialFingerprints.boreaFingerprint).toBe('0011223344556677')
  expect(skipped.suppressions).toEqual([{ kind: 'external', status: 'accepted', justification: 'baseline', properties: {} }])
  expect(run.properties.suppressedCount).toBe(1)
})

test('Markdown neutralizes links, HTML, mentions and table delimiters in diagnostics', () => {
  const text = formatReport({ ...result, findings: [{ ...finding, message: '| <img>\n@person [click](javascript:x)' }, suppressed] }, 'markdown', { baseUrl: 'javascript:alert(1)' })
  expect(text).toContain('### Critical')
  expect(text).toContain('### By engine\n\n| Engine | Active findings |\n| --- | ---: |\n| GHALint | 1 |')
  expect(text).toContain('&#124; &#60;img&#62;&#92;u000a&#64;person')
  expect(text).not.toContain('<img>')
  expect(text).not.toContain('javascript:')
  expect(text).not.toContain('Previously accepted checkout')
  expect(text).toContain('`brew install borean-dev/tap/borea`')
})

test('HTML is self-contained, escapes content and rejects unsafe documentation URLs', () => {
  const text = formatReport({ ...result, findings: [{ ...finding, title: '<script>alert(1)</script>' }, suppressed] }, 'html', {
    context: 'Audit <&> "release"', baseUrl: 'javascript:alert(1)',
  })
  expect(text).toStartWith('<!doctype html>')
  for (const color of ['#F4F3EE', '#FFFFFF', '#141615', '#C2410C']) expect(text).toContain(color)
  expect(text).toContain('&lt;script&gt;alert(1)&lt;/script&gt;')
  expect(text).toContain('Audit &lt;&amp;&gt; &quot;release&quot;')
  expect(text).toContain('<strong>Suppressed:</strong> baseline')
  expect(text).not.toContain('<script')
  expect(text).not.toContain('javascript:')
  expect(text).not.toMatch(/<link|@import/)
})

test('JUnit separates scan errors, failures, and skipped findings and quotes XML values', () => {
  const xml = formatReport({
    ...result, parseError: 'Invalid <input>', findings: [{ ...finding, message: 'Unexpected "x" & <y>\u0000' }, suppressed],
  }, 'junit', { context: 'PR "A" & B' })
  expect(xml).toStartWith('<?xml version="1.0" encoding="UTF-8"?>\n')
  expect(xml).toContain('<testsuite name="PR &quot;A&quot; &amp; B" tests="3" failures="1" errors="1" skipped="1">')
  expect(xml).toContain('<error message="Invalid &lt;input&gt;">Invalid &lt;input&gt;</error>')
  expect(xml).toContain('<failure type="critical" message="Unexpected &quot;x&quot; &amp; &lt;y&gt;\\u0000">')
  expect(xml).toContain('<skipped message="baseline"/>')
  expect(xml).not.toContain('\u0000')
  expect(xml).toEndWith('</testsuite>')
})

test('GitHub annotations escape workflow command delimiters and skip suppressed findings', () => {
  const output = formatReport({ ...result, findings: [{
    ...finding, file: 'repo:dir/a,b%.yml', title: 'A\nB', message: 'literal %0A\r\n::error::not a command',
  }, suppressed] }, 'github')
  expect(output).toBe('::error file=repo%3Adir/a%2Cb%25.yml,line=2,col=3,title=GHALint/GA001%3A A%0AB::literal %250A%0D%0A::error::not a command%0AFix: Check out the base revision')
  expect(formatReport({ ...result, findings: [suppressed] }, 'github')).toBe('')
})
