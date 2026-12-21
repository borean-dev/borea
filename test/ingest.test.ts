import { expect, test } from 'bun:test'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { fails, formatReport, ingestReports, isSuppressed, mergeReports, scanContent } from '../src/core/index.ts'

const formats = ['text', 'json', 'sarif', 'markdown', 'html', 'agent', 'avid'] as const
const cve = 'CVE-2026-12345', ghsa = 'GHSA-23cc-44vv-77gg', osv = 'OSV-2026-32'
const target = 'service:prod', purl = 'pkg:npm/widget@1.2.3'
const cli = resolve('dist/cli.js')
function result(ruleId: string, properties = {}, line = 42, file = 'src/main.ts') {
  return { ruleId, properties, message: { text: 'Review this issue' }, level: 'warning', locations: [
    { physicalLocation: { artifactLocation: { uri: file }, region: { startLine: line, startColumn: 3 } } },
  ] }
}
function run(name: string, ...results: unknown[]) {
  return { tool: { driver: { name } }, results }
}
function sarif(...runs: unknown[]) {
  return { version: '2.1.0', runs }
}
function bom(vulnerabilities: unknown[], artifact = target, tool = 'Trivy') {
  return {
    bomFormat: 'CycloneDX', specVersion: '1.6',
    metadata: { component: { name: artifact }, tools: { components: [{ name: tool }] } },
    components: [{ 'bom-ref': 'old', name: 'widget', purl, version: '1.2.3' },
      { 'bom-ref': 'new', name: 'widget', purl: 'pkg:npm/widget', version: '2.0.0' }], vulnerabilities,
  }
}
const observation = { id: cve, affects: [{ ref: 'old' }, { ref: 'new' }], ratings: [{ severity: 'high' }] }
const analysis = { state: 'not_affected', justification: 'code_not_reachable', issuer: 'Product security' }
const vex = { id: ghsa, references: [{ id: cve }], affects: [{ ref: 'old' }], analysis }

test('SARIF tool metadata, default levels, locations and wrapper reports are reconciled without counting wrappers as computers', () => {
  const direct = result('AVD-AWS-0001', { 'security-severity': '9.6' })
  const wrapped = result(direct.ruleId, { computedBy: 'Trivy' })
  const document = sarif(run('Trivy', direct, direct), run('Prowler', wrapped), run('Kubescape', wrapped),
    run('Opengrep', result('unsafe-eval'), result('unsafe-eval', {}, 45)),
    { tool: { driver: { name: 'zizmor', rules: [{ id: 'unpinned-uses', defaultConfiguration: { level: 'error' } }] } },
      artifacts: [{ location: { uri: '.github/workflows/ci.yml' } }], results: [{ ruleIndex: 0, locations: [{ physicalLocation: { artifactLocation: { index: 0 } } }] }] })
  const report = ingestReports([JSON.stringify(document)])
  expect(report.summary).toMatchObject({ total: 4, critical: 1, high: 1, medium: 2 })
  expect(report.findings[0]).toMatchObject({ file: 'src/main.ts', line: 42, column: 3,
    provenance: { reportedBy: ['Kubescape', 'Prowler', 'Trivy'], computedBy: ['Trivy'] } })
  expect(report.findings[3]).toMatchObject({ file: '.github/workflows/ci.yml', ruleId: 'unpinned-uses', severity: 'high' })
  expect(new Set(report.findings.map(f => f.fingerprint)).size).toBe(4)
  expect(report.coverage.enginesRun).toEqual([])
  expect(JSON.parse(formatReport(report, 'sarif')).runs[0].results[0].properties.provenance).toEqual(report.findings[0].provenance)
})

test('distinct subjects, locations and installed versions stay distinct; passing results are not findings', () => {
  const items = [result('check', { target, subject: 'first' }), result('check', { target, subject: 'second' }),
    result('check', { target, subject: 'first' }, 42, 'other.ts'), { ...result('ok'), kind: 'pass' },
    result(cve, { purl, target }), result(cve, { purl: 'pkg:npm/widget@2.0.0', target }),
    result(cve, { purl, target: 'other' }), result(cve, { purl: 'pkg:npm/widget@2.0.0?arch=arm64', target })]
  const report = ingestReports([sarif(run('Semgrep', ...items.slice(0, 4)), run('Grype', ...items.slice(4)))])
  expect(report.summary.total).toBe(7)
  expect(new Set(report.findings.map(f => f.fingerprint)).size).toBe(7)
})

test('advisory equivalence is transitive and order-independent only within the exact package and target', () => {
  const documents = [sarif(run('OSV-Scanner', result(osv, { purl, target }))), bom([observation]),
    sarif(run('Grype', result(ghsa, { purl: 'pkg:npm/widget', version: '1.2.3', target, aliases: [osv, cve.toLowerCase()] }))),
    bom([observation], 'service:staging')]
  for (const batch of [documents, documents.toReversed()]) {
    const report = ingestReports(batch)
    expect(report.summary).toMatchObject({ total: 4, high: 4 })
    const merged = report.findings.find(f => f.aliases)
    expect(merged).toMatchObject({ ruleId: cve, subject: { purl, version: '1.2.3', target }, aliases: [cve, ghsa, osv],
      provenance: { reportedBy: ['Grype', 'OSV-Scanner', 'Trivy'] } })
    expect(merged?.observations?.map(o => o.ruleId).sort()).toEqual([cve, ghsa, osv])
    expect(new Set(report.findings.map(f => f.fingerprint)).size).toBe(4)
  }
  const unscoped = ingestReports([sarif(run('Trivy', result(cve, { aliases: [ghsa] }), result(ghsa)))])
  expect(unscoped.summary.total).toBe(2)
})

test('a scoped package URL, its qualifiers, and the target version bound VEX scope', () => {
  const input = bom([observation])
  const purl = 'pkg:npm/%40scope/widget@1.2.3?arch=x64'
  const components = [{ ...input.components[0], purl }]
  const document = { ...input, components, vulnerabilities: [{ ...observation, affects: [{ ref: 'old' }] }],
    metadata: { component: { name: 'service', version: '1' } } }
  const other = { ...document, metadata: { component: { name: 'service', version: '2' } } }
  const report = ingestReports([document, other, { ...document, vulnerabilities: [vex] },
    { ...document, components: [{ ...components[0], purl: purl.replace('x64', 'arm64') }] }])
  expect(report.summary.high).toBe(2)
  expect(report.findings.filter(isSuppressed).map(f => f.subject)).toEqual([{ name: 'widget', purl, version: '1.2.3', target: 'service@1' }])
})

test('CycloneDX 1.4/1.5/1.6 inventory does not invent vulnerabilities, and nested component refs resolve locally', () => {
  for (const specVersion of ['1.4', '1.5', '1.6']) {
    const doc = bom([], target, 'Syft')
    const metadata = specVersion === '1.4' ? { ...doc.metadata, tools: [{ name: 'Syft' }] } : doc.metadata
    const components = [{ ...doc.components[0], components: [doc.components[1]] }]
    const input = { ...doc, metadata, components, specVersion }
    const report = ingestReports([input])
    expect(report.summary.total).toBe(0)
    expect(report.inventory?.map(i => i.version)).toEqual(['1.2.3', '2.0.0'])
    const findings = ingestReports([{ ...input, vulnerabilities: [observation] }]).findings
    expect(findings.map(f => f.subject?.version)).toEqual(['1.2.3', '2.0.0'])
    expect(findings[0].provenance?.reportedBy).toEqual(['Syft'])
  }
})

test('VEX keeps evidence and issuer but changes only the matching instance threshold, independent of input order', () => {
  const inputs = [bom([observation]), bom([vex], target, 'OSV-Scanner'), bom([observation], 'other')]
  for (const batch of [inputs, inputs.toReversed()]) {
    const report = ingestReports(batch)
    expect(report.findings).toHaveLength(4)
    expect(report.suppressedCount).toBe(1)
    expect(report.summary.high).toBe(3)
    expect(report.findings.filter(isSuppressed)).toMatchObject([{ ruleId: cve, severity: 'high', subject: { target, version: '1.2.3' },
      dispositions: [{ ...analysis, applied: true }] }])
  }
  const report = ingestReports([bom([{ ...observation, affects: [{ ref: 'old' }] }, vex])])
  expect(fails(report, 'info')).toBe(false)
  for (const format of formats) {
    const output = formatReport(report, format)
    expect(output).toContain('Product security')
    expect(output).toContain('CVE')
  }
  const combined = mergeReports(scanContent('Dockerfile', 'FROM alpine:latest\nUSER root'), report)
  expect(combined.findings.some(f => f.ruleId === 'KG012' && !isSuppressed(f))).toBe(true)
  expect(combined.suppressedCount).toBe(1)
})

test('missing attribution, unresolved or conflicting VEX cannot suppress an active vulnerability', () => {
  for (const invalid of [{ ...vex, analysis: { ...analysis, issuer: undefined } }, { ...vex, analysis: { ...analysis, justification: undefined } },
    { ...vex, affects: [{ ref: 'missing' }] }, { ...vex, affects: [{ ref: 'old', versions: [{ version: '2.0.0' }] }] }]) {
    const report = ingestReports([bom([observation, invalid])])
    expect(report.suppressedCount).toBe(0)
    expect(report.summary.high).toBe(2)
  }
  const conflict = ingestReports([bom([observation, vex, { ...vex, analysis: { state: 'exploitable' } }])])
  expect(conflict.suppressedCount).toBe(0)
  expect(conflict.findings[0].dispositions?.map(d => d.state)).toEqual(['not_affected', 'exploitable'])
})

test('SARIF snippets, free text, property bags and credential-bearing identifiers never reach any review format', () => {
  const marker = crypto.randomUUID().replaceAll('-', ''), secret = 'ghp_' + marker
  const item = result('check-' + secret, { evidence: marker, computedBy: secret }, 1, `${secret}/data.ts`)
  const input = sarif(run('CodeQL', { ...item, message: { text: `password=${marker}`, markdown: marker, arguments: [secret] },
    locations: [{ physicalLocation: { artifactLocation: { uri: `${secret}/data.ts` }, region: { snippet: { text: marker } } } }] }))
  const report = ingestReports([input])
  expect(report.summary.total).toBe(1)
  expect(report.findings[0].file).toContain('[REDACTED]')
  for (const format of formats) expect({ format, leaked: formatReport(report, format).includes(marker) }).toEqual({ format, leaked: false })
  expect(() => ingestReports([`{${marker}`])).toThrow('Invalid JSON in imported report 1.')
})

test('unsupported versions, malformed records and failed tool runs are not clean reports', () => {
  for (const doc of [{ ...bom([]), specVersion: '1.3' }, { version: '2.0.0', runs: [] }, { version: '2.1.0' },
    sarif({ ...run('Trivy'), results: [null] }), sarif({ ...run('Trivy'), invocations: [{ executionSuccessful: false }] })]) {
    expect(() => ingestReports([doc])).toThrow()
  }
})

test('built CLI unifies native and external findings, excludes imported JSON from native scanning, and flushes large piped reports', async () => {
  const root = mkdtempSync(join(tmpdir(), 'borea-import-'))
  async function invoke(...args: string[]) {
    const child = Bun.spawn(['node', cli, ...args], { cwd: root, stdout: 'pipe', stderr: 'pipe' })
    const [code, out, err] = await Promise.all([child.exited, child.stdout.text(), child.stderr.text()])
    return { code, out, err }
  }
  try {
    writeFileSync(join(root, 'Dockerfile'), 'FROM alpine:latest\nUSER root\n')
    writeFileSync(join(root, 'inventory.json'), JSON.stringify(bom([observation])))
    writeFileSync(join(root, 'rules.sarif'), JSON.stringify(sarif(run('Checkov', ...Array.from({ length: 1100 }, (_, i) => result('CKV_AWS_1', {}, i + 1))))))
    const reviewed = await invoke('import', 'rules.sarif', 'inventory.json', '--format', 'json', '--fail-on', 'none')
    expect(reviewed.code).toBe(0)
    expect(reviewed.err).toBe('')
    expect(JSON.parse(reviewed.out).summary).toMatchObject({ total: 1102, high: 2, medium: 1100 })
    const merged = await invoke('scan', '.', '--import', 'rules.sarif,inventory.json', '--format', 'agent', '--fail-on', 'high')
    expect(merged.code).toBe(2)
    const { actions, coverage } = JSON.parse(merged.out)
    expect(coverage.enginesRun).not.toContain('SBOMVuln')
    expect(actions).toContainEqual(expect.objectContaining({ ruleId: 'KG012' }))
    expect(actions.filter((f: {engine: string}) => f.engine === 'External')).toHaveLength(1102)
    expect((await invoke('import', 'inventory.json', '--fail-on', 'high', '--quiet')).code).toBe(2)
    for (const args of [['import'], ['import', 'Dockerfile'], ['scan', '--import', 'missing'], ['import', 'inventory.json', '--oidc']]) {
      expect((await invoke(...args)).code).toBe(1)
    }
  } finally { rmSync(root, { recursive: true, force: true }) }
})
