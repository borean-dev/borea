import { expect, test } from 'bun:test'
import { readFileSync } from 'node:fs'
import * as browser from '../dist/core.js'
import { buildOscal, explainRule, formatReport, ingestReports, scanContent, summarize, VERSION, type Finding } from '../src/core/index.ts'

const generatedAt = new Date('2026-12-26T12:30:00.000Z')
const options = { systemName: 'Payments', generatedAt, commit: 'ae'.repeat(20), compliance: ['soc2'] as const }
const uuid = /^[\da-f]{8}-[\da-f]{4}-[45][\da-f]{3}-[89ab][\da-f]{3}-[\da-f]{12}$/
const marker = 'a2Qf7nW6rP9vX3bZ1LYm8Uo4CBs5EKie'
const token = 'ghp_' + marker + '7XqB'
const input = scanContent('payments.ts', `const value = '${token}'`)
const credential = input.findings.find(f => f.ruleId === 'SC002')!
const planKey = 'plan-of-action-and-milestones'

test('OSCAL assessment has stable, resolvable subjects, observations, control objectives and high risk references', () => {
  const packet = buildOscal(input, options)
  const assessment = packet['assessment-results'], plan = packet[planKey]
  const result = assessment.results[0], observation = result.observations![0]
  for (const doc of [assessment, plan]) {
    expect(doc.uuid).toMatch(uuid)
    expect(doc.metadata).toMatchObject({ 'last-modified': generatedAt.toISOString(), 'oscal-version': '1.1.2', version: VERSION })
    expect(doc.metadata.title).toContain(options.systemName)
  }
  expect(assessment['import-ap'].href).toBeTruthy()
  expect(result.start).toBe(generatedAt.toISOString())
  expect(result.props.map(p => [p.name, p.value])).toEqual(expect.arrayContaining([
    ['borea-coverage', input.coverage.status], ['borea-version', VERSION], ['borea-commit', options.commit],
  ]))
  expect(observation).toMatchObject({ methods: ['EXAMINE'], collected: result.start })
  expect(observation.title).toContain('SecretGuard/SC002')
  expect(observation.subjects[0]['subject-uuid']).toBe(result['local-definitions']!['inventory-items'][0].uuid)
  expect(result.risks).toHaveLength(1)
  const risk = result.risks![0]
  expect(risk).toMatchObject({ status: 'open', deadline: '2027-01-02T12:30:00.000Z', 'related-observations': [{ 'observation-uuid': observation.uuid }] })
  expect(result.findings!.filter(f => f.target.status.state === 'not-satisfied').map(f => f.title).sort())
    .toEqual(credential.compliance.soc2.map(c => `soc2:${c}`).sort())
  const targets = assessment['local-definitions']!['objectives-and-methods'].map(row => row.parts[0].id)
  for (const finding of result.findings!) {
    expect(targets).toContain(finding.target['target-id'])
    if (finding.target.status.state === 'not-satisfied') {
      expect(finding['related-observations']).toEqual([{ 'observation-uuid': observation.uuid }])
      expect(finding['related-risks']).toEqual([{ 'risk-uuid': risk.uuid }])
      expect(finding.props).toContainEqual(expect.objectContaining({ name: 'rule', value: 'SecretGuard/SC002' }))
    }
  }
  for (const id of [result.uuid, risk.uuid, observation.uuid, ...result.findings!.map(f => f.uuid)]) expect(id).toMatch(uuid)
  const moved = scanContent('payments.ts', `\n\nconst value = '${token}'`)
  const later = buildOscal(moved, { ...options, generatedAt: new Date('2027-01-01') })['assessment-results'].results[0]
  expect(later.observations![0].uuid).toBe(observation.uuid)
  expect(later.risks![0].uuid).toBe(risk.uuid)
  expect(later.risks![0].deadline).not.toBe(risk.deadline)
})

test('one milestone per active occurrence, including lower severities, without copying source or waiver text', () => {
  const finding = { ...credential, title: marker, message: marker, fix: marker, file: `dir/${token}.ts` }
  const rows: Finding[] = [finding, { ...finding, line: 2, severity: 'medium' },
    { ...finding, line: 3, suppressed: { reason: marker } }, { ...finding, line: 4, severity: 'high', suppressed: { reason: marker, expired: true } }]
  const report = summarize(rows, input.coverage)
  const text = formatReport(report, 'oscal', { ...options, systemName: token, sources: new Map([['source', marker]]) })
  expect(text.includes(marker)).toBe(false)
  const packet = buildOscal(report, { ...options, systemName: token })
  expect(JSON.parse(text)).toEqual(packet)
  const plan = packet[planKey], result = packet['assessment-results'].results[0]
  expect(new Set(result.observations!.map(o => o.uuid)).size).toBe(4)
  expect(result.risks).toHaveLength(2)
  expect(plan.risks).toHaveLength(3)
  expect(plan['poam-items']).toHaveLength(3)
  const waived = result.observations![2].uuid
  for (const [index, risk] of plan.risks!.entries()) {
    const item = plan['poam-items'][index]
    expect(item).toMatchObject({ 'related-risks': [{ 'risk-uuid': risk.uuid }] })
    expect(risk['related-observations'][0]['observation-uuid']).not.toBe(waived)
    expect(risk.remediations[0].description).toBe(explainRule('SecretGuard/SC002')!.fix)
    expect(risk.remediations[0].tasks[0]).toMatchObject({ type: 'milestone', timing: { 'on-date': { date: risk.deadline } } })
    expect(item.props).toContainEqual(expect.objectContaining({ name: 'severity', value: ['critical', 'medium', 'high'][index] }))
    expect(Date.parse(risk.deadline) - generatedAt.getTime()).toBe([7, 60, 30][index] * 86400000)
  }
})

test('clean checked controls can pass, incomplete scans cannot, and an empty plan has no invented risk', () => {
  const clean = scanContent('migration.sql', "SET lock_timeout = '2s';\nCREATE INDEX CONCURRENTLY orders_idx ON orders(id);\nRESET lock_timeout;")
  const packet = buildOscal(clean, options)
  const findings = packet['assessment-results'].results[0].findings!
  expect(findings.some(f => f.title === 'soc2:CC8.1')).toBe(true)
  expect(findings.every(f => f.target.status.state === 'satisfied')).toBe(true)
  expect(packet[planKey].risks).toBeUndefined()
  expect(packet[planKey]['poam-items'][0].props).toContainEqual(expect.objectContaining({ value: 'no-open-findings' }))
  const incomplete = buildOscal({ ...clean, coverage: { ...clean.coverage, status: 'partial' } }, options)
  expect(incomplete['assessment-results'].results[0].findings).toBeUndefined()
})

test('imported evidence gets local objectives without scanner prose, fake control mappings or source coverage', () => {
  const imported = ingestReports([{ version: '2.1.0', runs: [{ tool: { driver: { name: 'scanner' } },
    results: [{ ruleId: 'EXT-123', level: 'error', message: { text: marker } }] }] }])
  const packet = buildOscal(imported, options)
  const result = packet['assessment-results'].results[0]
  expect(JSON.stringify(packet).includes(marker)).toBe(false)
  expect(result.findings![0]).toMatchObject({ title: 'borea:External/EXT-123', target: { status: { state: 'not-satisfied' } } })
  expect(result.props).toContainEqual(expect.objectContaining({ name: 'borea-coverage', value: 'partial' }))
  expect(packet[planKey]['poam-items'][0].title).toContain('EXT-123')
})

test('browser core builds without imports and its OSCAL output matches the portable API', async () => {
  const transpiler = new Bun.Transpiler({ loader: 'ts' })
  for (const file of new Bun.Glob('src/core/**/*.ts').scanSync('.')) {
    const imports = transpiler.scanImports(readFileSync(file, 'utf8'))
    expect(imports.filter(i => i.path.startsWith('node:'))).toEqual([])
  }
  const build = await Bun.build({ entrypoints: ['src/core/index.ts'], target: 'browser', format: 'esm' })
  expect(build.success).toBe(true)
  expect(transpiler.scanImports(await build.outputs[0].text())).toEqual([])
  expect(JSON.parse(browser.formatReport(input, 'oscal', options))).toEqual(buildOscal(input, options))
})
