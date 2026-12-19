import { expect, test } from 'bun:test'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { scan } from '../src/scanner.ts'
import { format } from '../src/formatters.ts'
import { parseOnly, tools, type Tool } from '../src/rules.ts'

const fixtures = 'test/fixtures'
const results = scan(fixtures)
const expected: Record<Tool, string[]> = {
  GHALint: ['GA001', 'GA002', 'GA003', 'GA004'],
  SGBrake: ['SG001', 'SG002', 'SG003'],
  S3Guard: ['S3001', 'S3002', 'S3005'],
  IAMLeast: ['IL001', 'IL002'],
  PlanBrake: ['stateful-delete-before-create', 'max-destroy-budget'],
  KubeGate: ['KG001', 'KG002', 'KG006', 'KG006'],
  RBACLint: ['RB001', 'RB002', 'RB002'],
  DDLWatch: ['DW001', 'DW004', 'DW006'],
  MCPGuard: ['MG001', 'MG003', 'MG003', 'MG005', 'MG006', 'MG006'],
  NginxSec: ['NG001', 'NG005', 'NG007', 'NG015'],
  CronLint: ['CL001', 'CL001', 'CL002', 'CL008'],
  CertLint: ['CL001', 'CL002', 'CL005', 'CL006'],
  EnvGuard: ['EG006', 'EG006'],
}
for (const tool of tools) {
  test(`${tool} reports the unsafe examples only`, () => {
    const hits = results.filter(f => f.tool === tool)
    expect(hits.map(f => f.ruleId).sort()).toEqual([...expected[tool]].sort())
    for (const f of hits) {
      expect(f.file).toStartWith('test/fixtures/bad/')
      expect(f.line).toBeGreaterThan(0)
      expect(f.message).toBeTruthy()
      expect(f.fix).toBeTruthy()
      expect(f.severity).toMatch(/^(critical|high|medium|low)$/)
    }
  })
}

test('line locations survive block scripts, multiline JSON, SQL and YAML documents', () => {
  for (const [ruleId, line] of Object.entries({ GA001: 9, GA002: 12, DW004: 4, RB001: 20, 'stateful-delete-before-create': 4, 'max-destroy-budget': 9 })) {
    expect(results.find(f => f.ruleId === ruleId)?.line).toBe(line)
  }
})

test('only selects engines even when a file feeds multiple engines', () => {
  const selected = scan(fixtures, parseOnly('iamleast, S3Guard'))
  expect(selected).toEqual(results.filter(f => ['IAMLeast', 'S3Guard'].includes(f.tool)))
})

test('SARIF 2.1.0 has distinct rule descriptors, valid levels and physical locations', () => {
  const sarif = JSON.parse(format(results, 'sarif'))
  expect(sarif.version).toBe('2.1.0')
  expect(sarif.$schema).toEndWith('sarif-2.1.0.json')
  const [run] = sarif.runs
  expect(run.tool.driver.name).toBe('Borea')
  const ids = new Set(run.tool.driver.rules.map((r: { id: string }) => r.id))
  expect(ids.size).toBe(run.tool.driver.rules.length)
  expect(ids.has('CertLint/CL001')).toBe(true)
  expect(ids.has('CronLint/CL001')).toBe(true)
  expect(run.results).toHaveLength(results.length)
  for (const [i, result] of run.results.entries()) {
    expect(ids.has(result.ruleId)).toBe(true)
    expect(result.level).toMatch(/^(error|warning|note)$/)
    expect(result.message.text).toContain(results[i].fix)
    expect(result.locations[0].physicalLocation).toEqual({ artifactLocation: { uri: results[i].file }, region: { startLine: results[i].line } })
  }
})

test('PR Markdown groups by engine, links to the code and includes fixes', () => {
  const body = format(results, 'pr-comment', 'https://github.com/example/repo/blob/main')
  for (const tool of tools) expect(body.split(`### [${tool}](https://${tool.toLowerCase()}.borean.dev)`)).toHaveLength(2)
  expect(body).toContain('critical | `GA002`')
  expect(body).toContain('ci.yml:12`')
  expect(body).toContain('ci.yml#L12)')
  expect(body).toContain('Pass the value through env')
  expect(format([], 'markdown')).toBe('## Borea: 0 findings')
})

function cli(...args: string[]) {
  const proc = Bun.spawnSync([process.execPath, 'src/cli.ts', 'scan', ...args])
  return { code: proc.exitCode, out: proc.stdout.toString(), err: proc.stderr.toString() }
}

test('all CLI formats omit credentials, plan values and PEM contents', () => {
  for (const kind of ['text', 'json', 'sarif', 'markdown', 'pr-comment']) {
    const { out, code, err } = cli(fixtures, '--format', kind)
    expect(code).toBe(2)
    expect(out).toContain('stateful-delete-before-create')
    expect(out + err).not.toMatch(/CANARY|AKIAIOSFODNN7EXAMPLE/)
    if (kind === 'json') expect(JSON.parse(out)).toEqual(results)
  }
})

test('thresholds, clean status, quiet mode and invalid options', () => {
  expect(cli(`${fixtures}/good`).code).toBe(0)
  for (const threshold of ['none', 'critical', 'high', 'medium', 'low']) {
    const result = cli(fixtures, '--only', 'ddlwatch', '--quiet', '--fail-on', threshold)
    expect(result).toEqual({ code: ['none', 'critical'].includes(threshold) ? 0 : 2, out: '', err: '' })
  }
  for (const opt of ['--only', '--format', '--fail-on']) expect(cli(fixtures, opt, 'bad').code).toBe(1)
})

test('ignored directories and malformed plans cannot disclose source', () => {
  const dir = mkdtempSync(join(tmpdir(), 'borea-'))
  try {
    for (const name of ['.git', 'node_modules', '.next', 'build', 'dist']) {
      mkdirSync(join(dir, name))
      writeFileSync(join(dir, name, 'example.sql'), 'CREATE INDEX x ON orders(id);')
    }
    expect(scan(dir)).toEqual([])
    writeFileSync(join(dir, 'tfplan.json'), '{"secret":CANARY}')
    const result = cli(dir)
    expect(result.code).toBe(1)
    expect(result.err).toContain('Invalid JSON')
    expect(result.err + result.out).not.toContain('CANARY')
  } finally { rmSync(dir, { recursive: true }) }
})

test('multi-file scan with process startup takes less than 500 ms', () => {
  const start = performance.now()
  const run = cli(fixtures, '--format', 'json')
  expect(performance.now() - start).toBeLessThan(500)
  expect(JSON.parse(run.out)).toEqual(results)
})
