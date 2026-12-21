import { afterAll, beforeAll, expect, test } from 'bun:test'
import { execFileSync } from 'node:child_process'
import { createHash, createHmac, randomBytes } from 'node:crypto'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

const root = mkdtempSync(join(tmpdir(), 'borea-d-'))
const binary = join(root, 'borea')
const key = randomBytes(32).toString('hex')
const env = { PATH: process.env.PATH, BOREA_TEST_KEY: key }
const sha = (value: string) => createHash('sha256').update(value).digest('hex')
const sign = (record: object) => createHmac('sha256', key).update(JSON.stringify(record)).digest('hex')
const save = (name: string, contents: unknown) => writeFileSync(join(root, name), JSON.stringify(contents))
const load = (name: string) => JSON.parse(readFileSync(join(root, name), 'utf8'))

beforeAll(() => {
  const build = Bun.spawnSync([process.execPath, 'build', '--compile', 'src/cli.ts', '--outfile', binary], { stdout: 'pipe', stderr: 'pipe' })
  expect(build.exitCode).toBe(0)
}, 15000)
afterAll(() => rmSync(root, { recursive: true, force: true }))

async function run(args: string[], code: number, extraEnv: Record<string, string> = {}) {
  const child = Bun.spawn([binary, ...args], { cwd: root, env: { ...env, ...extraEnv }, stdout: 'pipe', stderr: 'pipe' })
  const [exit, bytes, err] = await Promise.all([child.exited, child.stdout.bytes(), child.stderr.text()])
  const text = new TextDecoder('utf8', { fatal: true }).decode(bytes)
  expect((text + err).includes(key)).toBe(false)
  expect(exit).toBe(code)
  expect(err).toBe('')
  return text.trimEnd()
}

test('compiled oscal, scan and import commands preserve large piped JSON, native scope and external observations', async () => {
  writeFileSync(join(root, 'changes.sql'), 'CREATE INDEX test_index ON orders (id);')
  const results = Array.from({ length: 300 }, (_, i) => ({ ruleId: 'EXT-1', level: 'warning', message: { text: 'omitted prose' },
    locations: [{ physicalLocation: { artifactLocation: { uri: 'external.ts' }, region: { startLine: i + 1 } } }] }))
  save('external.sarif', { version: '2.1.0', runs: [{ tool: { driver: { name: 'scanner' } }, results }] })
  const text = await run(['import', 'external.sarif', '--format', 'oscal', '--fail-on', 'none'], 0)
  expect(text.length).toBeGreaterThan(1024 * 1024)
  expect(text.includes('omitted prose')).toBe(false)
  const imported = JSON.parse(text)
  expect(imported['assessment-results'].results[0].observations).toHaveLength(300)
  expect(imported['plan-of-action-and-milestones']['poam-items']).toHaveLength(300)
  const flags = ['changes.sql', '--profile', 'compliance', '--system-name', 'Café', '--import', 'external.sarif', '--fail-on', 'none']
  expect(await run(['oscal', ...flags, '--output', 'audit.json'], 0)).toBe('')
  const audit = load('audit.json')['assessment-results']
  expect(audit.metadata.title).toContain('Café')
  const fromScan = JSON.parse(await run(['scan', ...flags, '--format', 'oscal'], 0))['assessment-results']
  const ids = (doc: typeof audit) => doc.results[0].observations.map((o: { uuid: string }) => o.uuid)
  expect(ids(fromScan)).toEqual(ids(audit))
  expect(ids(audit).length).toBeGreaterThan(300)
  expect(audit.results[0].observations[0].title).toContain('DDLWatch/')
})

test('compiled offline verification rejects missing or modified artifacts, digest omissions, invalid signatures and changed waivers', async () => {
  const artifacts = { 'findings.json': [{ ruleId: 'DW001', severity: 'high' }], 'waivers.json': [{ ruleId: 'DW001', reason: 'reviewed' }] }
  const manifest = { schemaVersion: 1, period: { from: '2026-01-01', to: '2026-12-31' },
    coverage: { total: 2, covered: ['example/service'], uncovered: ['example/other'] },
    artifacts: Object.fromEntries(Object.entries(artifacts).map(([name, data]) => [name, sha(JSON.stringify(data))])) }
  const signed = { ...manifest, signature: sign(manifest) }
  const args = ['verify-evidence', 'bundle.json', '--format', 'json']
  const trusted = [...args, '--trust-key', 'env:BOREA_TEST_KEY']
  save('bundle.json', { manifest: signed, artifacts })
  expect(JSON.parse(await run(trusted, 0))).toMatchObject({ ok: true, artifacts: 2, signed: true })
  expect(JSON.parse(await run(args, 0, { BOREA_EVIDENCE_TRUST_KEY: key })).ok).toBe(true)
  expect(JSON.parse(await run(args, 2)).ok).toBe(false)
  const missingDigest = { ...manifest, artifacts: { 'findings.json': manifest.artifacts['findings.json'] } }
  for (const change of [
    { manifest }, { manifest: { ...signed, signature: '0'.repeat(64) } },
    { manifest: { ...missingDigest, signature: sign(missingDigest) } },
    { artifacts: { ...artifacts, 'findings.json': [] } }, { artifacts: { ...artifacts, 'waivers.json': [{ reason: 'changed' }] } },
  ]) {
    save('bundle.json', { manifest: signed, artifacts, ...change })
    expect(JSON.parse(await run(trusted, 2)).ok).toBe(false)
  }
  mkdirSync(join(root, 'bundle'))
  save('bundle/manifest.json', signed)
  for (const [name, data] of Object.entries(artifacts)) save(`bundle/${name}`, data)
  const dir = ['verify-evidence', 'bundle', '--trust-key', 'env:BOREA_TEST_KEY']
  expect(await run(dir, 0)).toContain('Evidence verified')
  rmSync(join(root, 'bundle/waivers.json'))
  expect(await run(dir, 2)).toContain('failed')
  expect(await run(['verify-evidence', 'absent.json'], 2)).toContain('failed')
})

test('compiled clean Git scan → signed deployment → closure distinguishes all states and rejects malformed or stale proof', async () => {
  const git = (...args: string[]) => execFileSync('git', ['-c', 'user.name=Borea Test', '-c', 'user.email=test@example.invalid',
    '-c', 'commit.gpgsign=false', '-c', 'core.hooksPath=.git/no-hooks', ...args], { cwd: root, encoding: 'utf8', stdio: 'pipe' }).trim()
  git('init', '-q')
  const migration = "SET lock_timeout = '2s';\nCREATE INDEX CONCURRENTLY orders_idx ON orders(id);\nRESET lock_timeout;\n"
  writeFileSync(join(root, 'clean.sql'), migration)
  git('add', 'clean.sql')
  git('commit', '-qm', 'Scan target')
  const commit = git('rev-parse', 'HEAD')
  const scanArgs = ['scan', 'clean.sql', '--format', 'json']
  expect(await run([...scanArgs, '--output', 'scan.json'], 0)).toBe('')
  const scan = load('scan.json')
  expect(scan).toMatchObject({ commit, coverage: { status: 'complete' }, findings: [] })
  const signFlags = ['--receipt-key', 'env:BOREA_TEST_KEY']
  const deploy = ['deploy-receipt', '--repo', 'example/service', '--commit', commit, '--artifact', `sha256:${sha('image')}`, ...signFlags]
  const verify = ['verify-closure', '--scan', 'scan.json', '--receipt', 'receipt.json', ...signFlags]
  for (const [environment, status, count, state] of [
    ['staging', 'rolled_out', '3', 'verified_in_code_only'], ['production', 'rolled_back', '0', 'verified_in_code_only'],
    ['production', 'partial', '3', 'partial_rollout'], ['production', 'rolled_out', '2', 'partial_rollout'],
    ['production', 'rolled_out', '3', 'verified_in_production'],
  ]) {
    expect(await run([...deploy, '--env', environment, '--status', status, '--replicas-updated', count, '--replicas-total', '3', '--output', 'receipt.json'], 0)).toBe('')
    const receipt = load('receipt.json')
    expect(JSON.stringify(receipt).includes(key)).toBe(false)
    expect(receipt.signature).toMatch(/^[0-9a-f]{64}$/)
    if (state === 'partial_rollout') expect(receipt.status).toBe('partial')
    expect(await run(verify, state === 'verified_in_production' ? 0 : 2)).toBe(state)
  }
  const receipt = load('receipt.json')
  save('scan.json', { ...scan, coverage: { status: 'partial' } })
  expect(await run(verify, 2)).toBe('incomplete_coverage')
  for (const change of [{ commit: 'f'.repeat(40) }, { findings: [{ severity: 'high' }] }]) {
    save('scan.json', { ...scan, ...change })
    expect(await run(verify, 2)).toBe('unverified')
  }
  save('scan.json', scan)
  save('receipt.json', { ...receipt, signature: '0'.repeat(64) })
  expect(await run(verify, 2)).toBe('unverified')
  writeFileSync(join(root, 'receipt.json'), `{"status":"partial",${JSON.stringify(receipt).slice(1)}`)
  expect(await run(verify, 2)).toBe('unverified')
  rmSync(join(root, 'receipt.json'))
  expect(await run(verify, 2)).toBe('unverified')
  writeFileSync(join(root, 'clean.sql'), migration.replace('orders_idx', 'other_idx'))
  expect(JSON.parse(await run(scanArgs, 0)).commit).toBeUndefined()
  writeFileSync(join(root, 'ignored.sql'), migration)
  writeFileSync(join(root, '.gitignore'), 'ignored.sql\n')
  expect(JSON.parse(await run(['scan', 'ignored.sql', '--format', 'json'], 0)).commit).toBeUndefined()
  expect(JSON.parse(await run([...deploy, '--env', 'production'], 0)).commit).toBe(commit)
}, 15000)
