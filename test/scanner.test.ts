import { expect, test } from 'bun:test'
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'

const cli = resolve('dist/cli.js'), action = resolve('dist/action.js')
const migration = 'CREATE INDEX users_email ON users(email);\n'

function node(entry: string, args: string[], cwd?: string, env = process.env) {
  const run = Bun.spawnSync(['node', entry, ...args], { cwd, env, stdout: 'pipe', stderr: 'pipe' })
  return { code: run.exitCode, out: run.stdout.toString(), err: run.stderr.toString() }
}

function workspace(run: (root: string) => void) {
  const root = mkdtempSync(join(tmpdir(), 'borea-cli-test-'))
  try { run(root) } finally { rmSync(root, { recursive: true, force: true }) }
}

test('compiled Node CLI has help, version and real rule metadata', () => {
  expect(node(cli, ['--version'])).toEqual({ code: 0, out: '2.0.0\n', err: '' })
  expect(node(cli, ['--help']).out).toContain('borea <command>')
  const result = node(cli, ['rules', '--engine', 'DDLWatch', '--json'])
  expect(result.code).toBe(0)
  expect(JSON.parse(result.out)).toContainEqual(expect.objectContaining({ id: 'DW001', engine: 'DDLWatch' }))
  expect(node(cli, ['explain', 'GHALint/GA001']).out).toContain('https://ghalint.borean.dev/')
  expect(node(cli, ['scan', '--format', 'unknown']).code).toBe(1)
  expect(node(cli, ['fix', '--upload']).code).toBe(1)
})

test('compiled CLI honors init policy, severity, filters, explicit and automatic baselines', () => workspace(root => {
  writeFileSync(join(root, 'migration.sql'), migration)
  const initialized = node(cli, ['init'], root)
  expect(initialized.code).toBe(0)
  expect(readFileSync(join(root, '.borea.toml'), 'utf8')).toContain('DDLWatch')
  expect(node(cli, ['init'], root).code).toBe(1)
  const risky = node(cli, ['scan', '.', '--only', 'DDLWatch', '--format', 'json', '--fail-on', 'info'], root)
  expect(risky.code).toBe(2)
  expect(JSON.parse(risky.out).findings).toContainEqual(expect.objectContaining({ ruleId: 'DW001', file: 'migration.sql' }))
  expect(node(cli, ['scan', '--exclude', 'DDLWatch', '--fail-on', 'info', '--quiet'], root)).toEqual({ code: 0, out: '', err: '' })
  expect(node(cli, ['baseline', '.', '--output', '.borea-baseline.json'], root).code).toBe(0)
  const suppressed = node(cli, ['scan', '.', '--fail-on', 'info', '--format', 'json'], root)
  expect(suppressed.code).toBe(0)
  expect(JSON.parse(suppressed.out).suppressedCount).toBeGreaterThan(0)
  expect(node(cli, ['scan', '--no-baseline', '--fail-on', 'info', '--quiet'], root).code).toBe(2)
  expect(node(cli, ['scan', '--baseline', '.borea-baseline.json', '--fail-on', 'info', '--quiet'], root).code).toBe(0)
  expect(node(cli, ['scan', '--baseline', '.borea-baseline.json', '--no-baseline'], root).code).toBe(1)
}))

test('compiled CLI previews a safe fix without writing and then applies it', () => workspace(root => {
  const path = join(root, 'nginx.conf')
  const before = 'server {\n  listen 80;\n  server_tokens on;\n}\n'
  writeFileSync(path, before)
  const preview = node(cli, ['fix', 'nginx.conf', '--only', 'NginxSec', '--dry-run'], root)
  expect(preview.code).toBe(0)
  expect(preview.out).toContain('-  server_tokens on;')
  expect(preview.out).toContain('+  server_tokens off;')
  expect(readFileSync(path, 'utf8')).toBe(before)
  const applied = node(cli, ['scan', 'nginx.conf', '--fix', '--only', 'NginxSec', '--format', 'json', '--fail-on', 'none'], root)
  expect(applied.code).toBe(0)
  expect(JSON.parse(applied.out).findings.find((f: { ruleId: string }) => f.ruleId === 'NG007')).toBeUndefined()
  expect(readFileSync(path, 'utf8')).toBe(before.replace('server_tokens on', 'server_tokens off'))
}))

test('compiled CLI compares OpenAPI and Protobuf and blocks breaking removals', () => workspace(root => {
  const before = { openapi: '3.1.0', info: { title: 'People', version: '1.0' }, paths: { '/people': { get: { responses: { '200': { description: 'OK' } } } } } }
  writeFileSync(join(root, 'old.json'), JSON.stringify(before))
  writeFileSync(join(root, 'new.yaml'), 'openapi: 3.1.0\ninfo:\n  title: People\n  version: 1.0.0\npaths: {}\n')
  writeFileSync(join(root, 'old.proto'), 'syntax = "proto3";\nmessage Person { string name = 1; }\n')
  writeFileSync(join(root, 'new.proto'), 'syntax = "proto3";\nmessage Person {}\n')
  for (const [old, next, engine] of [['old.json', 'new.yaml', 'SpecDiff'], ['old.proto', 'new.proto', 'ProtoDiff']]) {
    const change = node(cli, ['diff', old, next, '--format', 'json'], root)
    expect(change.code).toBe(2)
    expect(JSON.parse(change.out).findings).toContainEqual(expect.objectContaining({ engine, file: next }))
    expect(node(cli, ['diff', old, old, '--quiet'], root).code).toBe(0)
  }
}))

test('compiled MCP exchanges newline-delimited JSON-RPC without extra stdout output', () => {
  const manifest = JSON.stringify({ tools: [{ name: 'find', description: 'Find\u200b records', inputSchema: { type: 'object' } }] })
  const requests = [
    { id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'smoke', version: '2' } } },
    { id: 2, method: 'tools/list' },
    { id: 3, method: 'tools/call', params: { name: 'borea_scan_content', arguments: { file: 'mcp.json', content: manifest, only: ['MCPGuard'] } } },
    { id: 4, method: 'tools/call', params: { name: 'borea_explain_rule', arguments: { id: 'MG003' } } },
    { id: 5, method: 'tools/call', params: { name: 'borea_fix_content', arguments: { file: 'mcp.json', content: manifest, only: ['MCPGuard'] } } },
  ]
  const wire = requests.map(request => JSON.stringify({ jsonrpc: '2.0', ...request })).join('\n') + '\n'
  const run = Bun.spawnSync(['node', cli, 'mcp'], { stdin: Buffer.from(wire), stdout: 'pipe', stderr: 'pipe' })
  expect(run.exitCode).toBe(0)
  expect(run.stderr.toString()).toBe('')
  const replies = run.stdout.toString().trimEnd().split('\n').map(line => JSON.parse(line))
  const results = new Map(replies.map(reply => [reply.id, reply.result]))
  expect(replies).toHaveLength(5)
  expect(results.get(1).serverInfo.version).toBe('2.0.0')
  expect(results.get(2).tools).toHaveLength(7)
  expect(JSON.parse(results.get(3).content[0].text).findings.map((f: { ruleId: string }) => f.ruleId)).toContain('MG003')
  expect(JSON.parse(results.get(4).content[0].text).engine).toBe('MCPGuard')
  expect(JSON.parse(results.get(5).content[0].text).changed).toBe(true)
})

test('compiled Action emits native annotations, Markdown and SARIF before applying the threshold', () => workspace(root => {
  writeFileSync(join(root, 'migration.sql'), migration)
  const output = join(root, 'outputs'), summary = join(root, 'summary')
  const run = node(action, [], root, { ...process.env, GITHUB_EVENT_PATH: '', GITHUB_OUTPUT: output, GITHUB_STEP_SUMMARY: summary,
    RUNNER_TEMP: root, BOREA_ONLY: 'DDLWatch', BOREA_FAIL: 'info', BOREA_COMMENT: 'false' })
  expect(run.code).toBe(2)
  expect(run.out).toMatch(/::(?:error|warning|notice) file=migration\.sql,line=1/)
  const sarif = readFileSync(output, 'utf8').match(/^sarif=(.+)$/m)?.[1]
  expect(sarif && existsSync(sarif)).toBe(true)
  expect(JSON.parse(readFileSync(sarif!, 'utf8')).version).toBe('2.1.0')
  expect(readFileSync(summary, 'utf8')).toContain('DDLWatch')
}))
