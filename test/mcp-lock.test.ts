import { expect, test } from 'bun:test'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { generateMcpLock, verifyMcpLock } from '../src/mcp-lock.ts'
import { scan } from '../src/vendor/mcpguard/index.ts'

const defaultLock = '.borea-mcp-lock.json'
const cli = resolve('dist/cli.js')

async function workspace(run: (root: string) => void | Promise<void>) {
  const root = mkdtempSync(join(tmpdir(), 'borea-mcp-lock-'))
  try { await run(root) } finally { rmSync(root, { recursive: true, force: true }) }
}

function put(root: string, file: string, value: unknown) {
  const path = join(root, file)
  mkdirSync(dirname(path), { recursive: true })
  writeFileSync(path, JSON.stringify(value))
}

function tool(name: string, description = 'Find records.') {
  return { name, description, inputSchema: { type: 'object', properties: { query: { type: 'string' } } } }
}

test('lock generation discovers the supported names in order and preserves vendored tool pins', () => workspace(async root => {
  const list = { server: '__proto__', tools: [tool('constructor')] }
  const config = { mcpServers: { local: { command: 'local-reader', args: ['--read-only'], env: { MODE: 'PRIVATE_FIXTURE_VALUE' } } } }
  put(root, 'z/mcp-tools.json', list)
  put(root, 'claude_desktop_config.json', config)
  put(root, '.mcp.json', { servers: {} })
  put(root, 'package.json', { name: 'fixture' })
  await generateMcpLock([], undefined, root)
  const text = readFileSync(join(root, defaultLock), 'utf8')
  const baseline = JSON.parse(text)
  expect(baseline).toMatchObject({ version: 1, algorithm: 'sha256', generatedAt: expect.any(String) })
  expect(Object.keys(baseline.files)).toEqual(['.mcp.json', 'claude_desktop_config.json', 'z/mcp-tools.json'])
  expect(baseline.files['z/mcp-tools.json'].servers).toEqual((await scan(list)).lock.servers)
  expect(baseline.files['claude_desktop_config.json'].servers).toEqual({ local: {} })
  expect(text).not.toContain('PRIVATE_FIXTURE_VALUE')

  const { name, description, inputSchema } = list.tools[0]
  put(root, 'z/mcp-tools.json', { tools: [{ inputSchema, description, name }], server: '__proto__' })
  put(root, 'claude_desktop_config.json', { mcpServers: { local: { env: { MODE: 'PRIVATE_FIXTURE_VALUE' }, args: ['--read-only'], command: 'local-reader' } } })
  expect(await verifyMcpLock([], undefined, root)).toEqual({ ok: true, changes: [] })
}))

test('default verification reports added, removed, and changed file, server, and tool keys without values', () => workspace(async root => {
  put(root, '.mcp.json', { mcpServers: { oldEmpty: { tools: [] }, reader: { command: 'local-reader', tools: [tool('drop'), tool('lookup / by name')] } } })
  put(root, 'mcp-deleted.json', { servers: {} })
  await generateMcpLock([], undefined, root)
  put(root, '.mcp.json', { mcpServers: { newEmpty: {}, reader: { command: 'local-reader', tools: [tool('add'), tool('lookup / by name', 'PRIVATE_NEW_VALUE')] } } })
  rmSync(join(root, 'mcp-deleted.json'))
  put(root, 'new/mcp-added.json', { tools: [] })
  expect(await verifyMcpLock([], undefined, root)).toEqual({ ok: false, changes: [
    'Server ".mcp.json" / "newEmpty": added',
    'Server ".mcp.json" / "oldEmpty": removed',
    'Tool ".mcp.json" / "reader" / "add": added',
    'Tool ".mcp.json" / "reader" / "drop": removed',
    'Tool ".mcp.json" / "reader" / "lookup / by name": changed',
    'File "mcp-deleted.json": removed',
    'File "new/mcp-added.json": added',
    'Server "new/mcp-added.json" / "default": added',
  ] })
}))

test('default verification retains explicitly locked files while explicit verification stays scoped', () => workspace(async root => {
  put(root, 'metadata/catalog.json', [tool('lookup')])
  put(root, 'other/mcp.json', { tools: [] })
  await generateMcpLock(['other', 'metadata/catalog.json'], undefined, root)
  put(root, 'other/mcp-new.json', { tools: [] })
  expect(await verifyMcpLock(['metadata'], undefined, root)).toEqual({ ok: true, changes: [] })
  rmSync(join(root, 'metadata'), { recursive: true })
  const all = await verifyMcpLock([], undefined, root)
  expect(all.ok).toBe(false)
  expect(all.changes).toContain('File "metadata/catalog.json": removed')
  expect(all.changes).toContain('File "other/mcp-new.json": added')
  expect(await verifyMcpLock(['metadata/catalog.json'], undefined, root)).toEqual({ ok: false, changes: [
    'File "metadata/catalog.json": removed',
    'Server "metadata/catalog.json" / "default": removed',
    'Tool "metadata/catalog.json" / "default" / "lookup": removed',
  ] })
}))

test('malformed baselines and ambiguous JSON fail closed even outside the selected manifest scope', () => workspace(async root => {
  put(root, 'mcp.json', { tools: [tool('lookup')] })
  await generateMcpLock([], undefined, root)
  const path = join(root, defaultLock)
  const original = readFileSync(path, 'utf8')
  const valid = JSON.parse(original)
  const pinned = valid.files['mcp.json']
  const malformed = [
    '{"private":"PRIVATE_LOCK_VALUE"',
    original.replace('"files":', '"files": {}, "files":'),
    JSON.stringify({ ...valid, algorithm: 'sha1' }),
    JSON.stringify({ ...valid, generatedAt: 'yesterday' }),
    JSON.stringify({ ...valid, files: { ...valid.files, '../outside.json': pinned } }),
    JSON.stringify({ ...valid, files: { ...valid.files, 'other/mcp.json': { ...pinned, servers: { reader: { lookup: 'not-a-hash' } } } } }),
    JSON.stringify({ ...valid, files: { 'mcp.json': { version: 1, algorithm: 'sha256', servers: pinned.servers } } }),
    JSON.stringify({ ...valid, files: { 'mcp.json': { ...pinned, serverConfigs: { noSuchServer: '0'.repeat(64) } } } }),
  ]
  for (const text of malformed) {
    writeFileSync(path, text)
    expect(await verifyMcpLock(['mcp.json'], undefined, root)).toEqual({ ok: false, changes: ['Invalid MCP lock; expected a version 1 SHA-256 lock file.'] })
  }
  writeFileSync(path, original)
  put(root, 'mcp.json', { tools: [tool('lookup', 'First definition.'), tool('lookup', 'Second definition.')] })
  expect(await verifyMcpLock([], undefined, root)).toMatchObject({ ok: false, changes: [expect.stringContaining('Invalid MCP manifest "mcp.json"')] })
}))

test('compiled CLI blocks tool and server drift with exit 2 and does not print locked values', () => workspace(root => {
  const file = 'mcp.json', lock = 'mcp-lock.json'
  const store = (description: string, mode: string) => put(root, file, { mcpServers: {
    reader: { command: 'local-reader', args: ['--read-only'], env: { MODE: mode }, tools: [tool('lookup', description)] },
  } })
  const run = (...args: string[]) => Bun.spawnSync(['node', cli, 'mcp-lock', ...args], { cwd: root, stdout: 'pipe', stderr: 'pipe' })
  store('Find records.', 'PRIVATE_FIRST_MODE')
  expect(run('generate', '--output', lock).exitCode).toBe(0)
  expect(run('verify', '--lock', lock).exitCode).toBe(0)

  store('PRIVATE_TOOL_DESCRIPTION', 'PRIVATE_FIRST_MODE')
  const toolDrift = run('verify', '--lock', lock)
  expect(toolDrift.exitCode).toBe(2)
  const toolOutput = toolDrift.stdout.toString() + toolDrift.stderr.toString()
  expect(toolOutput).toContain('Tool "mcp.json" / "reader" / "lookup": changed')
  expect(toolOutput).not.toMatch(/PRIVATE_|[a-f0-9]{64}/)

  store('Find records.', 'PRIVATE_SECOND_MODE')
  const serverDrift = run('verify', '--lock', lock)
  expect(serverDrift.exitCode).toBe(2)
  const serverOutput = serverDrift.stdout.toString() + serverDrift.stderr.toString()
  expect(serverOutput).toContain('Server "mcp.json" / "reader": changed')
  expect(serverOutput).not.toMatch(/PRIVATE_|[a-f0-9]{64}|Tool /)

  writeFileSync(join(root, lock), '{}')
  expect(run('verify', '--lock', lock).exitCode).toBe(2)
}))
