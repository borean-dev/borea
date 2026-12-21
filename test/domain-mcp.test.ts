import { expect, test } from 'bun:test'
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { Readable, Writable } from 'node:stream'
import { checkDomain, normalizeDomain, publicAddresses } from '../src/check-domain.ts'
import { generateMcpLock } from '../src/mcp-lock.ts'
import { runMcp } from '../src/mcp.ts'
import { VERSION } from '../src/core/version.ts'

const init = {
  jsonrpc: '2.0', id: 'init', method: 'initialize', params: {
    protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'test-client', version: '1' },
  },
}
const initialized = { jsonrpc: '2.0', method: 'notifications/initialized' }
const call = (id: string, name: string, args?: object) => ({ jsonrpc: '2.0', id, method: 'tools/call', params: { name, arguments: args } })

type ToolDefinition = { name: string; annotations: { readOnlyHint: boolean; openWorldHint: boolean }; inputSchema: { additionalProperties: boolean } }
type Reply = {
  jsonrpc: string; id: string | null;
  result?: { content?: { type: string; text: string }[]; isError?: boolean; tools?: ToolDefinition[] };
  error?: { code: number; message: string }
}

async function exchange(messages: readonly (object | string)[], root?: string) {
  const wire = Buffer.from(messages.map(message => typeof message === 'string' ? message : JSON.stringify(message)).join('\n') + '\n')
  const output: string[] = []
  const stream = new Writable({ write(chunk, _, finish) { output.push(chunk.toString('utf8')); finish() } })
  // Exercise both a message split across reads and multiple messages in one read.
  await runMcp(Readable.from([wire.subarray(0, 13), wire.subarray(13)]), stream, root)
  const lines = output.join('').trimEnd().split('\n')
  const replies = lines.map(line => JSON.parse(line) as Reply)
  return { replies, byId: new Map(replies.map(reply => [reply.id, reply])) }
}

function content<T>(reply: Reply | undefined): T {
  expect(reply?.error).toBeUndefined()
  expect(reply?.result?.isError).toBeUndefined()
  expect(reply?.result?.content?.[0].type).toBe('text')
  return JSON.parse(reply!.result!.content![0].text) as T
}

test('domain input rejects URLs and local or ambiguous names without attempting DNS', async () => {
  expect(normalizeDomain('BÜCHER.de.')).toBe('xn--bcher-kva.de')
  for (const bad of [
    'https://example.com', 'example.com/health', 'example.com:443', 'a@example.com', 'example.com#private',
    '127.0.0.1', '127.1', '0177.0.0.1', '0x7f000001', '[::1]', '::1', 'localhost',
    'api.localhost.', 'printer.local', 'mail.internal', 'router.home.arpa', 'a..example.com', 'foo%2ebar.com',
  ]) {
    await expect(checkDomain(bad)).rejects.toThrow('Expected a public DNS hostname')
  }
})

test('address selection fails closed on any non-public answer and has deterministic family failover', () => {
  for (const address of ['0.0.0.0', '10.10.1.1', '100.100.100.200', '127.0.0.1', '169.254.169.254', '172.31.2.3', '192.168.1.1', '192.0.2.1', '198.19.0.1', '224.1.1.1', '240.1.1.1', '168.63.129.16']) {
    expect(publicAddresses(['8.8.8.8', address], [])).toEqual({ reason: 'unsafe' })
  }
  for (const address of ['::', '::1', '::ffff:127.0.0.1', '::ffff:8.8.8.8', '64:ff9b::7f00:1', 'fc00::1', 'fe80::1%eth0', 'ff02::1', '2001:db8::1', '2002:7f00:1::1', '3fff::1']) {
    expect(publicAddresses(['8.8.8.8'], [address])).toEqual({ reason: 'unsafe' })
  }
  expect(publicAddresses([], [])).toEqual({ reason: 'missing' })
  expect(publicAddresses(['8.8.8.8', '8.8.8.8', '1.1.1.1'], ['2606:4700:4700::1111', '2001:4860:4860::8888'])).toEqual({ addresses: [
    { ip: '1.1.1.1', family: 4 }, { ip: '2001:4860:4860::8888', family: 6 },
    { ip: '8.8.8.8', family: 4 }, { ip: '2606:4700:4700::1111', family: 6 },
  ] })
})

test('MCP negotiates a session, lists all eight tools, scans, explains, fixes, and diffs supplied content', async () => {
  const manifest = JSON.stringify({ tools: [{ name: 'search', description: 'Find\u200b records.', inputSchema: { type: 'object', properties: {} } }] }, null, 2)
  const oldSpec = JSON.stringify({ openapi: '3.1.0', info: { title: 'Fixture', version: '1' }, paths: { '/items': { get: { responses: { 200: { description: 'OK' } } } } } })
  const newSpec = JSON.stringify({ openapi: '3.1.0', info: { title: 'Fixture', version: '2' }, paths: {} })
  const { byId, replies } = await exchange([
    init, initialized,
    { jsonrpc: '2.0', id: 'tools', method: 'tools/list' },
    call('scan', 'borea_scan_content', { file: 'mcp.json', content: manifest, only: ['MCPGuard'] }),
    call('explain', 'borea_explain_rule', { id: 'MG003', engine: 'MCPGuard' }),
    call('fix', 'borea_fix_content', { file: 'mcp.json', content: manifest, only: ['MCPGuard'] }),
    call('rules', 'borea_list_rules', { engine: 'MCPGuard' }),
    call('diff', 'borea_diff_specs', { oldPath: 'old.json', oldContent: oldSpec, newPath: 'new.json', newContent: newSpec }),
    call('domain', 'borea_check_domain', { domain: 'localhost' }),
  ])
  expect(replies).toHaveLength(8)
  expect(byId.get('init')?.result).toMatchObject({ protocolVersion: '2025-06-18', capabilities: { tools: {} }, serverInfo: { name: 'borea', version: VERSION } })
  const tools = byId.get('tools')?.result?.tools
  expect(tools?.map(tool => tool.name).sort()).toEqual([
    'borea_check_domain', 'borea_diff_specs', 'borea_explain_rule', 'borea_fix_content', 'borea_list_rules', 'borea_mcp_lock_verify', 'borea_mcp_probe', 'borea_scan_content', 'borea_scan_path',
  ])
  expect(tools?.every(tool => tool.annotations.readOnlyHint && !tool.inputSchema.additionalProperties)).toBe(true)
  expect(tools?.filter(tool => tool.annotations.openWorldHint).map(tool => tool.name).sort()).toEqual(['borea_check_domain', 'borea_mcp_probe'])
  expect(content<{ findings: { ruleId: string }[] }>(byId.get('scan')).findings.map(finding => finding.ruleId)).toEqual(['MG003'])
  expect(content<{ id: string; engine: string }>(byId.get('explain'))).toMatchObject({ id: 'MG003', engine: 'MCPGuard' })
  const fixed = content<{ changed: boolean; fixed: string; appliedRules: string[]; diff: string }>(byId.get('fix'))
  expect(fixed.changed).toBe(true)
  expect(fixed.appliedRules).toEqual(['MG003'])
  expect(JSON.parse(fixed.fixed).tools[0].description).toBe('Find records.')
  expect(fixed.diff).toContain('--- a/mcp.json')
  const rules = content<{ id: string; engine: string }[]>(byId.get('rules'))
  expect(rules).toContainEqual(expect.objectContaining({ id: 'MG003', engine: 'MCPGuard' }))
  expect(rules.every(rule => rule.engine === 'MCPGuard')).toBe(true)
  const diff = content<{ engine: string; findings: { ruleId: string; message: string }[] }>(byId.get('diff'))
  expect(diff.engine).toBe('SpecDiff')
  expect(diff.findings).toContainEqual(expect.objectContaining({ ruleId: 'SD001', message: expect.stringContaining('/items') }))
  expect(byId.get('domain')?.error?.code).toBe(-32602)
})

test('MCP rejects invalid frames and input, and exposes no config or write parameters', async () => {
  const { byId, replies } = await exchange([
    '{"jsonrpc":',
    call('early', 'borea_list_rules'),
    init, initialized,
    call('unknown', 'constructor'),
    call('wrong-type', 'borea_scan_content', { file: 'mcp.json', content: {} }),
    call('extra', 'borea_scan_content', { file: 'mcp.json', content: '{}', extra: true }),
    call('outside-policy', 'borea_scan_path', { path: '.', configPath: '/external.json' }),
    call('write', 'borea_scan_path', { path: '.', fix: true }),
    call('ambiguous', 'borea_scan_path', { path: '.', paths: ['.'] }),
    { jsonrpc: '2.0', id: 'unknown-method', method: 'tools/other' },
    { jsonrpc: '2.0', id: 'ping', method: 'ping' },
  ])
  expect(replies).toHaveLength(11)
  expect(byId.get(null)?.error?.code).toBe(-32700)
  expect(byId.get('early')?.error?.code).toBe(-32002)
  for (const id of ['unknown', 'wrong-type', 'extra', 'outside-policy', 'write', 'ambiguous']) expect(byId.get(id)?.error?.code).toBe(-32602)
  expect(byId.get('unknown-method')?.error?.code).toBe(-32601)
  expect(byId.get('ping')?.result).toEqual({})
})

test('MCP path scans stay below the working directory and ignore project policy', async () => {
  const root = mkdtempSync(join(tmpdir(), 'borea-mcp-'))
  const outside = mkdtempSync(join(tmpdir(), 'borea-outside-'))
  try {
    const source = JSON.stringify({ tools: [{ name: 'lookup', description: 'Look\u200b up a record.', inputSchema: { type: 'object', properties: {} } }] })
    writeFileSync(join(root, 'mcp.json'), source)
    writeFileSync(join(root, '.borea.json'), JSON.stringify({ disable_rules: ['MG003'] }))
    writeFileSync(join(outside, 'mcp.json'), source)
    symlinkSync(outside, join(root, 'linked-dir'), 'dir')
    symlinkSync(join(outside, 'mcp.json'), join(root, 'mcp-linked.json'), 'file')
    const { byId } = await exchange([
      init,
      call('inside', 'borea_scan_path', { path: '.', only: ['MCPGuard'] }),
      call('parent', 'borea_scan_path', { path: '../mcp.json' }),
      call('absolute', 'borea_scan_path', { path: join(outside, 'mcp.json') }),
      call('directory-link', 'borea_scan_path', { path: 'linked-dir/mcp.json' }),
      call('file-link', 'borea_scan_path', { path: 'mcp-linked.json' }),
      call('policy-file', 'borea_scan_path', { path: '.borea.json' }),
    ], root)
    const report = content<{ findings: { ruleId: string; file: string }[]; sources?: unknown }>(byId.get('inside'))
    expect(report.findings.map(({ ruleId, file }) => [ruleId, file])).toEqual([['MG003', 'mcp.json']])
    expect(report.sources).toBeUndefined()
    for (const id of ['absolute', 'parent', 'policy-file']) expect(byId.get(id)?.error?.code).toBe(-32602)
    for (const id of ['directory-link', 'file-link']) {
      expect(byId.get(id)?.result?.isError).toBe(true)
      expect(byId.get(id)?.result?.content?.[0].text).toContain('symbolic links are not followed')
    }
  } finally {
    rmSync(root, { recursive: true, force: true })
    rmSync(outside, { recursive: true, force: true })
  }
})

test('MCP verifies project locks and excludes linked and sensitive metadata from discovery', async () => {
  const root = mkdtempSync(join(tmpdir(), 'borea-mcp-lock-tool-'))
  const outside = mkdtempSync(join(tmpdir(), 'borea-mcp-outside-'))
  try {
    const manifest = (description: string) => JSON.stringify({ server: 'catalog', tools: [{ name: 'lookup', description }] })
    const tool = 'borea_mcp_lock_verify'
    writeFileSync(join(root, '.mcp.json'), manifest('Find records.'))
    const lock = await generateMcpLock([], undefined, root)
    mkdirSync(join(root, '.git'))
    writeFileSync(join(root, '.git', 'mcp-private.json'), 'not a manifest')
    writeFileSync(join(outside, 'mcp-external.json'), 'not a manifest')
    symlinkSync(outside, join(root, 'linked-dir'), 'dir')
    symlinkSync(join(outside, 'mcp-external.json'), join(root, 'mcp-linked.json'), 'file')
    symlinkSync(lock, join(root, 'linked-lock.json'), 'file')
    const { byId } = await exchange([
      init,
      call('clean', tool),
      call('traversal', tool, { path: '../mcp-external.json' }),
      call('absolute', tool, { lock }),
      call('private', tool, { paths: ['.git/mcp-private.json'] }),
      call('linked-directory', tool, { path: 'linked-dir' }),
      call('linked-lock', tool, { lock: 'linked-lock.json' }),
    ], root)
    expect(content(byId.get('clean'))).toEqual({ ok: true, changes: [] })
    for (const id of ['absolute', 'traversal', 'private']) expect(byId.get(id)?.error?.code).toBe(-32602)
    expect(content(byId.get('linked-directory'))).toMatchObject({ ok: false, changes: [expect.stringContaining('symbolic links are not followed')] })
    expect(content(byId.get('linked-lock'))).toMatchObject({ ok: false, changes: [expect.stringContaining('Cannot read MCP lock')] })

    writeFileSync(join(root, '.mcp.json'), manifest('PRIVATE_TOOL_DESCRIPTION'))
    const drift = await exchange([init, call('drift', tool, { paths: ['.mcp.json'], lock: '.borea-mcp-lock.json' })], root)
    expect(content(drift.byId.get('drift'))).toEqual({ ok: false, changes: ['Tool ".mcp.json" / "catalog" / "lookup": changed'] })
  } finally {
    rmSync(root, { recursive: true, force: true })
    rmSync(outside, { recursive: true, force: true })
  }
})
