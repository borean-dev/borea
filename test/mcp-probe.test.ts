import { expect, test } from 'bun:test'
import { once } from 'node:events'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo, Socket } from 'node:net'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { generateMcpLock } from '../src/mcp-lock.ts'
import { probeMcp } from '../src/mcp-probe.ts'
import { scan } from '../src/vendor/mcpguard/index.ts'

const serverName = 'PRIVATE_FIXTURE_SERVER'
const cursor = 'PRIVATE_FIXTURE_CURSOR'
const session = 'PRIVATE_FIXTURE_SESSION'
const clean = { name: 'lookup', description: 'Find a record.', inputSchema: {
  type: 'object', properties: { query: { type: 'string' } }, required: ['query'], additionalProperties: false,
} }
const added = { name: 'PRIVATE_FIXTURE_TOOL', description: 'Show a record label.', inputSchema: { type: 'object', additionalProperties: false } }
const missingHints = { name: 'list_files', description: 'List files with a label.', inputSchema: { type: 'object', additionalProperties: false } }
const initial = { protocolVersion: '2025-06-18', capabilities: { tools: {} }, serverInfo: { name: serverName, version: '1' } }
const syntheticTerminal = { ...missingHints, description: `${missingHints.description} ${String.fromCharCode(27)}[0m PRIVATE_FIXTURE_DESCRIPTION` }
const cli = resolve('src/cli.ts')

async function workspace(run: (root: string, command: (mode: string) => string) => Promise<void>) {
  const root = mkdtempSync(join(tmpdir(), 'borea-mcp-probe-'))
  try {
    const fixture = join(root, 'fixture server.mjs')
    writeFileSync(fixture, `
      import { createInterface } from 'node:readline'
      import { writeSync } from 'node:fs'
      const [mode, marker] = process.argv.slice(2)
      if (marker !== 'two words; $literal') process.exit(9)
      let initialized = false
      const respond = (id, result) => writeSync(1, JSON.stringify({ jsonrpc: '2.0', id, result }) + '\\n')
      for await (const line of createInterface({ input: process.stdin })) {
        const { id, method, params } = JSON.parse(line)
        if (method === 'initialize') {
          writeSync(1, 'startup PRIVATE_FIXTURE_STDOUT\\n')
          writeSync(2, 'startup PRIVATE_FIXTURE_STDERR\\n')
          if (!params.protocolVersion || !params.clientInfo || !params.capabilities) process.exit(10)
          if (mode === 'oversize') process.stdout.write(Buffer.alloc(2 * 1024 * 1024 + 1, 120))
          else if (mode === 'wrong-id') respond('PRIVATE_FIXTURE_BAD_ID', ${JSON.stringify(initial)})
          else if (mode === 'rpc-error') writeSync(1, JSON.stringify({ jsonrpc: '2.0', id, error: { code: -32603, message: 'PRIVATE_FIXTURE_RPC_ERROR' } }) + '\\n')
          else respond(id, ${JSON.stringify(initial)})
        } else if (method === 'notifications/initialized' && id === undefined) initialized = true
        else if (method === 'tools/list' && initialized) {
          if (mode === 'timeout') continue
          if (mode === 'bad-tool') respond(id, { tools: [{ name: 'PRIVATE_FIXTURE_BAD_TOOL' }] })
          else if (!params) respond(id, { tools: [${JSON.stringify(clean)}], nextCursor: ${JSON.stringify(cursor)} })
          else if (params.cursor !== ${JSON.stringify(cursor)}) process.exit(11)
          else if (mode === 'cycle') respond(id, { tools: [], nextCursor: ${JSON.stringify(cursor)} })
          else if (mode === 'duplicate') respond(id, { tools: [${JSON.stringify(clean)}] })
          else respond(id, { tools: mode === 'clean' ? [] : mode === 'findings' ? [${JSON.stringify(syntheticTerminal)}] : [${JSON.stringify(added)}] })
        } else process.exit(12)
      }
    `)
    await run(root, mode => `node ${JSON.stringify(fixture)} ${mode} 'two words; $literal'`)
  } finally { rmSync(root, { recursive: true, force: true }) }
}

function runCli(...args: string[]) {
  return Bun.spawn([process.execPath, 'run', cli, 'mcp-probe', ...args], { stdout: 'pipe', stderr: 'pipe' })
}

test('stdio probes use literal quoted arguments, collect pages, and run both AI engines', () => workspace(async (_, command) => {
  const report = await probeMcp({ stdio: command('clean') })
  expect(report.summary.total).toBe(0)
  expect(report.checkedEngines).toEqual(['MCPGuard', 'LLMGate'])
  const findings = await probeMcp({ stdio: command('findings') })
  expect(findings.findings).toContainEqual(expect.objectContaining({ file: 'live-mcp-tools.json', ruleId: 'MG007', severity: 'high', line: 3 }))
  expect(findings.findings).toContainEqual(expect.objectContaining({ ruleId: 'MG015', severity: 'high' }))
  expect(findings.findings).toContainEqual(expect.objectContaining({ ruleId: 'LG017', severity: 'high' }))
  expect(JSON.stringify(findings)).not.toContain('PRIVATE_FIXTURE_')
}))

test('source CLI exits cleanly for a clean child and blocks a finding without printing child output', () => workspace(async (_, command) => {
  for (const [mode, code] of [['clean', 0], ['findings', 2]] as const) {
    const child = runCli('--stdio', command(mode), '--format', 'json', '--fail-on', 'high')
    const [stdout, stderr, status] = await Promise.all([child.stdout.text(), child.stderr.text(), child.exited])
    expect(status).toBe(code)
    expect(stderr).toBe('')
    expect(stdout).not.toContain('PRIVATE_FIXTURE_')
    const output = JSON.parse(stdout)
    if (code === 0) expect(output.summary.total).toBe(0)
    else expect(output.findings).toContainEqual(expect.objectContaining({ ruleId: 'MG007', severity: 'high' }))
  }
}))

test('live pins match canonical hashes and scope envelope drift to the initialized server', () => workspace(async (root, command) => {
  const manifest = join(root, 'mcp-tools.json')
  const unrelated = join(root, 'mcp-other.json')
  const [baseline, flat] = [join(root, 'mcp-lock.json'), join(root, 'mcp-flat-lock.json')]
  const reordered = { inputSchema: clean.inputSchema, description: clean.description, name: clean.name }
  const write = (tools: unknown[]) => writeFileSync(manifest, JSON.stringify({ serverName, tools }))
  write([reordered])
  writeFileSync(unrelated, JSON.stringify({ serverName: 'other', tools: [{ ...added, description: 'A different label.' }] }))
  await generateMcpLock([manifest, unrelated], baseline, root)
  expect((await probeMcp({ stdio: command('clean'), lock: baseline })).summary.total).toBe(0)

  const { lock } = await scan({ serverName, tools: [reordered] })
  writeFileSync(flat, JSON.stringify(lock))
  expect((await probeMcp({ stdio: command('clean'), lock: flat })).summary.total).toBe(0)

  write([{ ...clean, description: 'Earlier label.' }, { ...clean, name: 'PRIVATE_FIXTURE_REMOVED' }])
  await generateMcpLock([manifest, unrelated], baseline, root)
  const report = await probeMcp({ stdio: command('added'), lock: baseline })
  expect(report.summary).toMatchObject({ total: 3, critical: 3 })
  const drift = report.findings.map(({ ruleId, severity, message }) => [ruleId, severity, message])
  expect(drift).toEqual([
    ['MG007', 'critical', 'MCP tool changed since the lock was generated.'],
    ['MG007', 'critical', 'MCP tool added since the lock was generated.'],
    ['MG007', 'critical', 'MCP tool removed since the lock was generated.'],
  ])
  expect(JSON.stringify(report)).not.toMatch(/PRIVATE_FIXTURE_|Earlier label\.|[a-f0-9]{64}/)

  const child = runCli('--stdio', command('added'), '--lock', baseline, '--format', 'json', '--fail-on', 'critical')
  const [stdout, stderr, status] = await Promise.all([child.stdout.text(), child.stderr.text(), child.exited])
  expect(status).toBe(2)
  expect(stderr).toBe('')
  expect(JSON.parse(stdout).summary.critical).toBe(3)
  expect(stdout).not.toContain('PRIVATE_FIXTURE_')
}))

test('ambiguous or invalid lock pins fail without echoing names or file data', () => workspace(async (root, command) => {
  const path = join(root, 'mcp-lock.json')
  for (const name of ['a', 'b']) writeFileSync(join(root, `${name}.json`), JSON.stringify({ serverName, tools: [{ ...clean, description: `Label ${name}.` }] }))
  await generateMcpLock(['a.json', 'b.json'], path, root)
  await expect(probeMcp({ stdio: command('clean'), lock: path })).rejects.toThrow('MCP lock contains conflicting pins for the live server.')
  writeFileSync(path, '{"value":"PRIVATE_FIXTURE_LOCK"')
  await expect(probeMcp({ stdio: command('clean'), lock: path })).rejects.toThrow('Invalid MCP lock; expected a version 1 SHA-256 lock file.')
}))

test('stdio errors, exhaustion and timeouts are static and do not expose child data', () => workspace(async (_, command) => {
  for (const mode of ['wrong-id', 'bad-tool', 'cycle', 'duplicate']) {
    await expect(probeMcp({ stdio: command(mode) })).rejects.toThrow(/^Invalid MCP protocol response\.$/)
  }
  await expect(probeMcp({ stdio: command('rpc-error') })).rejects.toThrow(/^MCP server rejected a probe request\.$/)
  await expect(probeMcp({ stdio: command('oversize') })).rejects.toThrow(/^MCP responses exceed the size limit\.$/)
  await expect(probeMcp({ stdio: command('timeout'), timeout: '300' })).rejects.toThrow(/^MCP probe timed out\.$/)
  await expect(probeMcp({ stdio: 'node "unclosed' })).rejects.toThrow(/^Invalid MCP stdio command;/)
  await expect(probeMcp({ stdio: command('clean'), timeout: '0' })).rejects.toThrow(/^MCP timeout must be between/)
  await expect(probeMcp({ stdio: command('clean'), url: 'http://localhost/' })).rejects.toThrow(/^Specify exactly one/)
}))

interface RpcRequest { id?: string; method: string; params?: { cursor?: string } }
async function body(request: IncomingMessage): Promise<RpcRequest> {
  const chunks: Uint8Array[] = []
  for await (const chunk of request) chunks.push(chunk)
  return JSON.parse(Buffer.concat(chunks).toString('utf8'))
}

async function localServer(handle: (request: IncomingMessage, response: ServerResponse) => void | Promise<void>, run: (url: string) => Promise<void>) {
  const server = createServer((request, response) => {
    Promise.resolve(handle(request, response)).catch(() => {
      if (!response.headersSent) response.writeHead(500)
      response.end()
    })
  })
  const sockets = new Set<Socket>()
  server.on('connection', socket => {
    sockets.add(socket)
    socket.once('close', () => sockets.delete(socket))
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  try { await run(`http://localhost:${(server.address() as AddressInfo).port}/mcp`) }
  finally {
    const closed = once(server, 'close')
    server.close()
    for (const socket of sockets) socket.destroy()
    await closed
  }
}

for (const sse of [false, true]) test(`HTTP streams all ${sse ? 'SSE' : 'JSON'} pages and negotiates the version and session`, async () => {
  const calls: { method: string; rpc: RpcRequest; accept?: string; session?: string | string[]; version?: string | string[]; host?: string }[] = []
  await localServer(async (request, response) => {
    const rpc = await body(request)
    calls.push({ method: request.method!, rpc, accept: request.headers.accept, session: request.headers['mcp-session-id'],
      version: request.headers['mcp-protocol-version'], host: request.headers.host })
    if (rpc.method === 'notifications/initialized') {
      response.writeHead(202).end()
      return
    }
    const first = rpc.method === 'initialize'
    const result = first ? initial : rpc.params ? { tools: [missingHints] } : { tools: [clean], nextCursor: cursor }
    const packet = JSON.stringify({ id: rpc.id, jsonrpc: '2.0', result })
    if (first) response.setHeader('MCP-Session-Id', session)
    response.writeHead(200, { 'Content-Type': sse ? 'text/event-stream; charset=utf-8' : 'application/json; charset=utf-8' })
    if (!sse) response.end(packet)
    else {
      const split = packet.indexOf(',') + 1
      response.write(': fixture heartbeat\r\nid: fixture-event\r')
      response.write('\ndata: {"jsonrpc":"2.0","method":"notifications/progress"}\r\n\r\n')
      response.write(`data: ${packet.slice(0, split)}\r\ndata: ${packet.slice(split)}\r\n\r\n`)
      // A POST event stream may stay open after its response. The client can continue without EOF.
    }
  }, async url => {
    const report = await probeMcp({ url, allowLocal: true })
    expect(report.findings).toContainEqual(expect.objectContaining({ ruleId: 'MG007', severity: 'high', line: 3 }))
    expect(JSON.stringify(report)).not.toContain('PRIVATE_FIXTURE_')
    expect(calls.map(call => [call.method, call.rpc.method, call.rpc.params?.cursor])).toEqual([
      ['POST', 'initialize', undefined], ['POST', 'notifications/initialized', undefined],
      ['POST', 'tools/list', undefined], ['POST', 'tools/list', cursor],
    ])
    for (const call of calls) {
      expect(call.host).toBe(new URL(url).host)
      expect(call.accept).toContain('application/json')
      expect(call.accept).toContain('text/event-stream')
    }
    expect(calls[0].session).toBeUndefined()
    expect(calls[0].version).toBeUndefined()
    for (const call of calls.slice(1)) {
      expect(call.session).toBe(session)
      expect(call.version).toBe(initial.protocolVersion)
    }
  })
})

test('source CLI accepts a clean streamable HTTP server on opted-in loopback', () => localServer(async (request, response) => {
  const rpc = await body(request)
  if (rpc.method === 'notifications/initialized') {
    response.writeHead(202).end()
    return
  }
  response.writeHead(200, { 'Content-Type': 'application/json' })
    .end(JSON.stringify({ jsonrpc: '2.0', id: rpc.id, result: rpc.method === 'initialize' ? initial : { tools: [clean] } }))
}, async url => {
  const child = runCli('--url', url, '--allow-local', '--format', 'json')
  const [stdout, stderr, status] = await Promise.all([child.stdout.text(), child.stderr.text(), child.exited])
  expect(status).toBe(0)
  expect(stderr).toBe('')
  expect(JSON.parse(stdout).summary.total).toBe(0)
}))

test('source CLI requires local permission and never follows HTTP redirects', async () => {
  const paths: string[] = []
  await localServer((request, response) => {
    paths.push(request.url!)
    response.writeHead(307, { Location: '/PRIVATE_FIXTURE_REDIRECT' }).end('PRIVATE_FIXTURE_BODY')
  }, async url => {
    await expect(probeMcp({ url })).rejects.toThrow(/^MCP HTTP requires a loopback endpoint and --allow-local\.$/)
    await expect(probeMcp({ url: url.replace('http:', 'https:') })).rejects.toThrow(/^MCP URL resolves to a disallowed address\.$/)
    expect(paths).toEqual([])
    const child = runCli('--url', url, '--allow-local', '--format', 'json')
    const [stdout, stderr, status] = await Promise.all([child.stdout.text(), child.stderr.text(), child.exited])
    expect(status).not.toBe(0)
    expect(stderr).toContain('MCP HTTP redirects are not allowed.')
    expect(stdout + stderr).not.toContain('PRIVATE_FIXTURE_')
    expect(paths).toEqual(['/mcp'])
  })
})

test('HTTP rejects unsafe endpoint forms and bounds an open event stream', async () => {
  for (const url of ['file:///invalid', 'http://PRIVATE_FIXTURE_USER@127.0.0.1/', 'http://127.0.0.1/#PRIVATE_FIXTURE_FRAGMENT']) {
    await expect(probeMcp({ url, allowLocal: true })).rejects.toThrow(/^Invalid MCP URL/)
  }
  await expect(probeMcp({ url: 'http://192.0.2.1/', allowLocal: true })).rejects.toThrow(/^MCP HTTP is allowed only on loopback\.$/)
  await expect(probeMcp({ url: 'https://[::]/', allowLocal: true })).rejects.toThrow(/^MCP URL resolves to a disallowed address\.$/)
  await localServer(async (request, response) => {
    await body(request)
    if (request.url === '/wrong-type') response.writeHead(200, { 'Content-Type': 'text/plain' }).end('PRIVATE_FIXTURE_CONTENT')
    else response.writeHead(200, { 'Content-Type': 'text/event-stream' }).write(': PRIVATE_FIXTURE_TIMEOUT\n\n')
  }, async url => {
    await expect(probeMcp({ url: url.replace('/mcp', '/wrong-type'), allowLocal: true })).rejects.toThrow(/^Unsupported MCP HTTP response content type\.$/)
    await expect(probeMcp({ url, allowLocal: true, timeout: '100' })).rejects.toThrow(/^MCP probe timed out\.$/)
  })
})
