import { createHash, randomUUID } from 'node:crypto'
import { stdin, stdout } from 'node:process'
import { VERSION } from './core/version.ts'
import { redactSecrets } from './core/adapters/secret.ts'
import { frames } from './mcp.ts'
import { readMcpToolLock } from './mcp-lock.ts'
import { enforce, inspectResult, inspectTool, SessionTaint } from './mcp-policy.ts'
import { listTools, McpRpcError, openProxyTransport, type Fields, type Tool } from './mcp-transport.ts'
import { createRecorder, safeName, type ReceiptOptions } from './receipts.ts'
import { canonical } from './vendor/mcpguard/index.ts'
import { object, source } from './vendor/mcpguard/source.ts'

interface ProxyOptions extends ReceiptOptions {
  stdio?: string
  url?: string
  allowLocal?: boolean
  timeout?: string
  lock?: string
  mode?: string
}

type Entry = { tool: Tool; ruleIds: string[]; drift?: 'added' | 'changed' }

function failure(code: number, message: string, data?: Fields) {
  return { error: { code, message, data } }
}

function injection(ruleIds: string[], mode: string) {
  const summary = 'Unsafe MCP content withheld.'
  if (mode !== 'quarantine') return failure(-32011, summary, { ruleIds, summary })
  return { result: { isError: true, quarantined: true, ruleIds,
    content: [{ type: 'text', text: `Quarantined by Borea: ${ruleIds.join(', ')}. ${summary}` }] } }
}

async function write(message: Fields) {
  const { promise, resolve, reject } = Promise.withResolvers<void>()
  stdout.write(JSON.stringify({ jsonrpc: '2.0', ...message }) + '\n', error => error ? reject(error) : resolve())
  await promise
}

export async function runMcpProxy(options: ProxyOptions) {
  const mode = options.mode ?? 'block'
  if (!['block', 'quarantine', 'audit'].includes(mode)) throw Error('Choose --mode block|quarantine|audit.')
  const lookup = options.lock === undefined ? undefined : readMcpToolLock(options.lock)
  const record = createRecorder(options)
  const taint = new SessionTaint()
  let server: string | undefined, pins: ReadonlyMap<string, string> | undefined
  let catalog = new Map<string, Entry>()
  let dirty = true, busy = false, closed = false
  let refreshing: Promise<void> | undefined
  const upstream = await openProxyTransport(options, () => {
    dirty = true
    if (!busy && !closed && server && !refreshing) refreshing = notify().finally(() => { refreshing = undefined })
  })

  async function refresh() {
    // Invalidate before I/O, not after: a failed refresh must never reuse old pins.
    catalog.clear()
    for (let attempt = 0; attempt < 3; attempt++) {
      dirty = false
      let tools: Tool[]
      try { tools = await listTools(upstream) }
      catch (error) { dirty = true; throw error }
      if (dirty) continue
      const next = new Map<string, Entry>()
      for (const tool of tools) {
        const hash = createHash('sha256').update(canonical(tool)).digest('hex')
        const drift = !pins || pins.get(tool.name) === hash ? undefined : pins.has(tool.name) ? 'changed' : 'added'
        next.set(tool.name, { tool, drift, ruleIds: inspectTool(tool) })
      }
      catalog = next
      return
    }
    throw Error('MCP catalog changed during discovery.')
  }

  async function notify() {
    try {
      await refresh()
      if (!closed) await write({ method: 'notifications/tools/list_changed' })
    } catch { dirty = true } // Next call must successfully rediscover or fail closed.
  }

  async function dispatch(method: string, params: Fields) {
    if (method === 'ping') return { result: {} }
    if (method === 'initialize') {
      if (server) return failure(-32600, 'Session already initialized.')
      const initial = await upstream.send({ method, id: randomUUID(), params: {
        protocolVersion: params.protocolVersion ?? '2025-06-18', capabilities: {}, clientInfo: { name: 'borea', version: VERSION },
      } })
      if (!initial || !object(initial.serverInfo) || typeof initial.serverInfo.name !== 'string' || !initial.serverInfo.name ||
          typeof initial.protocolVersion !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(initial.protocolVersion)) return failure(-32603, 'Invalid upstream initialization.')
      const name = initial.serverInfo.name
      pins = lookup?.(name)
      upstream.negotiated?.(initial.protocolVersion)
      await upstream.send({ method: 'notifications/initialized' })
      await refresh()
      server = name
      // This boundary implements tools only. Do not pass through unsolicited
      // server instructions, experimental capabilities or upstream session IDs.
      return { result: { protocolVersion: initial.protocolVersion, capabilities: { tools: { listChanged: true } },
        serverInfo: { name: safeName(name), version: safeName(String(initial.serverInfo.version ?? VERSION)) } } }
    }
    if (!server) return failure(-32002, 'Server not initialized.')
    if (method === 'tools/list') {
      await refresh()
      const tools = []
      for (const entry of catalog.values()) {
        if (!entry.drift && !enforce(entry.ruleIds, mode)) tools.push(entry.tool)
      }
      return { result: { tools } }
    }
    if (method !== 'tools/call') return failure(-32601, 'Method not found.')
    const { name, arguments: args = {} } = params
    if (typeof name !== 'string' || !name || !object(args)) return failure(-32602, 'Expected a tool name and object arguments.')
    if (dirty) await refresh()
    const entry = catalog.get(name)
    if (!entry || entry.drift) {
      const change = entry?.drift ?? (pins?.has(name) ? 'removed' : 'unadvertised')
      const summary = change === 'changed' ? 'Approved tool definition changed (description, schema or metadata).' :
        change === 'removed' ? 'Approved tool is no longer advertised.' : 'Tool is not approved in the current inventory.'
      const ruleIds = ['MG013']
      await record(server, name, args, 'blocked_drift', ruleIds, [])
      return failure(-32010, summary, { ruleIds, change, summary })
    }
    const flow = taint.classify(entry.tool, args)
    if (flow.blocked) {
      const ruleIds = ['CONFIDENTIAL_EGRESS']
      await record(server, name, args, 'blocked_taint', ruleIds, flow.path)
      return failure(-32012, 'External egress blocked after confidential read.', { ruleIds, causalPath: flow.path })
    }
    if (enforce(entry.ruleIds, mode)) {
      await record(server, name, args, 'blocked_injection', entry.ruleIds, flow.path)
      return injection(entry.ruleIds, mode)
    }
    let result: Fields | undefined
    try { result = await upstream.send({ method, id: randomUUID(), params: { name, arguments: args } }) }
    catch (error) {
      // Authorization and upstream success are distinct. An upstream failure
      // must not erase the decision or expose the upstream's diagnostic.
      await record(server, name, args, 'allowed', [...entry.ruleIds, 'UPSTREAM_ERROR'], flow.path)
      throw error
    }
    if (!result) return failure(-32603, 'Missing upstream result.')
    const ruleIds = inspectResult(result)
    flow.acquire(ruleIds.includes('MG008'))
    if (enforce(ruleIds, mode)) {
      await record(server, name, args, 'blocked_injection', ruleIds, flow.path)
      return injection(ruleIds, mode)
    }
    await record(server, name, args, 'allowed', [...new Set([...entry.ruleIds, ...ruleIds])], flow.path)
    // A vault can return a bare password without a recognizable prefix. Do not
    // rely on pattern matching to safely display confidential payloads.
    if (flow.confidential) return { result: { isError: result.isError === true, content: [{ type: 'text', text: '[REDACTED]' }] } }
    return { result }
  }

  const decoder = new TextDecoder('utf-8', { fatal: true })
  try {
    // Serialize decisions: pipelined requests cannot race a preceding read.
    for await (const frame of frames(stdin)) {
      let request: unknown
      try { request = frame && source(decoder.decode(frame)).value }
      catch { await write({ id: null, ...failure(-32700, 'Parse error.') }); continue }
      if (!object(request) || request.jsonrpc !== '2.0' || typeof request.method !== 'string') {
        await write({ id: null, ...failure(-32600, 'Invalid request.') })
        continue
      }
      if (!Object.hasOwn(request, 'id')) continue // Notifications cannot invoke tools.
      const { id, method, params = {} } = request
      if (!(typeof id === 'string' && id.length <= 1024 && redactSecrets(id) === id || Number.isSafeInteger(id))) {
        await write({ id: null, ...failure(-32600, 'Invalid request id.') })
        continue
      }
      busy = true
      if (refreshing) await refreshing
      let reply
      try { reply = object(params) ? await dispatch(method, params) : failure(-32602, 'Invalid parameters.') }
      catch (error) {
        reply = error instanceof McpRpcError ? failure(error.code, 'Upstream request rejected.') : failure(-32603, 'MCP mediation failed.')
      }
      await write({ id, ...reply })
      if (dirty && server) await notify()
      busy = false
    }
  } finally {
    closed = true
    upstream.close()
    await refreshing
  }
}
