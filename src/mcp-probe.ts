import { spawn, type ChildProcess } from 'node:child_process'
import { Resolver } from 'node:dns/promises'
import { request as requestHttp, type ClientRequest, type IncomingMessage } from 'node:http'
import { request as requestHttps } from 'node:https'
import { isIP } from 'node:net'
import { checkServerIdentity, type PeerCertificate } from 'node:tls'
import type { Readable } from 'node:stream'
import { publicAddresses } from './check-domain.ts'
import { explainRule, fingerprint, scanContent, summarize, VERSION, type Finding, type ScanResult } from './core/index.ts'
import { complianceForRule } from './core/compliance.ts'
import { readMcpToolLock } from './mcp-lock.ts'
import { canonical, sha256 } from './vendor/mcpguard/index.ts'
import { maxSize, object, source } from './vendor/mcpguard/source.ts'

const protocols = ['2025-11-25', '2025-06-18', '2025-03-26', '2024-11-05']
const reportFile = 'live-mcp-tools.json'
const probeEngines = ['MCPGuard', 'LLMGate'] as const
const maxPages = 128
const maxTools = 5000

type Fields = Record<string, unknown>
type Tool = Fields & { name: string }
type Message = { method: string; id?: string; params?: Fields }
type LiveTools = { name: string; tools: Tool[] }
type HttpTarget = { url: URL; secure: boolean; hostname: string; address: string; literal: boolean }
interface Transport {
  send(message: Message): Promise<Fields | undefined>
  negotiated?(version: string): void
  close(): void
}

class ProbeError extends Error {}
class ResponseBudget {
  remaining = maxSize

  decode(decoder: TextDecoder, chunk: Uint8Array): string {
    if ((this.remaining -= chunk.byteLength) < 0) throw new ProbeError('MCP responses exceed the size limit.')
    return decoder.decode(chunk, { stream: true })
  }
}

function argv(command: string): [string, ...string[]] {
  const args: string[] = []
  let word = '', quote = '', started = false
  const invalid = 'Invalid MCP stdio command; expected an executable and quoted arguments.'
  if (/[\x00-\x08\x0a-\x1f\x7f]/.test(command)) throw new ProbeError(invalid)
  for (let i = 0; i < command.length; i++) {
    const char = command[i]
    if (char === '\\' && quote !== "'") {
      const next = command[i + 1]
      if (!next) throw new ProbeError(invalid)
      // Within double quotes, backslashes in ordinary paths are literal.
      word += !quote || next === quote || next === '\\' ? command[++i] : char
    } else if (quote) {
      if (char === quote) quote = ''
      else word += char
    } else if (char === '"' || char === "'") {
      quote = char
    } else if (char === ' ' || char === '\t') {
      if (started) args.push(word)
      word = ''
      started = false
      continue
    } else word += char
    started = true
  }
  if (started) args.push(word)
  if (quote || !args[0]) throw new ProbeError(invalid)
  return args as [string, ...string[]]
}

async function* lines(input: Readable, budget: ResponseBudget): AsyncGenerator<string> {
  const decoder = new TextDecoder('utf-8', { fatal: true })
  let pending: string[] = [], skipLf = false
  for await (const chunk of input) {
    const text = budget.decode(decoder, chunk)
    if (!text) continue
    let start = skipLf && text[0] === '\n' ? 1 : 0
    skipLf = text.endsWith('\r')
    for (const match of text.matchAll(/\r\n?|\n/g)) {
      if (match.index < start) continue
      const part = text.slice(start, match.index)
      if (pending.length) {
        pending.push(part)
        yield pending.join('')
        pending = []
      } else yield part
      start = match.index + match[0].length
    }
    if (start < text.length) pending.push(text.slice(start))
  }
  decoder.decode()
  if (pending.length) yield pending.join('')
}

function protocolError() {
  return new ProbeError('Invalid MCP protocol response.')
}

function rpcResult(text: string, id: string): Fields | undefined {
  let value: unknown
  try { value = source(text).value } catch { throw protocolError() }
  if (!object(value) || value.jsonrpc !== '2.0') throw protocolError()
  if (!Object.hasOwn(value, 'id') && typeof value.method === 'string' && value.method &&
    !Object.hasOwn(value, 'result') && !Object.hasOwn(value, 'error') &&
    (value.params === undefined || object(value.params) || Array.isArray(value.params))) return
  if (value.id !== id || Object.hasOwn(value, 'method')) throw protocolError()
  if (Object.hasOwn(value, 'error')) {
    if (Object.hasOwn(value, 'result') || !object(value.error) || !Number.isInteger(value.error.code) || typeof value.error.message !== 'string') throw protocolError()
    throw new ProbeError('MCP server rejected a probe request.')
  }
  if (!object(value.result)) throw protocolError()
  return value.result
}

function stdioTransport(command: string): Transport {
  const [executable, ...args] = argv(command)
  const processGroup = process.platform !== 'win32'
  let child: ChildProcess
  try { child = spawn(executable, args, { shell: false, detached: processGroup, stdio: ['pipe', 'pipe', 'ignore'] }) }
  catch { throw new ProbeError('Cannot start MCP stdio server.') }
  const input = child.stdin!, output = child.stdout!
  const replies = lines(output, new ResponseBudget())
  let failure: ProbeError | undefined
  const fail = (message: string) => {
    failure = new ProbeError(message)
    output.destroy()
  }
  child.on('error', () => fail('Cannot start MCP stdio server.'))
  input.on('error', () => fail('Cannot write to MCP stdio server.'))
  return {
    async send(message) {
      if (failure) throw failure
      input.write(`${JSON.stringify({ jsonrpc: '2.0', ...message })}\n`)
      if (message.id === undefined) return
      try {
        for (let reply = await replies.next(); !reply.done; reply = await replies.next()) {
          const text = reply.value.trim()
          if (!text.startsWith('{') && !text.startsWith('[')) continue
          const result = rpcResult(text, message.id)
          if (result) return result
        }
      } catch (error) { throw failure ?? error }
      throw failure ?? new ProbeError('MCP stdio server closed before replying.')
    },
    close() {
      input.destroy()
      output.destroy()
      if (child.pid === undefined) return
      if (processGroup) {
        try {
          process.kill(-child.pid, 'SIGKILL')
          return
        } catch { /* The child may have already exited. */ }
      }
      child.kill('SIGKILL')
    },
  }
}

function addressScope(address: string): 'public' | 'private' | 'loopback' | 'blocked' {
  const family = isIP(address)
  if (family === 4) {
    const [a, b] = address.split('.', 2).map(Number)
    if (a === 127) return 'loopback'
    if (a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254)) return 'private'
    return 'addresses' in publicAddresses([address], []) ? 'public' : 'blocked'
  }
  if (family !== 6 || address.includes('%')) return 'blocked'
  const normalized = new URL(`http://[${address}]`).hostname.slice(1, -1)
  if (normalized === '::1') return 'loopback'
  const mapped = /^::ffff:([a-f0-9]{1,4}):([a-f0-9]{1,4})$/.exec(normalized)
  if (mapped) {
    const high = parseInt(mapped[1], 16), low = parseInt(mapped[2], 16)
    return addressScope(`${high >>> 8}.${high & 255}.${low >>> 8}.${low & 255}`)
  }
  const prefix = parseInt(normalized.split(':', 1)[0], 16)
  if ((prefix & 0xfe00) === 0xfc00 || (prefix & 0xffc0) === 0xfe80) return 'private'
  return 'addresses' in publicAddresses([], [address]) ? 'public' : 'blocked'
}

async function resolveHost(hostname: string, signal: AbortSignal): Promise<string[]> {
  const resolver = new Resolver()
  const cancel = () => resolver.cancel()
  const noRecords = (error: NodeJS.ErrnoException) => {
    if (error.code === 'ENODATA' || error.code === 'ENOTFOUND') return []
    throw error
  }
  signal.addEventListener('abort', cancel, { once: true })
  try {
    const [ipv4, ipv6] = await Promise.all([
      resolver.resolve4(hostname).catch(noRecords), resolver.resolve6(hostname).catch(noRecords),
    ])
    return ipv6.length ? ipv4.concat(ipv6) : ipv4
  } catch (error) {
    if (!signal.aborted) resolver.cancel()
    throw error
  } finally {
    signal.removeEventListener('abort', cancel)
  }
}

async function httpTarget(value: string, allowLocal: boolean, signal: AbortSignal): Promise<HttpTarget> {
  const authority = /^https?:\/\/([^/?#]+)/i.exec(value)?.[1]
  if (!authority || authority.includes('@') || /[\\#\x00-\x20\x7f]/.test(value)) throw new ProbeError('Invalid MCP URL; use an HTTP or HTTPS endpoint without credentials or a fragment.')
  let url: URL
  try { url = new URL(value) } catch { throw new ProbeError('Invalid MCP URL.') }
  const secure = url.protocol === 'https:'
  if (!secure && !allowLocal) throw new ProbeError('MCP HTTP requires a loopback endpoint and --allow-local.')
  const hostname = url.hostname[0] === '[' ? url.hostname.slice(1, -1) : url.hostname
  const family = isIP(hostname)
  let addresses: string[]
  try {
    // RFC 6761 reserves localhost names for loopback, not a network DNS lookup.
    addresses = family ? [hostname] : /(?:^|\.)localhost\.?$/.test(hostname) ? ['127.0.0.1', '::1'] : await resolveHost(hostname, signal)
  } catch { throw new ProbeError('Cannot resolve MCP URL hostname.') }
  if (!addresses.length) throw new ProbeError('Cannot resolve MCP URL hostname.')
  for (const address of addresses) {
    const scope = addressScope(address)
    if (!secure && scope !== 'loopback') throw new ProbeError('MCP HTTP is allowed only on loopback.')
    if (scope === 'blocked' || (scope !== 'public' && !allowLocal)) throw new ProbeError('MCP URL resolves to a disallowed address.')
  }
  // Dial this numeric address directly. The original URL still supplies Host,
  // TLS SNI, and the hostname (or IP) checked against the peer certificate.
  return { url, secure, hostname, address: addresses[0], literal: family !== 0 }
}

async function jsonBody(response: IncomingMessage, budget: ResponseBudget): Promise<string> {
  const decoder = new TextDecoder('utf-8', { fatal: true })
  const chunks: string[] = []
  for await (const chunk of response) chunks.push(budget.decode(decoder, chunk))
  const tail = decoder.decode()
  if (tail) chunks.push(tail)
  return chunks.join('')
}

async function sseResult(response: IncomingMessage, budget: ResponseBudget, id: string): Promise<Fields> {
  let data: string[] = []
  for await (const line of lines(response, budget)) {
    if (!line) {
      if (!data.length) continue
      const result = rpcResult(data.join('\n'), id)
      if (result) return result
      data = []
    } else if (line === 'data' || line.startsWith('data:')) {
      const value = line.slice(5)
      data.push(value.startsWith(' ') ? value.slice(1) : value)
    }
  }
  throw new ProbeError('MCP event stream closed before replying.')
}

function httpTransport({ url, secure, hostname, address, literal }: HttpTarget): Transport {
  const request = secure ? requestHttps : requestHttp
  const budget = new ResponseBudget()
  let active: ClientRequest | undefined, session: string | undefined, protocol: string | undefined
  return {
    async send(message) {
      const body = JSON.stringify({ jsonrpc: '2.0', ...message })
      let response: IncomingMessage | undefined
      try {
        const incoming = Promise.withResolvers<IncomingMessage>()
        active = request({
          hostname: address, port: url.port || (secure ? 443 : 80), path: url.pathname + url.search,
          agent: false, method: 'POST', maxHeaderSize: 16 * 1024,
          headers: {
            Host: url.host, Accept: 'application/json, text/event-stream', 'Content-Type': 'application/json',
            'Content-Length': Buffer.byteLength(body), ...(session && { 'MCP-Session-Id': session }),
            ...(protocol && { 'MCP-Protocol-Version': protocol }),
          },
          ...(secure && {
            rejectUnauthorized: true, ...(literal ? {} : { servername: hostname }),
            checkServerIdentity: (_: string, certificate: PeerCertificate) => checkServerIdentity(hostname, certificate),
          }),
        }, incoming.resolve)
        active.on('error', incoming.reject)
        active.end(body)
        response = await incoming.promise
        const status = response.statusCode ?? 0
        if (status >= 300 && status < 400) throw new ProbeError('MCP HTTP redirects are not allowed.')
        if (status !== (message.id === undefined ? 202 : 200)) throw new ProbeError('MCP HTTP server returned an unexpected status.')
        const sessionHeader = response.headers['mcp-session-id']
        if (sessionHeader !== undefined) {
          if (typeof sessionHeader !== 'string' || !/^[\x21-\x7e]{1,4096}$/.test(sessionHeader)) throw protocolError()
          if (message.method === 'initialize') session = sessionHeader
          else if (sessionHeader !== session) throw protocolError()
        }
        if (message.id === undefined) {
          for await (const chunk of response) if (chunk.byteLength) throw protocolError()
          return
        }
        const encoding = response.headers['content-encoding']
        if (encoding && encoding.toLowerCase() !== 'identity') throw new ProbeError('Unsupported MCP HTTP response encoding.')
        const contentType = response.headers['content-type']?.split(';', 1)[0].trim().toLowerCase()
        if (contentType === 'text/event-stream') return await sseResult(response, budget, message.id)
        if (contentType !== 'application/json') throw new ProbeError('Unsupported MCP HTTP response content type.')
        const result = rpcResult(await jsonBody(response, budget), message.id)
        if (!result) throw protocolError()
        return result
      } catch (error) {
        if (error instanceof ProbeError) throw error
        throw new ProbeError('Cannot read MCP HTTP response.')
      } finally {
        response?.destroy()
        active?.destroy()
        active = undefined
      }
    },
    negotiated(version) { protocol = version },
    close() { active?.destroy() },
  }
}

function boundedName(value: unknown): value is string {
  return typeof value === 'string' && !!value.trim() && value.length <= 256
}

async function collect(transport: Transport, http: boolean): Promise<LiveTools> {
  const initial = await transport.send({ method: 'initialize', id: crypto.randomUUID(), params: {
    protocolVersion: protocols[0], capabilities: {}, clientInfo: { name: 'borea', version: VERSION },
  } })
  if (!initial || typeof initial.protocolVersion !== 'string' || !protocols.includes(initial.protocolVersion) ||
    (http && initial.protocolVersion === '2024-11-05') || !object(initial.capabilities) ||
    (initial.capabilities.tools !== undefined && !object(initial.capabilities.tools)) || !object(initial.serverInfo) ||
    !boundedName(initial.serverInfo.name) || !boundedName(initial.serverInfo.version)) throw protocolError()
  const name = initial.serverInfo.name
  transport.negotiated?.(initial.protocolVersion)
  await transport.send({ method: 'notifications/initialized' })
  const names = new Set<string>(), cursors = new Set<string>(), tools: Tool[] = []
  let cursor: string | undefined
  for (let page = 0; page < maxPages; page++) {
    const result = await transport.send({ method: 'tools/list', id: crypto.randomUUID(), ...(cursor !== undefined && { params: { cursor } }) })
    if (!result || !Array.isArray(result.tools)) throw protocolError()
    if (tools.length + result.tools.length > maxTools) throw new ProbeError('MCP tool list exceeds the tool limit.')
    for (const item of result.tools) {
      if (!object(item) || !boundedName(item.name) || names.has(item.name) || !object(item.inputSchema) || item.inputSchema.type !== 'object' ||
        (item.description !== undefined && typeof item.description !== 'string') || (item.title !== undefined && typeof item.title !== 'string') ||
        (item.annotations !== undefined && !object(item.annotations)) ||
        (item.outputSchema !== undefined && (!object(item.outputSchema) || item.outputSchema.type !== 'object'))) throw protocolError()
      names.add(item.name)
      tools.push(item as Tool)
    }
    if (result.nextCursor === undefined) return { name, tools }
    if (typeof result.nextCursor !== 'string' || !result.nextCursor || result.nextCursor.length > 4096 || cursors.has(result.nextCursor)) throw protocolError()
    cursor = result.nextCursor
    cursors.add(cursor)
  }
  throw new ProbeError('MCP tool list exceeds the page limit.')
}

async function lockDrift(name: string, tools: readonly Tool[], pins: ReadonlyMap<string, string>): Promise<Finding[]> {
  const rule = explainRule('MG007', 'MCPGuard')!
  const compliance = complianceForRule('MCPGuard', 'MG013')
  const findings: Finding[] = []
  const seen = new Set<string>()
  function finding(tool: string, change: 'added' | 'changed' | 'removed', line: number) {
    findings.push({
      engine: 'MCPGuard', tool: 'MCPGuard', ruleId: 'MG007', file: reportFile, line, severity: 'critical',
      title: 'MCP tool lock drift', message: `MCP tool ${change} since the lock was generated.`,
      fix: 'Review the tool changes before updating the MCP lock.', url: rule.url, category: rule.category, compliance,
      fingerprint: fingerprint('MCPGuard', 'MG007', reportFile, `${name}\0${tool}\0${change}`),
    })
  }
  const hashes = await Promise.all(tools.map(tool => pins.has(tool.name) ? sha256(canonical(tool)) : undefined))
  for (const [index, tool] of tools.entries()) {
    seen.add(tool.name)
    const previous = pins.get(tool.name)
    if (previous === undefined) finding(tool.name, 'added', index + 2)
    else if (previous !== hashes[index]) finding(tool.name, 'changed', index + 2)
  }
  for (const tool of pins.keys()) if (!seen.has(tool)) finding(tool, 'removed', 1)
  return findings
}

export async function probeMcp(options: { stdio?: string; url?: string; allowLocal?: boolean; timeout?: string; lock?: string }): Promise<ScanResult> {
  const { stdio, url, allowLocal = false, timeout = '5000', lock } = options
  if ((stdio === undefined) === (url === undefined)) throw new ProbeError('Specify exactly one of --stdio or --url.')
  if (!/^\d{1,5}$/.test(timeout) || Number(timeout) < 1 || Number(timeout) > 60000) throw new ProbeError('MCP timeout must be between 1 and 60000 milliseconds.')
  const pins = lock === undefined ? undefined : readMcpToolLock(lock)
  let transport: Transport | undefined
  const timeoutController = new AbortController()
  const deadline = Promise.withResolvers<never>()
  const timer = setTimeout(() => {
    const error = new ProbeError('MCP probe timed out.')
    deadline.reject(error)
    timeoutController.abort(error)
  }, Number(timeout))
  const exchange = async () => {
    if (stdio !== undefined) transport = stdioTransport(stdio)
    else {
      const target = await httpTarget(url!, allowLocal, timeoutController.signal)
      timeoutController.signal.throwIfAborted()
      transport = httpTransport(target)
    }
    return collect(transport, url !== undefined)
  }
  let live: LiveTools
  try { live = await Promise.race([exchange(), deadline.promise]) }
  catch (error) {
    if (error instanceof ProbeError) throw error
    throw new ProbeError('Cannot read MCP probe response.')
  } finally {
    clearTimeout(timer)
    transport?.close()
  }

  const { name, tools } = live
  const lines = tools.map(tool => JSON.stringify(tool, (_, value) => {
    if (typeof value === 'number' && !Number.isFinite(value)) throw protocolError()
    return value
  }))
  const content = `{"mcpServers":{${JSON.stringify(name)}:{"tools":[\n${lines.join(',\n')}\n]}}}`
  const report = scanContent(reportFile, content, { only: probeEngines })
  if (report.parseError) throw new ProbeError('Cannot scan MCP tool metadata within the scan limits.')
  if (!pins) return report
  const drift = await lockDrift(name, tools, pins(name))
  return drift.length ? { ...report, ...summarize([...report.findings, ...drift], report.coverage) } : report
}
