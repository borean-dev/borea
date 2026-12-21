import { spawn, type ChildProcess } from 'node:child_process'
import { Resolver } from 'node:dns/promises'
import { request as requestHttp, type IncomingMessage } from 'node:http'
import { request as requestHttps } from 'node:https'
import { isIP } from 'node:net'
import { checkServerIdentity, type PeerCertificate } from 'node:tls'
import type { Readable } from 'node:stream'
import { publicAddresses } from './check-domain.ts'
import { VERSION } from './core/version.ts'
import { maxSize, object, source } from './vendor/mcpguard/source.ts'

const protocols = ['2025-11-25', '2025-06-18', '2025-03-26', '2024-11-05']
const maxProxySize = 8 * 1024 * 1024
const maxPages = 128
const maxTools = 5000

export type Fields = Record<string, unknown>
export type Tool = Fields & { name: string }
type Options = { stdio?: string; url?: string; allowLocal?: boolean; timeout?: string; receiptKey?: string; token?: string }
type ProxySession = { timeout: number; onChanged: () => void }
type Message = { method: string; id?: string; params?: Fields }
type LiveTools = { name: string; tools: Tool[] }
type HttpTarget = { url: URL; secure: boolean; hostname: string; address: string; literal: boolean }
export interface Transport {
  send(message: Message): Promise<Fields | undefined>
  negotiated?(version: string): void
  close(): void
}

class TransportError extends Error {}
export class McpRpcError extends TransportError {
  readonly code: number

  constructor(code: number, probe: boolean) {
    super(probe ? 'MCP server rejected a probe request.' : 'MCP server rejected a request.')
    this.code = code
  }
}

class ResponseBudget {
  remaining: number

  constructor(limit = maxSize) { this.remaining = limit }

  decode(decoder: TextDecoder, chunk: Uint8Array): string {
    if ((this.remaining -= chunk.byteLength) < 0) throw sizeError()
    return decoder.decode(chunk, { stream: true })
  }
}

function sizeError() {
  return new TransportError('MCP responses exceed the size limit.')
}

function requestTimeout() {
  return new TransportError('MCP request timed out.')
}

function argv(command: string): [string, ...string[]] {
  const args: string[] = []
  let word = '', quote = '', started = false
  const invalid = 'Invalid MCP stdio command; expected an executable and quoted arguments.'
  if (/[\x00-\x08\x0a-\x1f\x7f]/.test(command)) throw new TransportError(invalid)
  for (let i = 0; i < command.length; i++) {
    const char = command[i]
    if (char === '\\' && quote !== "'") {
      const next = command[i + 1]
      if (!next) throw new TransportError(invalid)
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
  if (quote || !args[0]) throw new TransportError(invalid)
  return args as [string, ...string[]]
}

// Probes count the entire exchange. Persistent proxy streams instead bound
// each frame, including an unterminated line split across arbitrary chunks.
async function* lines(input: Readable, budget?: ResponseBudget): AsyncGenerator<string> {
  const decoder = new TextDecoder('utf-8', { fatal: true })
  let pending: string[] = [], skipLf = false, bytes = 0
  for await (const chunk of input) {
    const text = budget ? budget.decode(decoder, chunk) : decoder.decode(chunk, { stream: true })
    if (!text) continue
    let start = skipLf && text[0] === '\n' ? 1 : 0
    skipLf = text.endsWith('\r')
    for (const match of text.matchAll(/\r\n?|\n/g)) {
      if (match.index < start) continue
      const part = text.slice(start, match.index)
      if (!budget && bytes + Buffer.byteLength(part) > maxProxySize) throw sizeError()
      bytes = 0
      if (pending.length) {
        pending.push(part)
        yield pending.join('')
        pending = []
      } else yield part
      start = match.index + match[0].length
    }
    if (start < text.length) {
      const tail = text.slice(start)
      if (!budget && (bytes += Buffer.byteLength(tail)) > maxProxySize) throw sizeError()
      pending.push(tail)
    }
  }
  decoder.decode()
  if (pending.length) yield pending.join('')
}

function protocolError() {
  return new TransportError('Invalid MCP protocol response.')
}

// The probe keeps the manifest parser's duplicate-key, size and complexity
// checks. Calls can carry larger escaped payloads than a manifest allows.
function proxyPacket(text: string): unknown {
  let count = 0
  function check(value: unknown, depth: number) {
    if (++count > 100000 || depth > 64 || (typeof value === 'number' && !Number.isFinite(value))) throw protocolError()
    if (Array.isArray(value)) {
      for (const item of value) check(item, depth + 1)
    } else if (object(value)) {
      for (const key in value) check(value[key], depth + 1)
    }
  }
  const packet: unknown = JSON.parse(text)
  check(packet, 0)
  return packet
}

function rpcResult(text: string, id: string | undefined, proxy?: ProxySession, discardLate = false): Fields | undefined {
  let value: unknown
  try { value = proxy ? proxyPacket(text) : source(text).value } catch { throw protocolError() }
  if (!object(value) || value.jsonrpc !== '2.0') throw protocolError()
  if (!Object.hasOwn(value, 'id') && typeof value.method === 'string' && value.method &&
    !Object.hasOwn(value, 'result') && !Object.hasOwn(value, 'error') &&
    (value.params === undefined || object(value.params) || Array.isArray(value.params))) {
    if (value.method === 'notifications/tools/list_changed') proxy?.onChanged()
    return
  }
  if (Object.hasOwn(value, 'method')) throw protocolError()
  if (discardLate && typeof value.id === 'string' && value.id !== id) return
  if (id === undefined || value.id !== id) throw protocolError()
  if (Object.hasOwn(value, 'error')) {
    if (Object.hasOwn(value, 'result') || !object(value.error) || !Number.isInteger(value.error.code) || typeof value.error.message !== 'string') throw protocolError()
    throw new McpRpcError(value.error.code as number, !proxy)
  }
  if (!object(value.result)) throw protocolError()
  return value.result
}

function childEnvironment({ receiptKey, token }: Options) {
  const excluded = new Set(['BOREA_RECEIPT_KEY', 'BOREA_TOKEN', 'BOREA_GOV_TOKEN'])
  for (const value of [receiptKey, token]) {
    if (value?.startsWith('env:')) excluded.add(value.slice(4).toUpperCase())
  }
  const env: NodeJS.ProcessEnv = Object.create(null)
  for (const name of Object.keys(process.env)) {
    if (!excluded.has(name.toUpperCase())) env[name] = process.env[name]
  }
  return env
}

function stdioTransport(command: string, options: Options, proxy?: ProxySession): Transport {
  const [executable, ...args] = argv(command)
  const processGroup = process.platform !== 'win32'
  let child: ChildProcess
  try { child = spawn(executable, args, { shell: false, detached: processGroup, stdio: ['pipe', 'pipe', 'ignore'], env: childEnvironment(options) }) }
  catch { throw new TransportError('Cannot start MCP stdio server.') }
  const input = child.stdin!, output = child.stdout!
  const closed = new TransportError('MCP stdio server closed before replying.')
  const writeError = new TransportError('Cannot write to MCP stdio server.')
  let failure: TransportError | undefined
  let pending: { id?: string; resolve(value: Fields | undefined): void; reject(error: TransportError): void } | undefined
  const fail = (error: TransportError) => {
    failure ??= error
    pending?.reject(failure)
    output.destroy()
  }
  child.on('error', () => fail(new TransportError('Cannot start MCP stdio server.')))
  input.on('error', () => fail(writeError))

  // A single reader stays active between calls so idle invalidations cannot
  // wait behind a later tools/call. Only the current request can receive data.
  async function readReplies() {
    try {
      for await (const line of lines(output, proxy ? undefined : new ResponseBudget())) {
        const text = line.trim()
        if (!text.startsWith('{') && !text.startsWith('[')) continue
        try {
          const result = rpcResult(text, pending?.id, proxy, !!proxy)
          if (result) pending?.resolve(result)
        } catch (error) {
          if (!(error instanceof McpRpcError)) throw error
          pending?.reject(error)
        }
      }
      fail(closed)
    } catch (error) {
      fail(error instanceof TransportError ? error : new TransportError('Cannot read MCP stdio response.'))
    }
  }
  void readReplies()
  return {
    async send(message) {
      if (failure) throw failure
      if (pending || input.writableNeedDrain) throw writeError
      const reply = Promise.withResolvers<Fields | undefined>()
      // A downstream client can reuse an ID after a timeout. Never let an
      // earlier answer satisfy the new call on this persistent pipe.
      const id = proxy && message.id !== undefined ? crypto.randomUUID() : message.id
      pending = { id, resolve: reply.resolve, reject: reply.reject }
      const timer = proxy && setTimeout(() => reply.reject(requestTimeout()), proxy.timeout)
      try {
        input.write(`${JSON.stringify({ jsonrpc: '2.0', ...message, id })}\n`, error => {
          if (error) fail(writeError)
          else if (id === undefined) reply.resolve(undefined)
        })
        return await reply.promise
      } catch (error) {
        throw error instanceof TransportError ? error : writeError
      } finally {
        clearTimeout(timer)
        pending = undefined
      }
    },
    close() {
      fail(closed)
      input.destroy()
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
  if (!authority || authority.includes('@') || /[\\#\x00-\x20\x7f]/.test(value)) throw new TransportError('Invalid MCP URL; use an HTTP or HTTPS endpoint without credentials or a fragment.')
  let url: URL
  try { url = new URL(value) } catch { throw new TransportError('Invalid MCP URL.') }
  const secure = url.protocol === 'https:'
  if (!secure && !allowLocal) throw new TransportError('MCP HTTP requires a loopback endpoint and --allow-local.')
  const hostname = url.hostname[0] === '[' ? url.hostname.slice(1, -1) : url.hostname
  const family = isIP(hostname)
  let addresses: string[]
  try {
    // RFC 6761 reserves localhost names for loopback, not a network DNS lookup.
    addresses = family ? [hostname] : /(?:^|\.)localhost\.?$/.test(hostname) ? ['127.0.0.1', '::1'] : await resolveHost(hostname, signal)
  } catch { throw new TransportError('Cannot resolve MCP URL hostname.') }
  if (!addresses.length) throw new TransportError('Cannot resolve MCP URL hostname.')
  for (const address of addresses) {
    const scope = addressScope(address)
    if (!secure && scope !== 'loopback') throw new TransportError('MCP HTTP is allowed only on loopback.')
    if (scope === 'blocked' || (scope !== 'public' && !allowLocal)) throw new TransportError('MCP URL resolves to a disallowed address.')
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

async function sseResult(response: IncomingMessage, budget: ResponseBudget | undefined, id: string | undefined, proxy?: ProxySession): Promise<Fields | undefined> {
  let data: string[] = [], size = 0
  for await (const line of lines(response, budget)) {
    if (!line) {
      if (!data.length) continue
      const text = data.join('\n')
      data = []
      size = 0
      // A resumable stream can start with an empty data event carrying an event ID.
      if (proxy && !text) continue
      const result = rpcResult(text, id, proxy)
      if (result) return result
    } else if (line === 'data' || line.startsWith('data:')) {
      const value = line.slice(5)
      if (!budget && (size += Buffer.byteLength(line) + 1) > maxProxySize) throw sizeError()
      data.push(value.startsWith(' ') ? value.slice(1) : value)
    }
  }
  if (id !== undefined) throw new TransportError('MCP event stream closed before replying.')
}

function httpTransport({ url, secure, hostname, address, literal }: HttpTarget, proxy?: ProxySession): Transport {
  const request = secure ? requestHttps : requestHttp
  const probeBudget = proxy ? undefined : new ResponseBudget()
  let active: (() => void) | undefined, stream: (() => void) | undefined
  let session: string | undefined, protocol: string | undefined

  // The optional notification GET uses the same pinned target, TLS checks,
  // session and protocol as POST, but has its own lifetime and frame budget.
  async function exchange(message?: Message) {
    let response: IncomingMessage | undefined
    let timer: NodeJS.Timeout | undefined
    const incoming = Promise.withResolvers<IncomingMessage>()
    const cancelled = Promise.withResolvers<never>()
    const cancel = () => cancelled.reject(new TransportError('MCP HTTP connection closed.'))
    async function receive() {
      response = await incoming.promise
      if (!message) clearTimeout(timer)
      const status = response.statusCode ?? 0
      if (status >= 300 && status < 400) throw new TransportError('MCP HTTP redirects are not allowed.')
      const notification = message && message.id === undefined
      if (status !== (notification ? 202 : 200)) throw new TransportError('MCP HTTP server returned an unexpected status.')
      const sessionHeader = response.headers['mcp-session-id']
      if (sessionHeader !== undefined) {
        if (typeof sessionHeader !== 'string' || !/^[\x21-\x7e]{1,4096}$/.test(sessionHeader)) throw protocolError()
        if (message?.method === 'initialize') session = sessionHeader
        else if (sessionHeader !== session) throw protocolError()
      }
      if (notification) {
        for await (const chunk of response) if (chunk.byteLength) throw protocolError()
        return
      }
      const encoding = response.headers['content-encoding']
      if (encoding && encoding.toLowerCase() !== 'identity') throw new TransportError('Unsupported MCP HTTP response encoding.')
      const contentType = response.headers['content-type']?.split(';', 1)[0].trim().toLowerCase()
      const budget = message ? probeBudget ?? new ResponseBudget(maxProxySize) : undefined
      if (contentType === 'text/event-stream') return sseResult(response, budget, message?.id, proxy)
      if (contentType !== 'application/json' || !budget) throw new TransportError('Unsupported MCP HTTP response content type.')
      const result = rpcResult(await jsonBody(response, budget), message?.id, proxy)
      if (!result) throw protocolError()
      return result
    }
    try {
      const body = message && JSON.stringify({ jsonrpc: '2.0', ...message })
      const client = request({
        hostname: address, port: url.port || (secure ? 443 : 80), path: url.pathname + url.search,
        agent: false, method: message ? 'POST' : 'GET', maxHeaderSize: 16 * 1024,
        headers: {
          Host: url.host, Accept: message ? 'application/json, text/event-stream' : 'text/event-stream',
          ...(body && { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) }),
          ...(session && { 'MCP-Session-Id': session }), ...(protocol && { 'MCP-Protocol-Version': protocol }),
        },
        ...(secure && {
          rejectUnauthorized: true, ...(literal ? {} : { servername: hostname }),
          checkServerIdentity: (_: string, certificate: PeerCertificate) => checkServerIdentity(hostname, certificate),
        }),
      }, incoming.resolve)
      if (message) active = cancel
      else stream = cancel
      client.on('error', incoming.reject)
      if (proxy) timer = setTimeout(() => cancelled.reject(requestTimeout()), proxy.timeout)
      try {
        client.end(body)
        return await Promise.race([receive(), cancelled.promise])
      } finally {
        clearTimeout(timer)
        response?.destroy()
        client.destroy()
        if (message) active = undefined
        else stream = undefined
      }
    } catch (error) {
      if (error instanceof TransportError) throw error
      throw new TransportError('Cannot read MCP HTTP response.')
    }
  }
  return {
    async send(message) {
      const result = await exchange(message)
      if (proxy && message.method === 'notifications/initialized' && !stream) {
        // Streamable HTTP servers may decline the standalone GET (405).
        void exchange().catch(() => {})
      }
      return result
    },
    negotiated(version) { protocol = version },
    close() {
      active?.()
      stream?.()
    },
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
  return { name, tools: await readTools(transport, true) }
}

export function listTools(transport: Transport): Promise<Tool[]> {
  return readTools(transport, false)
}

async function readTools(transport: Transport, strict: boolean): Promise<Tool[]> {
  function validSchema(schema: unknown) {
    return object(schema) && (schema.type === 'object' || (!strict && schema.type === undefined))
  }
  const names = new Set<string>(), cursors = new Set<string>(), tools: Tool[] = []
  let remaining = maxProxySize
  let cursor: string | undefined
  for (let page = 0; page < maxPages; page++) {
    const result = await transport.send({ method: 'tools/list', id: crypto.randomUUID(), ...(cursor !== undefined && { params: { cursor } }) })
    if (!result || !Array.isArray(result.tools)) throw protocolError()
    if (tools.length + result.tools.length > maxTools) throw new TransportError('MCP tool list exceeds the tool limit.')
    if (!strict && (page || result.nextCursor !== undefined) && (remaining -= Buffer.byteLength(JSON.stringify(result.tools))) < 0) throw sizeError()
    for (const item of result.tools) {
      if (!object(item) || !boundedName(item.name) || names.has(item.name) ||
        ((strict || item.inputSchema !== undefined) && !validSchema(item.inputSchema)) ||
        (item.description !== undefined && typeof item.description !== 'string') || (item.title !== undefined && typeof item.title !== 'string') ||
        (item.annotations !== undefined && !object(item.annotations)) ||
        (item.outputSchema !== undefined && !validSchema(item.outputSchema))) throw protocolError()
      names.add(item.name)
      tools.push(item as Tool)
    }
    if (result.nextCursor === undefined) return tools
    if (typeof result.nextCursor !== 'string' || !result.nextCursor || result.nextCursor.length > 4096 || cursors.has(result.nextCursor)) throw protocolError()
    cursor = result.nextCursor
    cursors.add(cursor)
  }
  throw new TransportError('MCP tool list exceeds the page limit.')
}

function transportTimeout({ stdio, url, timeout = '5000' }: Options) {
  if ((stdio === undefined) === (url === undefined)) throw new TransportError('Specify exactly one of --stdio or --url.')
  if (!/^\d{1,5}$/.test(timeout) || Number(timeout) < 1 || Number(timeout) > 60000) throw new TransportError('MCP timeout must be between 1 and 60000 milliseconds.')
  return Number(timeout)
}

async function openTransport(options: Options, signal: AbortSignal, proxy?: ProxySession): Promise<Transport> {
  if (options.stdio !== undefined) return stdioTransport(options.stdio, options, proxy)
  const target = await httpTarget(options.url!, options.allowLocal ?? false, signal)
  signal.throwIfAborted()
  return httpTransport(target, proxy)
}

export async function openProxyTransport(options: Options, onChanged: () => void): Promise<Transport> {
  const timeout = transportTimeout(options)
  const signal = AbortSignal.timeout(timeout)
  try { return await openTransport(options, signal, { timeout, onChanged }) }
  catch (error) {
    if (signal.aborted) throw requestTimeout()
    if (error instanceof TransportError) throw error
    throw new TransportError('Cannot open MCP transport.')
  }
}

export async function probeTools(options: Options): Promise<LiveTools> {
  const timeout = transportTimeout(options)
  let transport: Transport | undefined
  const timeoutController = new AbortController()
  const deadline = Promise.withResolvers<never>()
  const timer = setTimeout(() => {
    const error = new TransportError('MCP probe timed out.')
    deadline.reject(error)
    timeoutController.abort(error)
  }, timeout)
  const exchange = async () => {
    transport = await openTransport(options, timeoutController.signal)
    return collect(transport, options.url !== undefined)
  }
  try { return await Promise.race([exchange(), deadline.promise]) }
  catch (error) {
    if (error instanceof TransportError) throw error
    throw new TransportError('Cannot read MCP probe response.')
  } finally {
    clearTimeout(timer)
    transport?.close()
  }
}
