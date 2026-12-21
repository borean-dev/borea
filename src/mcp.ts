import { lstat, realpath } from 'node:fs/promises'
import { join } from 'node:path'
import { stdin, stdout } from 'node:process'
import type { Readable, Writable } from 'node:stream'
import { checkDomain, DomainInputError } from './check-domain.ts'
import { VERSION, diffSpecs, explainRule, fixContent, listRules, parseEngineList, scanContent } from './core/index.ts'
import { engineNames } from './core/engines.ts'
import { redactSecrets } from './core/adapters/secret.ts'
import { severities, type EngineName, type Severity } from './core/types.ts'
import { scanPaths } from './fs-scanner.ts'
import { McpPathError, mcpProjectPath, verifyMcpLock } from './mcp-lock.ts'
import { probeMcp } from './mcp-probe.ts'

const MAX_CONTENT = 1024 * 1024
const MAX_FRAME = 4 * 1024 * 1024
const MAX_PENDING = 4
const protocols = ['2025-11-25', '2025-06-18', '2025-03-26', '2024-11-05']

type Obj = Record<string, unknown>
type Id = string | number | null
type Schema =
  | { type: 'string'; minLength?: number; maxLength?: number; enum?: readonly string[] }
  | { type: 'integer'; minimum?: number; maximum?: number }
  | { type: 'array'; items: Schema; minItems: number; maxItems: number }
  | { type: 'object'; properties: Readonly<Record<string, Schema>>; required?: readonly string[]; additionalProperties: false; not?: { required: readonly string[] } }
type Tool = { description: string; inputSchema: Extract<Schema, { type: 'object' }>; openWorldHint?: true; run(args: Obj, root: string): unknown }

class ProtocolError extends Error {}
class ToolError extends Error {}

const engine: Schema = { type: 'string', enum: engineNames }
const engines: Schema = { type: 'array', items: engine, minItems: 1, maxItems: engineNames.length }
const path: Schema = { type: 'string', minLength: 1, maxLength: 1024 }
const scopedPaths: Schema = { type: 'array', items: path, minItems: 1, maxItems: 32 }
const content: Schema = { type: 'string', maxLength: MAX_CONTENT }
const contentSchema = {
  type: 'object', properties: { file: path, content, only: engines, exclude: engines }, required: ['file', 'content'], additionalProperties: false,
} as const

function isObject(value: unknown): value is Obj {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

async function scopedPath(root: string, value: string): Promise<string> {
  const parts = mcpProjectPath(value)
  let current = root
  try {
    for (const part of parts) {
      current = join(current, part)
      const entry = await lstat(current)
      if (entry.isSymbolicLink() || (!entry.isDirectory() && !entry.isFile())) throw new ToolError('Only regular project files and directories can be scanned; symbolic links are not followed.')
    }
  } catch (error) {
    if (error instanceof ToolError) throw error
    throw new ToolError('The requested project file or directory is not readable.')
  }
  return parts.join('/') || '.'
}

function engineOptions(args: Obj) {
  return {
    only: args.only === undefined ? undefined : parseEngineList((args.only as string[]).join(',')),
    exclude: args.exclude === undefined ? undefined : parseEngineList((args.exclude as string[]).join(',')),
  }
}

function scanLabel(value: unknown): string {
  const file = value as string
  if (/[\x00-\x1f\x7f]/.test(file) || !file.trim()) throw new ProtocolError('A file label must be non-blank and contain no control characters.')
  return file
}

const tools: Record<string, Tool> = {
  borea_scan_path: {
    description: 'Scan regular files or directories below the server working directory. Symlinks and external configuration are not read.',
    inputSchema: {
      type: 'object', properties: { path, paths: scopedPaths, only: engines, exclude: engines },
      additionalProperties: false, not: { required: ['path', 'paths'] },
    },
    async run(args, root) {
      const values = (args.paths as string[] | undefined) ?? [(args.path as string | undefined) ?? '.']
      const paths = await Promise.all(values.map(value => scopedPath(root, value)))
      const { findings, summary, suppressedCount, parseError, coverage } = scanPaths(paths, { root, confined: true, noConfig: true, noBaseline: true, ...engineOptions(args) })
      return { findings, summary, suppressedCount, parseError, coverage }
    },
  },
  borea_mcp_lock_verify: {
    description: 'Verify MCP tool definitions against a project lock. Reports added, removed, or changed keys without returning hashes or values.',
    inputSchema: {
      type: 'object', properties: { path, paths: scopedPaths, lock: path },
      additionalProperties: false, not: { required: ['path', 'paths'] },
    },
    run(args, root) {
      const paths = (args.paths as string[] | undefined) ?? (args.path === undefined ? [] : [args.path as string])
      const lock = args.lock as string | undefined
      for (const path of paths) mcpProjectPath(path)
      if (lock !== undefined) mcpProjectPath(lock)
      return verifyMcpLock(paths, lock, root, true)
    },
  },
  borea_scan_content: {
    description: 'Audit the supplied file content without reading any local files.',
    inputSchema: contentSchema,
    run(args) {
      return scanContent(scanLabel(args.file), args.content as string, { direct: true, ...engineOptions(args) })
    },
  },
  borea_fix_content: {
    description: 'Return safe edits and a diff for supplied content. Never writes to disk.',
    inputSchema: contentSchema,
    run(args) {
      const file = scanLabel(args.file), content = args.content as string
      if (redactSecrets(content, file) !== content) throw new ToolError('Cannot return source edits containing credentials.')
      return fixContent(file, content, { direct: true, ...engineOptions(args) })
    },
  },
  borea_explain_rule: {
    description: 'Explain a rule by ID. Use the engine to disambiguate IDs shared by engines.',
    inputSchema: {
      type: 'object', properties: { id: { type: 'string', minLength: 1, maxLength: 128 }, engine }, required: ['id'], additionalProperties: false,
    },
    run(args) {
      if (!/^[\w/-]+$/.test(args.id as string)) throw new ProtocolError('Invalid rule ID.')
      const rule = explainRule(args.id as string, args.engine as EngineName | undefined)
      if (!rule) throw new ToolError('No matching rule was found.')
      return rule
    },
  },
  borea_list_rules: {
    description: 'List published Borea rules, optionally filtered by engine and severity.',
    inputSchema: {
      type: 'object', properties: { engine, severity: { type: 'string', enum: severities } }, additionalProperties: false,
    },
    run(args) {
      return listRules({ engine: args.engine as EngineName | undefined, severity: args.severity as Severity | undefined })
    },
  },
  borea_diff_specs: {
    description: 'Find breaking changes between two supplied OpenAPI or Protobuf documents without accessing files.',
    inputSchema: {
      type: 'object', properties: { oldPath: path, oldContent: content, newPath: path, newContent: content },
      required: ['oldPath', 'oldContent', 'newPath', 'newContent'], additionalProperties: false,
    },
    run(args) {
      const oldPath = scanLabel(args.oldPath), newPath = scanLabel(args.newPath)
      if (/\.proto$/i.test(oldPath) !== /\.proto$/i.test(newPath)) throw new ProtocolError('Compare two OpenAPI documents or two .proto files.')
      try {
        return diffSpecs(oldPath, args.oldContent as string, newPath, args.newContent as string)
      } catch {
        throw new ToolError('One or both supplied contracts are invalid or unsupported.')
      }
    },
  },
  borea_check_domain: {
    description: 'Audit a public DNS hostname’s DNS mail policy, TLS certificate, and HTTPS security. No URLs, private addresses, credentials, or redirects.',
    inputSchema: {
      type: 'object', properties: { domain: { type: 'string', minLength: 1, maxLength: 253 } }, required: ['domain'], additionalProperties: false,
    },
    openWorldHint: true,
    run(args) {
      return checkDomain(args.domain as string)
    },
  },
  borea_mcp_probe: {
    description: 'Probe a live public HTTPS MCP server (initialize + tools/list without calling tools), scan advertised schemas with MCPGuard and LLMGate, and optionally verify against a project lockfile. Never executes local commands or reaches private IPs.',
    inputSchema: {
      type: 'object',
      properties: {
        url: { type: 'string', minLength: 10, maxLength: 512 },
        lock: path,
        timeout: { type: 'integer', minimum: 1000, maximum: 15000 },
      },
      required: ['url'],
      additionalProperties: false,
    },
    openWorldHint: true,
    async run(args, root) {
      const url = args.url as string
      if (!/^https:\/\//i.test(url)) throw new ProtocolError('borea_mcp_probe requires an https:// URL.')
      const lock = args.lock as string | undefined
      const lockPath = lock === undefined ? undefined : join(root, ...mcpProjectPath(lock))
      try {
        return await probeMcp({
          url,
          allowLocal: false,
          timeout: args.timeout !== undefined ? String(args.timeout) : '8000',
          lock: lockPath,
        })
      } catch (error) {
        throw new ToolError(error instanceof Error ? error.message : 'Live MCP probe failed.')
      }
    },
  },
}

function matches(value: unknown, schema: Schema): boolean {
  switch (schema.type) {
    case 'string': return typeof value === 'string' && (schema.minLength === undefined || value.length >= schema.minLength) &&
      (schema.maxLength === undefined || value.length <= schema.maxLength) && (schema.enum === undefined || schema.enum.includes(value))
    case 'integer': return typeof value === 'number' && Number.isSafeInteger(value) &&
      (schema.minimum === undefined || value >= schema.minimum) && (schema.maximum === undefined || value <= schema.maximum)
    case 'array': return Array.isArray(value) && value.length >= schema.minItems && value.length <= schema.maxItems && value.every(item => matches(item, schema.items))
    case 'object': return isObject(value) && !schema.required?.some(key => !Object.hasOwn(value, key)) &&
      !schema.not?.required.every(key => Object.hasOwn(value, key)) && Object.entries(value).every(([key, item]) => Object.hasOwn(schema.properties, key) && matches(item, schema.properties[key]))
  }
}

function rpcError(id: Id, code: number, message: string) {
  return { jsonrpc: '2.0', id, error: { code, message } }
}

function rpcResult(id: Id, result: unknown) {
  return { jsonrpc: '2.0', id, result }
}

const listing = Object.entries(tools).map(([name, tool]) => ({
  name, description: tool.description, inputSchema: tool.inputSchema,
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: tool.openWorldHint ?? false },
}))

function parseMeta(params: unknown, allowed: readonly string[]): Obj {
  if (params === undefined) return {}
  if (!isObject(params) || Object.keys(params).some(key => key !== '_meta' && !allowed.includes(key)) ||
    (params._meta !== undefined && !isObject(params._meta))) throw new ProtocolError('Invalid method parameters.')
  return params
}

function parseInitialize(params: unknown): string {
  const { protocolVersion, capabilities, clientInfo } = parseMeta(params, ['protocolVersion', 'capabilities', 'clientInfo'])
  if (typeof protocolVersion !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(protocolVersion) || !isObject(capabilities) ||
    !isObject(clientInfo) || typeof clientInfo.name !== 'string' || !clientInfo.name || clientInfo.name.length > 256 ||
    typeof clientInfo.version !== 'string' || !clientInfo.version || clientInfo.version.length > 256) throw new ProtocolError('initialize requires protocolVersion, capabilities, and clientInfo with a name and version.')
  return protocols.includes(protocolVersion) ? protocolVersion : protocols[0]
}

function createSession(root: string) {
  let initialized = false
  return async (message: unknown) => {
    if (!isObject(message) || message.jsonrpc !== '2.0' || typeof message.method !== 'string' || !message.method) return rpcError(null, -32600, 'Invalid Request')
    const { id, method, params } = message
    if (!Object.hasOwn(message, 'id')) return undefined // Client notifications have no response and cannot run tools.
    if (!(typeof id === 'string' && id.length <= 1024) && !(typeof id === 'number' && Number.isSafeInteger(id))) return rpcError(null, -32600, 'Invalid Request ID')
    try {
      if (method === 'ping') {
        parseMeta(params, [])
        return rpcResult(id, {})
      }
      if (method === 'initialize') {
        if (initialized) return rpcError(id, -32600, 'Session already initialized')
        const protocolVersion = parseInitialize(params)
        initialized = true
        return rpcResult(id, { protocolVersion, capabilities: { tools: { listChanged: false } }, serverInfo: { name: 'borea', version: VERSION } })
      }
      if (method !== 'tools/list' && method !== 'tools/call') return rpcError(id, -32601, 'Method not found')
      if (!initialized) return rpcError(id, -32002, 'Server not initialized')
      if (method === 'tools/list') {
        parseMeta(params, [])
        return rpcResult(id, { tools: listing })
      }
      const { name, arguments: args = {} } = parseMeta(params, ['name', 'arguments'])
      if (typeof name !== 'string' || !Object.hasOwn(tools, name)) throw new ProtocolError('Unknown tool name.')
      const tool = tools[name]
      if (!matches(args, tool.inputSchema)) throw new ProtocolError('Arguments do not match the tool input schema.')
      const result = await tool.run(args as Obj, root)
      return rpcResult(id, { content: [{ type: 'text', text: JSON.stringify(result) }] })
    } catch (error) {
      if (error instanceof ProtocolError || error instanceof DomainInputError || error instanceof McpPathError) return rpcError(id, -32602, error.message)
      return rpcResult(id, { isError: true, content: [{ type: 'text', text: error instanceof ToolError ? error.message : 'The tool failed to complete.' }] })
    }
  }
}

export async function* frames(input: Readable, limit = MAX_FRAME): AsyncGenerator<Buffer | undefined> {
  let parts: Buffer[] = []
  let size = 0
  let overflow = false
  for await (const chunk of input) {
    const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)
    for (let start = 0; start < bytes.length;) {
      const newline = bytes.indexOf(0x0a, start)
      const end = newline < 0 ? bytes.length : newline
      if (!overflow && size + end - start > limit) {
        parts = []
        overflow = true
      }
      if (!overflow && end > start) {
        parts.push(bytes.subarray(start, end))
        size += end - start
      }
      if (newline < 0) break
      yield overflow ? undefined : parts.length === 1 ? parts[0] : Buffer.concat(parts, size)
      parts = []
      size = 0
      overflow = false
      start = end + 1
    }
  }
  if (overflow || size > 0) yield overflow ? undefined : parts.length === 1 ? parts[0] : Buffer.concat(parts, size)
}

export async function runMcp(input: Readable = stdin, output: Writable = stdout, root = process.cwd()): Promise<void> {
  const route = createSession(await realpath(root))
  const decoder = new TextDecoder('utf-8', { fatal: true })
  const pending = new Set<Promise<void>>()
  let writeError: Error | undefined
  const onWriteError = (error: Error) => { writeError ??= error }
  output.on('error', onWriteError)
  async function processFrame(frame: Buffer | undefined) {
    let message: unknown
    try {
      if (!frame) throw new Error()
      message = JSON.parse(decoder.decode(frame))
    } catch {
      message = undefined
    }
    const response = message === undefined ? rpcError(null, -32700, 'Parse error') : await route(message)
    if (!response) return
    const { promise, resolve } = Promise.withResolvers<void>()
    output.write(`${JSON.stringify(response)}\n`, error => {
      if (error) onWriteError(error)
      resolve()
    })
    await promise
  }
  try {
    for await (const frame of frames(input)) {
      if (pending.size >= MAX_PENDING) await Promise.race(pending)
      if (writeError) throw writeError
      const task = processFrame(frame).catch(onWriteError).finally(() => pending.delete(task))
      pending.add(task)
    }
    await Promise.all(pending)
    if (writeError) throw writeError
  } finally {
    output.off('error', onWriteError)
  }
}
