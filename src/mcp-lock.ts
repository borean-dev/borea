import { closeSync, constants, fstatSync, lstatSync, openSync, opendirSync, readSync, realpathSync } from 'node:fs'
import { dirname, isAbsolute, join, relative, resolve, sep } from 'node:path'
import { writeFileAtomically } from './baseline.ts'
import { redactSecrets } from './core/adapters/secret.ts'
import { canonical, scan, sha256, validateLock, type Lock } from './vendor/mcpguard/index.ts'
import { maxSize, object, source } from './vendor/mcpguard/source.ts'

const defaultLock = '.borea-mcp-lock.json'
const manifestName = /^(?:\.mcp|mcp.*|claude_desktop_config)\.json$/i
const envelopeField = /^(?:server|serverName|name|mcpServers|servers|jsonrpc|id)$/
const forbiddenPart = /^(?:\.git|\.hg|\.svn|\.ssh|\.aws|\.gnupg|\.npmrc|\.borea\.toml|\.borea\.json|\.borea-baseline\.json)$/i
const unsafePathChar = /[\\:\x00-\x1f\x7f]/
const ignoredDirectories: Readonly<Record<string, true>> = { node_modules: true, dist: true, build: true, '.next': true }
const decoder = new TextDecoder('utf-8', { fatal: true })
const confinedPaths = 10_000
const confinedBytes = 64 * 1024 * 1024
const empty = Object.create(null) as Record<string, never>

type ManifestLock = Lock & { serverConfigs: Record<string, string> }
type LockFile = { version: 1; algorithm: 'sha256'; generatedAt: string; files: Record<string, ManifestLock> }
type Project = { requestedRoot: string; root: string; confined: boolean; bytes: number }

class LockError extends Error {}
export class McpPathError extends Error {}

function allowedPart(part: string) {
  return !unsafePathChar.test(part) && !forbiddenPart.test(part) && !(process.platform === 'win32' && /[ .]$/.test(part))
}

export function mcpProjectPath(value: string): string[] {
  if (isAbsolute(value) || unsafePathChar.test(value)) throw new McpPathError('Paths must be relative to the MCP server working directory.')
  const parts = value.split('/').filter(part => part && part !== '.')
  if (parts.some(part => part === '..' || !allowedPart(part))) {
    throw new McpPathError('Parent traversal and sensitive metadata paths are outside the MCP read scope.')
  }
  return parts
}

function openProject(root: string, confined = false): Project {
  const requestedRoot = resolve(root)
  try {
    const root = realpathSync(requestedRoot)
    if (!lstatSync(root).isDirectory()) throw new Error()
    return { requestedRoot, root, confined, bytes: confinedBytes }
  } catch {
    throw new LockError('Cannot read MCP lock project; expected a root directory.')
  }
}

function scopePath(project: Project, value: string): string {
  const local = project.confined ? value : relative(project.requestedRoot, resolve(project.requestedRoot, value)).split(sep).join('/')
  return mcpProjectPath(local).join('/')
}

function projectStat(root: string, file: string) {
  if (!file) return lstatSync(root)
  let current = root
  const parts = file.split('/')
  for (const [index, part] of parts.entries()) {
    current = join(current, part)
    const stat = lstatSync(current, { throwIfNoEntry: false })
    if (!stat) return undefined
    if (!stat.isDirectory() && !stat.isFile()) throw new LockError(`Cannot read project path ${label(file)}; only regular files and directories are allowed, and symbolic links are not followed.`)
    if (index === parts.length - 1) return stat
    if (!stat.isDirectory()) return undefined
  }
}

function label(key: string): string {
  return JSON.stringify(redactSecrets(key)).replace(/[\u007f-\u009f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]/g, char => `\\u${char.charCodeAt(0).toString(16).padStart(4, '0')}`)
}

function inScope(file: string, scope: string) {
  return !scope || file === scope || file.startsWith(`${scope}/`)
}

function selectManifests(project: Project, scopes: readonly string[], lockPath: string, baseline: Record<string, ManifestLock> = empty): string[] {
  const { root } = project
  const files = new Set<string>(), visited = new Set<string>()
  const pinned = Object.keys(baseline)
  let traversed = scopes.length

  function walk(start: string) {
    const pending = [start]
    while (pending.length) {
      const local = pending.pop()!
      if (visited.has(local)) continue
      visited.add(local)
      const dir = join(root, local)
      if (realpathSync(dir) !== dir) throw new LockError('Cannot discover MCP manifests through symbolic links.')
      const handle = opendirSync(dir)
      try {
        for (let entry = handle.readSync(); entry; entry = handle.readSync()) {
          if (project.confined && ++traversed > confinedPaths) throw new LockError('MCP lock verification exceeds the project path limit; verify fewer paths.')
          if (!allowedPart(entry.name)) continue
          const file = local ? `${local}/${entry.name}` : entry.name
          if (entry.isDirectory() && !Object.hasOwn(ignoredDirectories, entry.name.toLowerCase()) && !entry.name.startsWith('.borea-write-')) pending.push(file)
          else if (entry.isFile() && manifestName.test(entry.name) && join(root, file) !== lockPath) files.add(file)
        }
      } finally { handle.closeSync() }
    }
  }

  for (const scope of scopes) {
    const stat = projectStat(root, scope)
    if (stat?.isDirectory()) walk(scope)
    else if (stat?.isFile()) {
      if (join(root, scope) === lockPath) throw new LockError('The MCP lock cannot also be a manifest.')
      files.add(scope)
    } else if (!pinned.some(file => inScope(file, scope))) throw new LockError(`Cannot read project path ${label(scope)}; expected a regular file or directory.`)
  }
  for (const file of pinned) {
    if (!files.has(file) && projectStat(root, file)?.isFile()) files.add(file)
  }
  return [...files].sort()
}

function readBounded(file: string, project: Project): string {
  const parent = dirname(file)
  if (realpathSync(parent) !== parent || !lstatSync(file).isFile()) throw new Error()
  const fd = openSync(file, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | constants.O_NONBLOCK)
  try {
    const stat = fstatSync(fd)
    if (!stat.isFile() || stat.size > maxSize || (project.confined && stat.size > project.bytes) || realpathSync(parent) !== parent) throw new Error()
    const buffer = Buffer.allocUnsafe(stat.size + 1)
    let count = 0
    while (count < buffer.length) {
      const size = readSync(fd, buffer, count, buffer.length - count, null)
      if (!size) break
      count += size
    }
    if (count !== stat.size) throw new Error()
    if (project.confined) project.bytes -= count
    return decoder.decode(buffer.subarray(0, count))
  } finally { closeSync(fd) }
}

async function fingerprintServerConfigs(value: unknown): Promise<Record<string, string>> {
  if (!object(value)) return Object.create(null) // A bare tools array has no server configuration.

  const configs = new Map<string, Record<string, unknown>[]>()
  function collect(server: string, config: Record<string, unknown>, envelope = false) {
    const metadata: Record<string, unknown> = Object.create(null)
    for (const [key, value] of Object.entries(config)) {
      if (key === 'tools' || key === 'result' || (envelope && envelopeField.test(key))) continue
      metadata[key] = value
    }
    if (!Object.keys(metadata).length) return
    const existing = configs.get(server)
    if (existing) existing.push(metadata)
    else configs.set(server, [metadata])
  }

  // Match the vendored scanner's manifest containers and server keys. Only
  // configuration fields go into this map; tool definitions keep their own pins.
  const server = typeof value.serverName === 'string' ? value.serverName : typeof value.server === 'string' ? value.server :
    typeof value.name === 'string' ? value.name : 'default'
  if ('tools' in value || (object(value.result) && 'tools' in value.result) || 'command' in value || 'url' in value) collect(server, value, true)
  if (object(value.server)) collect(server, object(value.server.mcp_config) ? value.server.mcp_config : value.server)
  for (const map of [value.mcpServers, value.servers]) {
    if (!object(map) && !Array.isArray(map)) continue
    for (const [id, config] of Object.entries(map)) {
      if (object(config)) collect(Array.isArray(map) && typeof config.name === 'string' ? config.name : id, config)
    }
  }
  return Object.fromEntries(await Promise.all(Array.from(configs, async ([name, config]) => [name, await sha256(canonical(config))] as const)))
}

async function manifestLock(project: Project, file: string): Promise<ManifestLock> {
  let content: string
  try { content = readBounded(join(project.root, file), project) }
  catch { throw new LockError(`Cannot read MCP manifest ${label(file)}; expected a regular UTF-8 file within the size limit.`) }
  try {
    const { lock, servers, tools } = await scan(content)
    if (Object.values(lock.servers).reduce((count, tools) => count + Object.keys(tools).length, 0) !== tools) throw new Error()
    for (const server of servers) lock.servers[server] ??= Object.create(null)
    const serverConfigs = await fingerprintServerConfigs(JSON.parse(content))
    return { ...lock, serverConfigs }
  } catch {
    throw new LockError(`Invalid MCP manifest ${label(file)}; expected valid server and tool metadata with unique tool keys.`)
  }
}

function invalidLock() {
  return new LockError('Invalid MCP lock; expected a version 1 SHA-256 lock file.')
}

function readLockValue(project: Project, path: string): unknown {
  let text: string
  try {
    if (project.confined && !projectStat(project.root, relative(project.root, path).split(sep).join('/'))?.isFile()) throw new Error()
    text = readBounded(path, project)
  } catch { throw new LockError('Cannot read MCP lock; expected a regular UTF-8 file within the size limit.') }
  try { return source(text).value } catch { throw invalidLock() }
}

function validateToolLock(value: unknown): asserts value is Lock {
  validateLock(value)
  for (const [server, tools] of Object.entries(value.servers)) {
    if (!server || server.length > 256 || Object.keys(tools).some(tool => !tool.trim() || tool.length > 256)) throw new Error()
  }
}

function lockEnvelope(project: Project, path: string, value: unknown): LockFile {
  try {
    if (!object(value) || Object.keys(value).length !== 4 || value.version !== 1 || value.algorithm !== 'sha256' ||
      typeof value.generatedAt !== 'string' || new Date(value.generatedAt).toISOString() !== value.generatedAt || !object(value.files)) throw new Error()
    for (const [file, lock] of Object.entries(value.files)) {
      if (!file || scopePath(project, file) !== file || join(project.root, file) === path || !object(lock) ||
        Object.keys(lock).length !== 4 || !object(lock.serverConfigs)) throw new Error()
      const configs = lock.serverConfigs
      validateToolLock(lock)
      for (const [server, hash] of Object.entries(configs)) {
        if (!Object.hasOwn(lock.servers, server) || typeof hash !== 'string' || !/^[a-f0-9]{64}$/.test(hash)) throw new Error()
      }
    }
    return value as LockFile
  } catch { throw invalidLock() }
}

function readLock(project: Project, path: string): LockFile {
  return lockEnvelope(project, path, readLockValue(project, path))
}

export function readMcpToolLock(lock: string, root = '.'): (server: string) => ReadonlyMap<string, string> {
  const project = openProject(root)
  const path = resolve(project.root, lock)
  const value = readLockValue(project, path)
  let manifests: readonly Lock[]
  if (object(value) && Object.hasOwn(value, 'servers')) {
    try {
      if (Object.keys(value).length !== 3) throw new Error()
      validateToolLock(value)
    } catch { throw invalidLock() }
    manifests = [value]
  } else manifests = Object.values(lockEnvelope(project, path, value).files)

  return server => {
    const pins = new Map<string, string>()
    for (const { servers } of manifests) {
      if (!Object.hasOwn(servers, server)) continue
      for (const [tool, hash] of Object.entries(servers[server])) {
        if (pins.has(tool) && pins.get(tool) !== hash) throw new LockError('MCP lock contains conflicting pins for the live server.')
        pins.set(tool, hash)
      }
    }
    return pins
  }
}

function scopedBaseline(files: Record<string, ManifestLock>, scopes: readonly string[]): Record<string, ManifestLock> {
  if (scopes.includes('')) return files
  const selected: Record<string, ManifestLock> = Object.create(null)
  for (const [file, lock] of Object.entries(files)) {
    if (scopes.some(scope => inScope(file, scope))) selected[file] = lock
  }
  return selected
}

function keys(before: object, after: object) {
  return [...new Set([...Object.keys(before), ...Object.keys(after)])].sort()
}

function own<T>(entries: Record<string, T>, key: string): T | undefined {
  return Object.hasOwn(entries, key) ? entries[key] : undefined
}

function drift(before: Record<string, ManifestLock>, after: Record<string, ManifestLock>): string[] {
  const changes: string[] = []
  for (const file of keys(before, after)) {
    const oldFile = own(before, file), newFile = own(after, file)
    if (!oldFile || !newFile) changes.push(`File ${label(file)}: ${newFile ? 'added' : 'removed'}`)
    const oldServers = oldFile?.servers ?? empty, newServers = newFile?.servers ?? empty
    const oldConfigs = oldFile?.serverConfigs ?? empty, newConfigs = newFile?.serverConfigs ?? empty
    for (const server of keys(oldServers, newServers)) {
      const oldTools = own(oldServers, server), newTools = own(newServers, server)
      if (!oldTools || !newTools || own(oldConfigs, server) !== own(newConfigs, server)) {
        changes.push(`Server ${label(file)} / ${label(server)}: ${!oldTools ? 'added' : !newTools ? 'removed' : 'changed'}`)
      }
      for (const tool of keys(oldTools ?? empty, newTools ?? empty)) {
        const oldHash = own(oldTools ?? empty, tool), newHash = own(newTools ?? empty, tool)
        if (oldHash !== newHash) {
          changes.push(`Tool ${label(file)} / ${label(server)} / ${label(tool)}: ${oldHash === undefined ? 'added' : newHash === undefined ? 'removed' : 'changed'}`)
        }
      }
    }
  }
  return changes
}

export async function generateMcpLock(paths: readonly string[], output = defaultLock, root = '.'): Promise<string> {
  const project = openProject(root)
  const path = resolve(project.root, output)
  const files: Record<string, ManifestLock> = Object.create(null)
  const scopes = paths.length ? [...new Set(paths.map(value => scopePath(project, value)))] : ['']
  for (const file of selectManifests(project, scopes, path)) files[file] = await manifestLock(project, file)
  // Identifiers are the only manifest strings persisted verbatim. Masking a
  // key would change the identity of the pin, so reject it instead.
  for (const [file, manifest] of Object.entries(files)) {
    const sensitive = (name: string) => redactSecrets(name) !== name
    if (sensitive(file) || Object.entries(manifest.servers).some(([server, tools]) => sensitive(server) || Object.keys(tools).some(sensitive))) {
      throw new LockError('Cannot lock a credential-bearing file, server or tool name.')
    }
  }
  const lock: LockFile = { version: 1, algorithm: 'sha256', generatedAt: new Date().toISOString(), files }
  const text = `${JSON.stringify(lock, null, 2)}\n`
  if (Buffer.byteLength(text) > maxSize) throw new LockError('MCP lock exceeds the size limit; lock fewer manifests.')
  try { writeFileAtomically(path, text, 0o600) }
  catch { throw new LockError('Cannot write MCP lock; expected a writable regular file.') }
  return path
}

export async function verifyMcpLock(paths: readonly string[], lock = defaultLock, root = '.', confined = false): Promise<{ ok: boolean; changes: string[] }> {
  try {
    const project = openProject(root, confined)
    const path = confined ? join(project.root, scopePath(project, lock)) : resolve(project.root, lock)
    const scopes = paths.length ? [...new Set(paths.map(value => scopePath(project, value)))] : ['']
    const baseline = scopedBaseline(readLock(project, path).files, scopes)
    const files: Record<string, ManifestLock> = Object.create(null)
    for (const file of selectManifests(project, scopes, path, baseline)) files[file] = await manifestLock(project, file)
    const changes = drift(baseline, files)
    return { ok: !changes.length, changes }
  } catch (error) {
    return { ok: false, changes: [error instanceof LockError || error instanceof McpPathError ? error.message : 'Cannot complete MCP lock verification.'] }
  }
}
