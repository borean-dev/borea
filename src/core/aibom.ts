import { parseYamlDocuments, toJS } from '../vendor/kubegate/yaml.ts'
import { object, source } from '../vendor/mcpguard/source.ts'
import { classifyFile, portablePath, type Route } from './classify.ts'
import { secretRedactor } from './adapters/secret.ts'
import type { Coverage } from './types.ts'
import { VERSION } from './version.ts'

const types = {
  'agent-skill': 'file', 'agent-prompt': 'file', 'mcp-config': 'file', 'mcp-server': 'application',
  tool: 'library', endpoint: 'application', 'dynamic-binding': 'data',
} as const
type Kind = keyof typeof types
type Property = { name: string; value: string }
type Dependency = { ref: string; dependsOn: string[] }
type Owner = { dependency: Dependency; status: Property }
type Component = { type: typeof types[Kind]; 'bom-ref': string; name: string; properties: Property[] }
export interface AiBom {
  $schema: string
  bomFormat: 'CycloneDX'
  specVersion: '1.6'
  version: number
  metadata: {
    component: { type: 'application'; 'bom-ref': string; name: string }
    tools: { components: { type: 'application'; name: string; version: string }[] }
    properties: Property[]
  }
  components: Component[]
  dependencies: Dependency[]
}
const property = (key: string, value: string | number): Property => ({ name: `borea:${key}`, value: String(value) })

function sourceKind(file: string, content: string, routes: readonly Route[]) {
  if (routes.some(r => r.engine === 'SkillGuard')) return 'agent-skill'
  if (routes.some(r => r.engine === 'MCPGuard') || (/\.json$/i.test(file) && /"tools"\s*:\s*\[/.test(content))) return 'mcp-config'
  if (routes.some(r => r.kind === 'llm')) return 'agent-prompt'
}

export function isAiSource(file: string, content: string, routes: readonly Route[] = classifyFile(file, content)): boolean {
  return sourceKind(file, content, routes) !== undefined
}

// Only identifiers and network origins cross the inventory boundary. Never copy
// instructions, command lines, headers, env values, URL paths or parser errors.
const credential = /(?:^|[./])(?:sk[-_]|rk_live_|gh[pousr]_|github_pat_|AKIA|ASIA|whsec_|polar_oat_|xox[bpas]-|AIza|eyJ[\w-]+\.|[\da-z]{40})/i
const dynamic = /\$[\w{(]|\{\{|\{env:|%\w+%|\b(?:process\.env|os\.getenv|os\.environ|env:)|<[A-Z_][A-Z_0-9]*>/
const urlKey = /(?:url|uri|endpoint)$/i
function identifier(value: unknown) {
  if (typeof value === 'string' && /^[\p{L}\p{N}._-]{1,128}$/u.test(value) && !credential.test(value)) return value
}

function sourcePath(file: string) {
  const path = portablePath(file)
  if (path.includes('://')) return 'redacted'
  return /^[\p{L}\p{N}._ /-]+$/u.test(path) && !credential.test(path) && !path.startsWith('/') && !path.startsWith('../')
    ? path : identifier(path.slice(path.lastIndexOf('/') + 1)) ?? 'redacted'
}

function origin(raw: string) {
  if (!/^(?:https?|wss?):\/\//i.test(raw) || raw.includes('\\')) return
  try {
    const url = new URL(raw)
    if (/^(?:[\w.-]+|\[[\da-f:]+\])$/i.test(url.hostname) && !credential.test(url.hostname)) return url.origin
  } catch { /* An invalid or templated authority stays unknown. */ }
}

function declarations(file: string, content: string): unknown {
  if (/\.json$/i.test(file)) return source(content.replace(/^\uFEFF/, '')).value
  const yaml = /\.ya?ml$/i.test(file) ? content : /^\uFEFF?---[ \t]*\r?\n([\s\S]*?)\n---[ \t]*(?:\r?\n|$)/.exec(content)?.[1]
  if (yaml === undefined) return {}
  const docs = parseYamlDocuments(yaml)
  if (docs.length === 1) return toJS(docs[0])
}

/** Static declarations only. Never resolve bindings, run commands or contact servers. */
export function buildAiBom(sources: ReadonlyMap<string, string>, coverage: Coverage): AiBom {
  const components: Component[] = []
  const inventory = property('inventory:status', coverage.status === 'complete' ? 'declared' : 'unknown')
  const root: Owner = { dependency: { ref: 'borea:workspace', dependsOn: [] }, status: inventory }
  const dependencies = [root.dependency]

  for (const file of [...sources.keys()].sort()) {
    const content = sources.get(file)!
    const kind = sourceKind(file, content, classifyFile(file, content))
    if (!kind) continue
    const redact = secretRedactor(content, file)
    const path = redact(sourcePath(file))
    function add(parent: Owner, kind: Kind, name: string | undefined): Owner {
      if (name && redact(name) !== name) name = undefined
      const ref = `borea:${kind}:${components.length + 1}`
      const dependency: Dependency = { ref, dependsOn: [] }
      const status = property('status', name ? 'declared' : 'unknown')
      if (!name) parent.status.value = inventory.value = 'unknown'
      components.push({ type: types[kind], 'bom-ref': ref, name: name ?? 'unknown',
        properties: [property('kind', kind), property('source', path), status] })
      dependencies.push(dependency)
      parent.dependency.dependsOn.push(ref)
      return { dependency, status }
    }

    function bindings(owner: Owner, input: unknown, unresolved = false) {
      const origins = new Set<string>()
      function endpoint(raw: string) {
        const name = origin(raw)
        if (name) origins.add(name)
        else unresolved = true
      }
      function visit(value: unknown, field = '', sensitive = false) {
        if (urlKey.test(field) && typeof value !== 'string') unresolved = true
        if (typeof value === 'string') {
          if (dynamic.test(value)) unresolved = true
          if (sensitive) return
          if (urlKey.test(field)) endpoint(value.trim())
          else for (const match of value.matchAll(/\b(?:https?|wss?):\/\/\S+/gi)) endpoint(match[0].replace(/[.,;!)}>"'`]{1,8}$/, ''))
        } else if (Array.isArray(value)) {
          for (const item of value) visit(item, field, sensitive)
        } else if (object(value)) {
          for (const [key, item] of Object.entries(value)) {
            if (/^(?:name|serverName|tools|allowed-tools|allowedTools|inputSchema|input_schema|mcpServers|servers|server|result)$/.test(key)) continue
            visit(item, key, sensitive || /^(?:headers|authorization|password|token|secret)$/i.test(key) || (field === 'env' && !urlKey.test(key)))
          }
        }
      }
      visit(input)
      for (const name of origins) add(owner, 'endpoint', name)
      if (unresolved) add(owner, 'dynamic-binding', undefined)
    }

    function tools(owner: Owner, list: unknown, scoped = false) {
      if (list === undefined) return
      if (scoped && typeof list === 'string' && !/^(?:Bearer|Basic)\s/i.test(list)) {
        // A skill's allowed-tools can be a sequence of scoped names like
        // “Read Bash(git status:*)”. Arguments must never become tool names.
        const token = /([\w.-]+)(?:\([^()]*\))?(?:[,\s]+|$)/y
        while (token.lastIndex < list.length) {
          const match = token.exec(list)
          if (!match) { add(owner, 'dynamic-binding', undefined); break }
          add(owner, 'tool', identifier(match[1]))
        }
      } else if (Array.isArray(list)) {
        for (const entry of list) {
          const tool = add(owner, 'tool', identifier(object(entry) ? entry.name : entry))
          if (object(entry)) bindings(tool, entry)
        }
      } else if (object(list)) {
        for (const [name, definition] of Object.entries(list)) bindings(add(owner, 'tool', identifier(name)), definition)
      } else add(owner, 'dynamic-binding', undefined)
    }

    function server(parent: Owner, name: unknown, data: unknown) {
      const owner = add(parent, 'mcp-server', identifier(name))
      if (!object(data)) { add(owner, 'dynamic-binding', undefined); return }
      const result = object(data.result) ? data.result.tools : undefined
      tools(owner, data.tools)
      tools(owner, result)
      // Without a tool declaration, the runtime tools/list response is unknown.
      bindings(owner, data, data.tools === undefined && result === undefined)
    }

    let data: unknown
    try { data = declarations(file, content) } catch { /* Never include raw diagnostics. */ }
    const label = kind === 'agent-skill' && object(data) && data.name !== undefined ? identifier(data.name) : path
    const owner = add(root, kind, label)
    if (!/\.(?:json|ya?ml)$/i.test(file)) bindings(owner, content)
    if (Array.isArray(data)) { tools(owner, data); continue }
    if (!object(data)) { add(owner, 'dynamic-binding', undefined); continue }

    const name = data.serverName ?? (typeof data.server === 'string' ? data.server : data.name) ?? 'default'
    const standalone = 'tools' in data || (object(data.result) && 'tools' in data.result) || 'command' in data || Object.keys(data).some(k => urlKey.test(k))
    if (kind === 'mcp-config' && standalone) server(owner, name, data)
    else if (kind !== 'mcp-config') {
      tools(owner, data.tools ?? data['allowed-tools'] ?? data.allowedTools, true)
      if (/\.(?:json|ya?ml)$/i.test(file)) bindings(owner, data)
    }
    if (object(data.server)) server(owner, data.server.name ?? name, data.server.mcp_config ?? data.server)
    for (const map of [data.mcpServers, data.servers]) {
      if (map === undefined) continue
      if (!object(map) && !Array.isArray(map)) { add(owner, 'dynamic-binding', undefined); continue }
      for (const [key, config] of Object.entries(map)) server(owner, Array.isArray(map) && object(config) ? config.name ?? key : key, config)
    }
    if (kind === 'mcp-config' && !standalone && !object(data.server) && !('mcpServers' in data || 'servers' in data)) add(owner, 'dynamic-binding', undefined)
  }

  return {
    $schema: 'http://cyclonedx.org/schema/bom-1.6.schema.json', bomFormat: 'CycloneDX', specVersion: '1.6', version: 1,
    metadata: {
      component: { type: 'application', 'bom-ref': root.dependency.ref, name: 'AI workspace' },
      tools: { components: [{ type: 'application', name: 'Borea', version: VERSION }] },
      properties: [property('provenance', 'Borea static inventory'), inventory, property('coverage:status', coverage.status),
        property('coverage:scannedFiles', coverage.scannedFiles), property('coverage:skippedFiles', coverage.skippedFiles),
        property('coverage:enginesRun', coverage.enginesRun.join(',')), property('coverage:skippedEngines', coverage.skippedEngines.join(','))],
    },
    components, dependencies,
  }
}

export function formatAiBomText(bom: AiBom): string {
  const get = (properties: Property[], key: string) => properties.find(p => p.name === `borea:${key}`)?.value
  const metadata = (key: string) => get(bom.metadata.properties, key)
  return [`Borea AI-BOM | CycloneDX ${bom.specVersion}`,
    `Coverage: ${metadata('coverage:status')} (${metadata('coverage:scannedFiles')} files scanned, ${metadata('coverage:skippedFiles')} skipped)`,
    `Inventory: ${metadata('inventory:status')} (${bom.components.length} components)`,
    ...bom.components.map(({ name, properties }) => `${get(properties, 'kind')}: ${name} [${get(properties, 'status')}] (${get(properties, 'source')})`),
  ].join('\n')
}
