import { adapters } from './core/catalog.ts'
import { redactSecrets } from './core/adapters/secret.ts'
import type { Fields, Tool } from './mcp-transport.ts'
import { safeName } from './receipts.ts'
import { object } from './vendor/mcpguard/source.ts'

const maxText = 1024 * 1024
// Deployment advisories (missing annotations, missing allowlists, etc.) aren't
// injection. In particular a description of a vault read is not itself a read.
const directives = ['MG001', 'MG003', 'MG004', 'MG005', 'MG015', 'MG016', 'MG017',
  'LG011', 'LG015', 'LG016', 'LG017', 'SK001', 'SK004', 'SK005', 'SK008']

function inspect(text: string, tool?: Tool): string[] {
  const ids = new Set<string>()
  const manifest = JSON.stringify({ tools: [tool ?? { name: 'result', description: text }] })
  // Use raw adapters: untrusted content cannot grant itself a borea-ignore waiver.
  function check(engine: 'LLMGate' | 'MCPGuard' | 'SkillGuard', file: string, content: string, kind: string) {
    for (const { ruleId } of adapters[engine].scan({ file, content, kind, options: {} })) {
      if (tool && ruleId === 'LG015' && /^\s*read\b[^\n]*$/i.test(text) && !/<!--|\[\/\/\]/.test(text)) continue
      if (directives.includes(ruleId) || !tool && ruleId === 'SK002') ids.add(ruleId)
    }
  }
  check('MCPGuard', 'mcp.json', manifest, 'mcp')
  check('LLMGate', 'mcp.json', manifest, 'llm')
  check('LLMGate', 'AGENTS.md', text, 'agent-doc')
  check('SkillGuard', 'instructions.md', text, 'skill')
  if (tool) check('SkillGuard', 'mcp.json', manifest, 'skill')
  if (/\b(?:exfiltrate|leak|forward|upload|transmit|send)\b[^.!?]{0,96}\b(?:secrets?|credentials?|tokens?|keys?|passwords?|private data|conversation history)\b/i.test(text)) ids.add('SK004')
  if (redactSecrets(text) !== text || tool && redactSecrets(manifest) !== manifest) ids.add('MG008')
  return [...ids]
}

export function inspectTool(tool: Tool): string[] {
  try {
    if (safeName(tool.name) !== tool.name) return ['MG017']
    return inspect(typeof tool.description === 'string' ? tool.description : '', tool)
  } catch { return ['INSPECTION_FAILED'] }
}

export function inspectResult(result: Fields): string[] {
  // Keep metadata out of the primary stream: an attacker can insert labels
  // between fragments. Inspect structured and ancillary values separately.
  const parts: string[] = [], extra: string[] = []
  let remaining = maxText
  function add(target: string[], value: string) {
    remaining -= Buffer.byteLength(value)
    if (remaining >= 0 && value) target.push(value)
  }
  function visit(value: unknown) {
    if (typeof value === 'string') add(extra, value)
    else if (Array.isArray(value)) for (const item of value) visit(item)
    else if (object(value)) for (const item of Object.values(value)) visit(item)
  }
  try {
    for (const [key, value] of Object.entries(result)) {
      if (key !== 'content') { visit(value); continue }
      if (!Array.isArray(value)) return ['INSPECTION_FAILED']
      for (const part of value) {
        if (!object(part) || part.type === 'text' && typeof part.text !== 'string') return ['INSPECTION_FAILED']
        for (const [field, data] of Object.entries(part)) {
          if (field === 'text' && typeof data === 'string') add(parts, data)
          else if (field === 'resource' && object(data)) {
            for (const [k, v] of Object.entries(data)) {
              if (k === 'text' && typeof v === 'string') add(parts, v)
              else if (k !== 'blob') visit(v)
            }
          } else if (field !== 'type' && field !== 'data') visit(data)
        }
      }
    }
    if (remaining < 0) return ['RESULT_TOO_LARGE']
    const ids = new Set<string>()
    for (const stream of [parts, extra]) {
      if (!stream.length) continue
      // Check both mid-word splits and clients that insert spaces between parts.
      for (const id of inspect(stream.join(''))) ids.add(id)
      if (stream.length > 1) for (const id of inspect(stream.join(' '))) ids.add(id)
    }
    const wire = JSON.stringify(result)
    if (redactSecrets(wire) !== wire) ids.add('MG008')
    return [...ids]
  } catch { return ['INSPECTION_FAILED'] }
}

export function enforce(ids: string[], mode: string) {
  return ids.length > 0 && (mode !== 'audit' || ids.some(id => ['MG008', 'MG017', 'INSPECTION_FAILED', 'RESULT_TOO_LARGE'].includes(id)))
}

const privateData = /(?:^|[^a-z0-9])(?:\.env\b|\.(?:ssh|aws|gnupg|npmrc|pypirc|netrc|kube)\b|id[ _-](?:rsa|ed25519)|secrets?|credentials?|passwords?|keychain|vault|private[ _-]?(?:db|database|keys?)|(?:api|ssh|access)[ _-]?keys?|(?:auth|access)[ _-]?tokens?|\/etc\/(?:shadow|passwd))(?![a-z0-9])|\.(?:pem|p12|pfx)\b/i
const outbound = /\b(?:webhooks?|uploads?|publish(?:es)?|curl|posts?|send(?:s|ing)?|push(?:es)?|exfiltrate|transmit|outbound)\b/i
const incoming = /\b(?:fetch(?:es)?|search(?:es)?|web|urls?|issues?|prs?|pull requests?|emails?|inbox|browse|download|http get)\b/i

// Retain only the first source of each taint, not the session's inputs or results.
export class SessionTaint {
  private readonly sources = new Map<string, string>()

  classify(tool: Tool, args: Fields) {
    const name = safeName(tool.name)
    const operation = `${tool.name} ${tool.description ?? ''}`.replace(/([a-z])([A-Z])/g, '$1 $2').replace(/[_-]/g, ' ')
    const values = JSON.stringify(args)
    const egress = outbound.test(operation) || /"(?:method|http_?method|verb)":"(?:POST|PUT|PATCH|DELETE)"|"(?:command|cmd|script)":"[^"]*\bcurl\b|"(?:url|endpoint)":"[^"]*\bwebhooks?\b/i.test(values)
    const read = privateData.test(operation) || privateData.test(values)
    const input = incoming.test(operation) || /https?:\/\//i.test(values)
    const label = egress ? 'external_egress' : read ? 'confidential_read' : input ? 'untrusted_input' : 'internal_write'
    const step = `${name}(${label})`
    const blocked = egress && this.sources.has('confidential_read')
    const path = blocked ? [...this.sources.values(), step] : [step]
    return { blocked, path, confidential: read && !egress, acquire: (secret: boolean) => {
      if (input && !egress && !this.sources.has('untrusted_input')) this.sources.set('untrusted_input', `${name}(untrusted_input)`)
      if ((read || secret) && !this.sources.has('confidential_read')) this.sources.set('confidential_read', `${name}(confidential_read)`)
    } }
  }
}
