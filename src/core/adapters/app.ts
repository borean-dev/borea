import { audit as auditPg } from '../../vendor/pgsec/index.ts'
import { ids as pgIds, rules as pgRules } from '../../vendor/pgsec/rules.ts'
import { scanFindings as scanMcp } from '../../vendor/mcpguard/index.ts'
import { rules as mcpRules } from '../../vendor/mcpguard/rules.ts'
import { auditPrompt, ruleList as llmRules } from '../../vendor/llmgate/rules.ts'
import { audit as auditNginx, rules as nginxRules } from '../../vendor/nginxsec/index.ts'
import { parse as parseNginx, type Directive } from '../../vendor/nginxsec/parser.ts'
import { auditWebhookHandler } from '../../vendor/webhooksec/analyzer.ts'
import { ruleList as webhookRules } from '../../vendor/webhooksec/rules.ts'
import { auditCsp } from '../../vendor/cspforge/audit.ts'
import { RULES as cspRules } from '../../vendor/cspforge/rules.ts'
import { audit as auditCors, rules as corsRules } from '../../vendor/corsgate/index.ts'
import { auditInput as auditJwtInput, auditRaw as auditJwt, ruleList as jwtRules } from '../../vendor/jwtlint/rules.ts'
import { auditRaw as auditOAuth, ruleList as oauthRules } from '../../vendor/oauthlint/rules.ts'
import type { Adapter, RawFinding } from '../types.ts'
import { llmTextRules, mcpTextRules, scanLlmText, scanMcpText } from './agent-text.ts'
import { rulesFor, type RuleEntry } from './shared.ts'

// Use the catalog's static descriptions and remediation. Vendor reports may
// interpolate source values in messages, suggestions, and evidence.
function locationFinding({ ruleId, line, column, severity }: RawFinding): RawFinding {
  return { ruleId, line, column, severity }
}

function ruleEntry({ id, title, severity, summary, fix, cwe }: RuleEntry): RuleEntry {
  return { id, title, severity, summary, fix, ...(cwe && { cwe }) }
}

interface Edit { start: number; end: number; text: string }

// The parser produces non-overlapping spans in source order.
function applyEdits(content: string, edits: Edit[]): string | undefined {
  if (!edits.length) return
  let result = '', cursor = 0
  for (const { start, end, text } of edits) {
    result += content.slice(cursor, start) + text
    cursor = end
  }
  return result + content.slice(cursor)
}

const pgFilenames: Record<string, string> = {
  'pg-hba': 'pg_hba.conf',
  'pg-config': 'postgresql.conf',
  'pg-sql': 'migration.sql',
}
const obsoleteProtocol = /^(?:SSLv[23]|TLSv1(?:\.[01])?)$/i
const modernProtocol = /^TLSv1\.[23]$/i

type HeaderSet = Record<string, string[]>
const enforcingCsp = 'content-security-policy'
const reportingCsp = 'content-security-policy-report-only'

function addHeader(headers: HeaderSet, key: unknown, value: unknown) {
  if (typeof key !== 'string' || typeof value !== 'string') return
  const name = key.toLowerCase()
  if (name === enforcingCsp || name === reportingCsp || name === 'strict-transport-security' || name === 'x-content-type-options') {
    (headers[name] ??= []).push(value)
  }
}

function auditHeaderSet(headers: HeaderSet, line?: number): RawFinding[] {
  if (!headers[enforcingCsp] && !headers[reportingCsp]) return []
  return auditCsp(headers).findings.map(({ ruleId, severity }) => ({ ruleId, severity, line }))
}

function objectValue(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

function scanVercelCsp(config: Record<string, unknown>): RawFinding[] {
  const findings: RawFinding[] = []
  if (!Array.isArray(config.headers)) return findings
  for (const route of config.headers) {
    if (!objectValue(route) || !Array.isArray(route.headers)) continue
    const headers: HeaderSet = {}
    for (const header of route.headers) if (objectValue(header)) addHeader(headers, header.key, header.value)
    findings.push(...auditHeaderSet(headers))
  }
  return findings
}

function scanNetlifyCsp(content: string): RawFinding[] {
  const findings: RawFinding[] = []
  let headers: HeaderSet | undefined
  // Tokenize the subset used by [[headers]] and [headers.values], including
  // multiline strings, so assignments in other tables do not become headers.
  const entries = /^[ \t]*(?:(\[\[?[^\]\r\n]+\]\]?)|(?:"([^"\r\n]+)"|'([^'\r\n]+)'|([\w-]+))[ \t]*=[ \t]*(?:"""([\s\S]*?)"""|'''([\s\S]*?)'''|"((?:\\.|[^"\r\n\\])*)"|'([^'\r\n]*)'))[ \t]*(?:#[^\r\n]*)?\r?$/gm
  for (const match of content.matchAll(entries)) {
    const [, table, doubleKey, singleKey, bareKey, multiBasic, multiLiteral, basic, literal] = match
    if (table) {
      if (headers) findings.push(...auditHeaderSet(headers))
      headers = /^\[\s*headers\s*\.\s*values\s*\]$/.test(table) ? {} : undefined
    } else if (headers) {
      addHeader(headers, doubleKey ?? singleKey ?? bareKey, (multiBasic ?? multiLiteral ?? basic ?? literal).replace(/\\\r?\n[ \t]*/g, ' '))
    }
  }
  if (headers) findings.push(...auditHeaderSet(headers))
  return findings
}

function scanNginxCsp(content: string): RawFinding[] {
  const findings: RawFinding[] = []
  function walk(nodes: Directive[], inherited: HeaderSet, inherit: string) {
    const own: HeaderSet = {}
    let line: number | undefined
    let hasHeaders = false
    for (const node of nodes) {
      if (node.value === 'add_header_inherit') inherit = node.args[0]?.value ?? inherit
      if (node.value !== 'add_header' || node.args.length < 2) continue
      hasHeaders = true
      const key = node.args[0].value.toLowerCase()
      const value = node.args[1].value
      // A variable by itself is not a statically known response policy.
      if (/^\$(?:\w+|\{\w+\})$/.test(value)) continue
      addHeader(own, key, value)
      if (key === enforcingCsp || key === reportingCsp) line ??= node.line
    }
    let effective = own
    if (inherit === 'merge') {
      effective = { ...inherited, ...own }
      for (const key of Object.keys(own)) {
        if (inherited[key]) effective[key] = [...inherited[key], ...own[key]]
      }
    } else if (!hasHeaders && inherit !== 'off') effective = inherited
    if (line !== undefined) findings.push(...auditHeaderSet(effective, line))
    for (const node of nodes) {
      if (node.children && /^(?:http|server|location|if)$/.test(node.value)) walk(node.children, effective, inherit)
    }
  }
  walk(parseNginx(content), {}, 'on')
  return findings
}

// JavaScript support is intentionally static: a direct verify() call with
// two simple arguments and an inline options object. No source is executed
// or resolved across identifiers, computed properties, imports or files.
const jsComment = String.raw`//[^\r\n]*|/\*[\s\S]*?\*/`
const jsQuoted = String.raw`"(?:\\.|[^"\\\r\n])*"|'(?:\\.|[^'\\\r\n])*'`
const jsArgument = `(?:${jsQuoted}|[\\w$]+(?:\\.[\\w$]+)*)`
const jsVerify = new RegExp(
  `${jsComment}|${jsQuoted}|\`(?:\\\\[\\s\\S]|[^\`\\\\])*\`|` +
  `\\b(?:jwt|jsonwebtoken)\\s*\\.\\s*verify\\s*\\(\\s*${jsArgument}\\s*,\\s*${jsArgument}\\s*,\\s*\\{((?:${jsComment}|${jsQuoted}|[^{}"'\\x60/])*)\\}\\s*(?=[,)])`,
  'g',
)
const jsOptionToken = new RegExp(`${jsComment}|${jsQuoted}|\\.{3}|[\\w$]+|\\S`, 'g')

function scanJwtCode(content: string, filename: string): RawFinding[] {
  const findings: RawFinding[] = []
  let line = 1, newline = content.indexOf('\n')
  for (const match of content.matchAll(jsVerify)) {
    if (match[1] === undefined) continue
    const tokens = [...match[1].matchAll(jsOptionToken)].map(m => m[0]).filter(t => !t.startsWith('/'))
    let depth = 0
    let algorithms: string[] | undefined
    for (const [i, token] of tokens.entries()) {
      if (depth === 0) {
        if (token === '...' || (token === '[' && (i === 0 || tokens[i - 1] === ','))) {
          // A spread or computed property may change the effective options.
          algorithms = undefined
          break
        }
        if (/^(?:algorithms|"algorithms"|'algorithms')$/.test(token) &&
            (i === 0 || tokens[i - 1] === ',') && tokens[i + 1] === ':') {
          algorithms = undefined
          if (tokens[i + 2] !== '[') continue
          const values: string[] = []
          let end = i + 3
          for (; end < tokens.length && tokens[end] !== ']'; end += 2) {
            const value = /^(["'])([\w*-]+)\1$/.exec(tokens[end])
            if (!value) break
            values.push(value[2])
            if (tokens[end + 1] === ']') { end++; break }
            if (tokens[end + 1] !== ',') break
          }
          if (tokens[end] === ']' && (tokens[end + 1] === ',' || tokens[end + 1] === undefined)) algorithms = values
        }
      }
      if (token === '(' || token === '[') depth++
      if (token === ')' || token === ']') depth--
    }
    if (!algorithms?.length) continue
    while (newline !== -1 && newline < match.index) {
      line++
      newline = content.indexOf('\n', newline + 1)
    }
    for (const { ruleId, severity } of auditJwt({ filename, config: { algorithms } }).findings) {
      findings.push({ ruleId, line, severity })
    }
  }
  return findings
}

const comparison = /(?<![\w$.])([\w$]+(?:\.[\w$]+)*)\s*(?:===|!==|==|!=)\s*([\w$]+(?:\.[\w$]+)*|"[^"\r\n]+"|'[^'\r\n]+')/g
const signatureOperand = /^(?:(?:webhook|incoming|actual|received|provided|expected|computed|calculated|raw|request|header)_?)?(?:signature|sig|hmac|mac)(?:_?(?:header|bytes|value|hex|256))?$/i

function comparesSignature(line: string): boolean {
  for (const [, left, right] of line.matchAll(comparison)) {
    const a = left.slice(left.lastIndexOf('.') + 1), b = right.slice(right.lastIndexOf('.') + 1)
    if (/^(?:null|nil|none|undefined|true|false|\d+)$/i.test(a) || /^(?:null|nil|none|undefined|true|false|\d+)$/i.test(b)) continue
    if (signatureOperand.test(a) || signatureOperand.test(b) ||
        (/^(?:received|provided|actual|given)(?:_?digest)?$/i.test(a) && /^(?:expected|computed|calculated)(?:_?digest)?$/i.test(b)) ||
        (/^(?:received|provided|actual|given)(?:_?digest)?$/i.test(b) && /^(?:expected|computed|calculated)(?:_?digest)?$/i.test(a))) return true
  }
  return false
}

function scanEmbeddedJwt(content: string, filename: string): RawFinding[] {
  const findings: RawFinding[] = []
  let line = 1, newline = content.indexOf('\n')
  for (const match of content.matchAll(/(?<![\w-])eyJ[\w-]+\.eyJ[\w-]+\.[\w-]*(?![\w.-])/g)) {
    while (newline !== -1 && newline < match.index) {
      line++
      newline = content.indexOf('\n', newline + 1)
    }
    const report = auditJwt({ filename, token: match[0] })
    if (report.errors.length) continue
    for (const { ruleId, severity } of report.findings) findings.push({ ruleId, severity, line })
  }
  return findings
}

export const appAdapters = {
  PGSec: {
    rules: rulesFor('PGSec', pgIds.map(id => {
      const { title, severity, detail } = pgRules[id]
      const firstSentence = detail.indexOf('. ') + 1
      return { id, title, severity, summary: detail.slice(0, firstSentence), fix: detail.slice(firstSentence + 1) }
    })),
    scan({ kind, content }) {
      return auditPg([{ path: pgFilenames[kind], content }]).findings.map(locationFinding)
    },
  },
  MCPGuard: {
    rules: rulesFor('MCPGuard', [
      ...mcpRules.map(({ id, title, severity, risk, fix }) => ({ id, title, severity, summary: risk, fix })), ...mcpTextRules,
    ]),
    scan({ content }) {
      return [...scanMcp(content).map(locationFinding), ...scanMcpText(content)]
    },
    fixRules: ['MG003'],
    fix({ content }, active) {
      const positions = new Set(active.filter(f => f.ruleId === 'MG003').map(f => `${f.line}:${f.column}`))
      if (!positions.size) return
      const edits: Edit[] = []
      for (const { ruleId, line, column, start, end } of scanMcp(content)) {
        if (ruleId === 'MG003' && positions.has(`${line}:${column}`)) edits.push({ start, end, text: '' })
      }
      const next = applyEdits(content, edits)
      // Removing controls from a key or tool name must not create an invalid
      // manifest (for example, duplicate JSON keys or a now-empty tool name).
      if (next !== undefined) scanMcp(next)
      return next
    },
  },
  LLMGate: {
    rules: rulesFor('LLMGate', [...llmRules.map(ruleEntry), ...llmTextRules]),
    scan({ file, content, kind }) {
      const docs = kind === 'agent-doc'
      const findings = scanLlmText(content, /\.json$/i.test(file), docs)
      if (!docs) for (const { rule, line, severity } of auditPrompt(content, { filename: file }).findings) {
        findings.push({ ruleId: rule, line, severity })
      }
      return findings
    },
  },
  NginxSec: {
    rules: rulesFor('NginxSec', nginxRules.map(({ id, title, severity, description, remedy }) => ({ id, title, severity, summary: description, fix: remedy }))),
    scan({ file, content }) {
      return auditNginx(content, file).findings.map(({ id, line, severity }) => ({ ruleId: id, line, severity }))
    },
    fixRules: ['NG005', 'NG007'],
    fix({ content }, active) {
      const versionLines = new Set<number>()
      const protocolLines = new Set<number>()
      for (const { ruleId, line } of active) {
        if (ruleId === 'NG007') versionLines.add(line)
        if (ruleId === 'NG005') protocolLines.add(line)
      }
      if (!versionLines.size && !protocolLines.size) return

      const edits: Edit[] = []
      function walk(directives: Directive[]) {
        for (const node of directives) {
          if (node.children) {
            walk(node.children)
            continue
          }
          const first = node.args[0]
          if (node.value === 'server_tokens' && node.args.length === 1 && versionLines.has(node.line) && /^(?:on|build)$/.test(first.value)) {
            edits.push({ start: first.start, end: first.end, text: 'off' })
          }
          // Removing only obsolete values preserves the configured modern
          // protocols. Enabling a new protocol or rewriting routing is advisory.
          if (node.value === 'ssl_protocols' && protocolLines.has(node.line) &&
              node.args.some(arg => modernProtocol.test(arg.value)) &&
              node.args.every(arg => modernProtocol.test(arg.value) || obsoleteProtocol.test(arg.value))) {
            for (const arg of node.args) {
              if (!obsoleteProtocol.test(arg.value)) continue
              let start = arg.start
              while (content[start - 1] === ' ' || content[start - 1] === '\t') start--
              edits.push({ start, end: arg.end, text: '' })
            }
          }
        }
      }
      walk(parseNginx(content))
      return applyEdits(content, edits)
    },
  },
  WebhookSec: {
    rules: rulesFor('WebhookSec', webhookRules.map(ruleEntry)),
    scan({ file, content }) {
      const language = /\.json$/i.test(file) ? 'json' : undefined
      const { findings } = auditWebhookHandler(content, { filename: file, language })
      let lines: string[] | undefined
      return findings.filter(f => {
        if (language || f.ruleId !== 'WH001') return true
        // The upstream detector also matches substrings of unrelated business
        // identifiers anywhere in the line. Check the operands, not the line.
        lines ??= content.split(/\r\n|[\r\n]/)
        return comparesSignature(lines[f.line - 1] ?? '')
      }).map(locationFinding)
    },
  },
  CSPForge: {
    rules: rulesFor('CSPForge', cspRules.map(({ id, title, severity, summary, remediation, cwe }) => ({ id, title, severity, summary, fix: remediation, cwe }))),
    scan({ file, content }) {
      const name = file.split(/[\\/]/).at(-1)!.toLowerCase()
      if (name === 'netlify.toml') return scanNetlifyCsp(content)
      if (/\.nginx$|^nginx.*\.conf$/.test(name) || (name.endsWith('.conf') && /\badd_header\s+/i.test(content))) return scanNginxCsp(content)
      if (name.endsWith('.json')) {
        const config: unknown = JSON.parse(content)
        if (!objectValue(config)) throw new SyntaxError('Expected a header object')
        if (name === 'vercel.json') return scanVercelCsp(config)
        const headers: HeaderSet = {}
        for (const [key, value] of Object.entries(config)) {
          if (Array.isArray(value)) for (const entry of value) addHeader(headers, key, entry)
          else addHeader(headers, key, value)
        }
        return auditHeaderSet(headers)
      }
      return auditCsp(content).findings.map(locationFinding)
    },
  },
  CORSGate: {
    rules: rulesFor('CORSGate', corsRules.map(({ id, title, severity, reason, fix }) => ({ id, title, severity, summary: reason, fix }))),
    scan({ content }) {
      return auditCors(content).findings.map(({ id, line, severity }) => ({ ruleId: id, line, severity }))
    },
  },
  JWTLint: {
    rules: rulesFor('JWTLint', jwtRules.map(ruleEntry)),
    scan({ file, kind, content }) {
      if (kind === 'jwt-config' && /\.[cm]?[jt]sx?$/i.test(file)) return scanJwtCode(content, file)
      try {
        const report = kind === 'jwks' ? auditJwt({ filename: file, jwks: content }) : auditJwtInput(content, { filename: file })
        if (!report.errors.length && (report.scanned.token || report.scanned.jwks || report.scanned.config)) {
          return report.findings.map(locationFinding)
        }
      } catch {
        // A source or header file can carry JWTs without being a JWT document.
      }
      if (kind === 'jwt') return scanEmbeddedJwt(content, file)
      throw new SyntaxError('Invalid JWKS or verifier configuration')
    },
  },
  OAuthLint: {
    rules: rulesFor('OAuthLint', oauthRules.map(ruleEntry)),
    scan({ file, content }) {
      const report = auditOAuth({ filename: file, raw: content })
      if (report.errors.length) throw new SyntaxError('Invalid OAuth or OIDC configuration')
      return report.findings.map(locationFinding)
    },
  },
} satisfies Record<'PGSec' | 'MCPGuard' | 'LLMGate' | 'NginxSec' | 'WebhookSec' | 'CSPForge' | 'CORSGate' | 'JWTLint' | 'OAuthLint', Adapter>
