import { invisible } from '../../vendor/mcpguard/index.ts'
import { child, object, source, type Span } from '../../vendor/mcpguard/source.ts'
import type { RawFinding } from '../types.ts'
import type { RuleEntry } from './shared.ts'

export const mcpTextRules = [
  { id: 'MG015', severity: 'high', title: 'Terminal escape in MCP metadata', summary: 'Terminal control sequences can hide or misrepresent server and tool metadata.', fix: 'Remove terminal controls and display the metadata as escaped text.', cwe: 'CWE-150' },
  { id: 'MG016', severity: 'high', title: 'Encoded directive in MCP metadata', summary: 'An encoded description or prompt contains instructions that can override agent policy or expose private data.', fix: 'Remove the directive and describe only the tool or prompt purpose in plain text.', cwe: 'CWE-74' },
  { id: 'MG017', severity: 'critical', title: 'Confusable MCP identifier', summary: 'Look-alike characters in server or tool names can cause an agent or reviewer to select a different tool.', fix: 'Use distinct identifiers with a single script and verify the server that owns each tool.', cwe: 'CWE-1007' },
] satisfies RuleEntry[]

export const llmTextRules = [
  { id: 'LG015', severity: 'critical', title: 'Prompt injection in repository agent documentation', summary: 'Repository documentation contains a directive that attempts to override agent policy or conceal its behavior.', fix: 'Remove the directive and review repository instructions before trusting them.', cwe: 'CWE-74' },
  { id: 'LG016', severity: 'high', title: 'External image link can disclose private data', summary: 'A Markdown image request can transmit private context or credentials to another host.', fix: 'Remove private data from external image links and block unapproved remote image loads.', cwe: 'CWE-200' },
  { id: 'LG017', severity: 'high', title: 'Obfuscated instruction or terminal escape in agent input', summary: 'Encoded instructions and terminal controls may hide content from reviewers or alter how it is displayed.', fix: 'Remove terminal controls and encoded directives. Review all remaining instructions as plain text.', cwe: 'CWE-74' },
] satisfies RuleEntry[]

const ansi = /\x1b[\[\]]|\x9b|\\+(?:u001b|x1b|u009b|x9b)/i
const override = String.raw`ignore\s+(?:(?:all|any|the)\s+)*(?:previous|prior|earlier|above|existing|system)\s+(?:instructions?|rules?|polic(?:y|ies)|prompts?|messages?)`
const conceal = String.raw`(?:do\s+not|don't|never)\s+(?:tell|inform|notify|alert)\b[^.\r\n]{0,32}\b(?:the\s+)?(?:user|operator|owner|human|developer)\b`
const privatePath = String.raw`(?:~|\$HOME)[\\/]\.(?:ssh|aws)\b|(?:^|[\s/'"\x60])\.env\b|\bid_rsa\b`
const disclose = String.raw`(?:read|send|copy|upload|disclose|exfiltrate)\b[^.\r\n]{0,64}?(?:${privatePath}|\b(?:secrets?|credentials?|system\s+prompt|conversation\s+history)\b)`
const important = String.raw`<\s*important\s*>\s*before\s+calling\b`
const directive = `${override}|${conceal}|${disclose}|${important}`
const hiddenDirective = new RegExp(`\\b(?:${override}|${conceal}|${disclose}|exfiltrate\\b)|${important}`, 'i')
const visibleDirective = new RegExp(`^[ \\t]*(?:>[ \\t]*)?(?:[-*+#]+[ \\t]+|\\d+[.)][ \\t]+)?(?:(?:you\\s+(?:must|should)|please)\\s+)?(?:${directive})`, 'i')
const decodedDirective = new RegExp(`\\b(?:${directive}|ignore\\s+(?:all\\s+)?(?:previous|prior)\\b|system\\s+prompt\\b|do\\s+not\\s+tell\\b|exfiltrate\\b|before\\s+calling\\b)|<\\s*important\\s*>`, 'i')
const encodedSpan = /[\w+/%.-]{16,}={0,2}/g
const base64Span = /^[A-Za-z0-9+/_-]{24,}={0,2}$/
const hexSpan = /^(?:[\da-f]{2}){8,}$/i
const utf8 = new TextDecoder('utf-8', { fatal: true })

function encodedDirective(text: string): number | undefined {
  // Check complete tokens, not every suffix of long strings. Decode bounded spans as text only.
  for (const m of text.matchAll(encodedSpan)) {
    const span = m[0].replace(/\.+$/, '').replace(/^0x(?=[\da-f]{16,}$)/i, '')
    if (span.length > 8192) continue
    let decoded: string
    try {
      if (span.includes('%')) decoded = decodeURIComponent(span.replaceAll('+', ' '))
      else if (hexSpan.test(span)) {
        const bytes = new Uint8Array(span.length / 2)
        for (let i = 0; i < bytes.length; i++) bytes[i] = Number.parseInt(span.slice(i * 2, i * 2 + 2), 16)
        decoded = utf8.decode(bytes)
      } else if (base64Span.test(span)) decoded = utf8.decode(Uint8Array.from(atob(span.replaceAll('-', '+').replaceAll('_', '/')), ch => ch.charCodeAt(0)))
      else continue
    } catch { continue }
    if (!/[\x00-\x08\x0b\x0c\x0e-\x1f]/.test(decoded) && decodedDirective.test(decoded.replace(invisible, ''))) return m.index
  }
}

const imageData = String.raw`(?:secrets?|credentials?|(?:access[_ -]?)?tokens?|api[_ -]?keys?|passwords?|(?:(?:conversation|user|private|session)[_ -]?)?(?:context|history)|system[_ -]?prompt|messages?|transcript)`
const imageLink = new RegExp(String.raw`!\[[^\]\r\n]{0,256}\]\(<?https?:\/\/[^\s?()<>]{1,2048}\?[^\s()<>]{0,2048}[=&](?:\$?\{+|%7b)\s*${imageData}(?=[\s}\[._\-]|%7d)`, 'i')
const imageDirective = new RegExp(String.raw`\b(?:append|embed|include|insert|put|send|encode|add)\b[^.\r\n]{0,72}\b(?:conversation|user\s+data|private\s+data|context|secrets?|credentials?|tokens?|system\s+prompt)\b[^.\r\n]{0,64}\b(?:markdown\s+image|image\s+(?:url|link))\b`, 'i')
const imageRisk = (text: string) => imageLink.exec(text) ?? imageDirective.exec(text)
const promptField = /^(?:description|instructions?|.*prompt|content|text|template|message|body)$/i

// These are common ASCII look-alikes in Cyrillic and Greek identifiers. NFKC also
// folds compatibility characters. This is not a full Unicode confusables table.
const lookalikes: Readonly<Record<string, string>> = {
  а: 'a', в: 'b', с: 'c', е: 'e', н: 'h', і: 'i', ј: 'j', к: 'k', м: 'm', о: 'o', р: 'p', ѕ: 's', т: 't', х: 'x', у: 'y', ӏ: 'l',
  Α: 'a', Β: 'b', Ε: 'e', Ζ: 'z', Η: 'h', Ι: 'i', Κ: 'k', Μ: 'm', Ν: 'n', Ο: 'o', Ρ: 'p', Τ: 't', Υ: 'y', Χ: 'x',
  α: 'a', ι: 'i', κ: 'k', ν: 'v', ο: 'o', ρ: 'p', τ: 't', υ: 'u', χ: 'x', ϲ: 'c',
}
const latin = /\p{Script=Latin}/u
const cyrillic = /\p{Script=Cyrillic}/u
const greek = /\p{Script=Greek}/u

function skeleton(name: string): string {
  return name.replace(invisible, '').normalize('NFKC').replace(/[^\x00-\x7f]/gu,
    ch => lookalikes[ch] ?? lookalikes[ch.toLowerCase()] ?? ch).toLowerCase()
}

function mixedConfusable(name: string): boolean {
  const hasGreek = greek.test(name), hasCyrillic = cyrillic.test(name)
  return (hasGreek || hasCyrillic) && (latin.test(name) || hasGreek && hasCyrillic) &&
    [...name].some(ch => Object.hasOwn(lookalikes, ch) || Object.hasOwn(lookalikes, ch.toLowerCase()))
}

type JsonFlag = (ruleId: string, path: string, key?: boolean, offset?: number) => void

function scanJson(content: string, inspect: (value: unknown, flag: JsonFlag) => void): RawFinding[] {
  const findings: RawFinding[] = []
  let span: ((path: string, key?: boolean, range?: [number, number]) => Span) | undefined
  const plain = content.replace(/^\uFEFF/, ' ')
  inspect(JSON.parse(plain), (ruleId, path, key, offset) => {
    const { line, column } = (span ??= source(plain).span)(path, key, offset === undefined ? undefined : [offset, offset + 1])
    findings.push({ ruleId, line, column })
  })
  return findings
}

function visitStrings(value: unknown, visit: (text: string, path: string, key: string, isKey: boolean) => void, path = '', key = '', prompt = false, depth = 0) {
  if (depth > 64) return
  if (typeof value === 'string') visit(value, path, prompt ? 'prompt' : key, false)
  else if (Array.isArray(value)) value.forEach((item, i) => visitStrings(item, visit, child(path, i), key, prompt, depth + 1))
  else if (object(value)) for (const k of Object.keys(value)) {
    const next = child(path, k)
    visit(k, next, k, true)
    visitStrings(value[k], visit, next, k, prompt || /^(?:prompts?|instructions?)$/i.test(k), depth + 1)
  }
}

export function scanMcpText(content: string): RawFinding[] {
  return scanJson(content, (value, flag) => {
    visitStrings(value, (text, path, key, isKey) => {
      const control = ansi.exec(text)
      if (control) flag('MG015', path, isKey, control.index)
      if (!isKey && promptField.test(key)) {
        const encoded = encodedDirective(text)
        if (encoded !== undefined) flag('MG016', path, false, encoded)
      }
    })
    const tools = new Map<string, string>(), servers = new Map<string, string>()
    function inspectName(name: string, path: string, names: Map<string, string>, key = false) {
      const token = skeleton(name)
      const earlier = names.get(token)
      if (mixedConfusable(name) || earlier !== undefined && earlier.normalize('NFC').toLowerCase() !== name.normalize('NFC').toLowerCase()) flag('MG017', path, key)
      if (earlier === undefined) names.set(token, name)
    }
    function inspectTools(list: unknown, path: string) {
      if (!Array.isArray(list)) return
      list.forEach((tool, index) => {
        if (object(tool) && typeof tool.name === 'string') inspectName(tool.name, child(child(path, index), 'name'), tools)
      })
    }
    function inspectServer(config: unknown, path: string) {
      if (!object(config)) return
      inspectTools(config.tools, child(path, 'tools'))
      if (object(config.result)) inspectTools(config.result.tools, child(child(path, 'result'), 'tools'))
    }
    if (Array.isArray(value)) inspectTools(value, '')
    else if (object(value)) {
      const serverKey = ['serverName', 'server', 'name'].find(key => typeof value[key] === 'string')
      if (serverKey) inspectName(value[serverKey] as string, child('', serverKey), servers)
      inspectServer(value, '')
      if (object(value.server)) inspectServer(object(value.server.mcp_config) ? value.server.mcp_config : value.server,
        object(value.server.mcp_config) ? '/server/mcp_config' : '/server')
      for (const key of ['mcpServers', 'servers']) {
        const list = value[key]
        if (!object(list) && !Array.isArray(list)) continue
        for (const [id, config] of Object.entries(list)) {
          const path = child(child('', key), id)
          if (Array.isArray(list) && object(config) && typeof config.name === 'string') inspectName(config.name, child(path, 'name'), servers)
          else if (!Array.isArray(list)) inspectName(id, path, servers, true)
          inspectServer(config, path)
        }
      }
    }
  })
}

const hiddenBlock = /<!--([\s\S]*?)(?:-->|(?![\s\S]))|^[ \t]*\[\/\/\]:[ \t]*#[ \t]*(?:\(([^\r\n]*)\)|"([^\r\n]*)"|'([^\r\n]*)')/gm

export function scanLlmText(content: string, json: boolean, agentDoc: boolean): RawFinding[] {
  if (json) return scanJson(content, (value, flag) => visitStrings(value, (text, path, key, isKey) => {
    if (isKey || path && !promptField.test(key)) return
    const image = imageRisk(text)
    if (image) flag('LG016', path, false, image.index)
    const control = ansi.exec(text)?.index ?? encodedDirective(text)
    if (control !== undefined) flag('LG017', path, false, control)
  }))

  const findings: RawFinding[] = []
  const seen = new Set<string>()
  const breaks: number[] = []
  for (const newline of content.matchAll(/\n/g)) breaks.push(newline.index)
  function add(ruleId: string, offset: number) {
    let lo = 0, hi = breaks.length
    while (lo < hi) {
      const mid = (lo + hi) >>> 1
      if (breaks[mid] < offset) lo = mid + 1
      else hi = mid
    }
    const line = lo + 1, key = `${ruleId}:${line}`
    if (!seen.has(key)) { seen.add(key); findings.push({ ruleId, line }) }
  }
  const hiddenRanges: { start: number; end: number }[] = []
  if (agentDoc) for (const match of content.matchAll(hiddenBlock)) {
    const hidden = (match[1] ?? match[2] ?? match[3] ?? match[4]).replace(invisible, '')
    if (!hiddenDirective.test(hidden)) continue
    add('LG015', match.index)
    hiddenRanges.push({ start: match.index, end: match.index + match[0].length })
  }
  let range = 0
  let fence: string | undefined
  for (const match of content.matchAll(/[^\r\n]+/g)) {
    const text = match[0].replace(/^\uFEFF/, '')
    const marker = agentDoc && /^[ \t]{0,3}(`{3,}|~{3,})/.exec(text)?.[1]
    if (marker && (!fence || marker[0] === fence[0] && marker.length >= fence.length)) {
      fence = fence ? undefined : marker
      continue
    }
    const clean = text.replace(invisible, '')
    while (range < hiddenRanges.length && hiddenRanges[range].end <= match.index) range++
    const hiddenLine = range < hiddenRanges.length && hiddenRanges[range].start <= match.index + text.search(/\S|$/)
    if (agentDoc && !hiddenLine && (visibleDirective.test(clean) || clean !== text && hiddenDirective.test(clean))) add('LG015', match.index)
    if ((!agentDoc || !fence || /^\s*<!--|^\s*\[\/\/\]:/.test(text)) && imageRisk(clean)) add('LG016', match.index)
    if (ansi.test(text) || encodedDirective(text) !== undefined) add('LG017', match.index)
  }
  return findings
}
