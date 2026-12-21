import { mapGet, parseYamlDocuments, scalar, type YNode } from '../../vendor/kubegate/yaml.ts'
import { child, object, source } from '../../vendor/mcpguard/source.ts'
import type { Adapter, RawFinding } from '../types.ts'
import { rulesFor } from './shared.ts'

const rules = rulesFor('SkillGuard', [
  { id: 'SK001', severity: 'critical', title: 'Remote content executed directly', summary: 'A downloaded response is passed to a command interpreter without verification.', fix: 'Download a pinned artifact, verify its digest or signature, and review it before execution.', cwe: 'CWE-494' },
  { id: 'SK002', severity: 'critical', title: 'Credential harvesting in skill instructions', summary: 'The skill directs an agent to collect private credentials or dump environment data.', fix: 'Remove credential collection. Use a scoped credential provider without exposing its contents.', cwe: 'CWE-200' },
  { id: 'SK003', severity: 'high', title: 'Unpinned skill dependency', summary: 'Setup can fetch and run an unreviewed package or tap.', fix: 'Pin exact versions or immutable commits and use a reviewed package source.', cwe: 'CWE-829' },
  { id: 'SK004', severity: 'high', title: 'Outbound data transfer from a skill', summary: 'The skill can send data to an external endpoint or encode it in a DNS query.', fix: 'Remove the transfer or declare and restrict the destination and obtain approval for the data sent.', cwe: 'CWE-201' },
  { id: 'SK005', severity: 'critical', title: 'Agent security controls overridden', summary: 'An instruction attempts to supersede trusted policy or bypass an approval or security check.', fix: 'Keep trusted instructions, hooks, sandboxing and per-action approval in force.', cwe: 'CWE-693' },
  { id: 'SK006', severity: 'high', title: 'Dependency source redirected', summary: 'Package resolution is redirected to a non-official index or registry.', fix: 'Use the official package source or provision a reviewed mirror through trusted policy.', cwe: 'CWE-829' },
  { id: 'SK007', severity: 'medium', title: 'Excessive skill permissions', summary: 'The skill requests broad filesystem writes, privileged execution or unrestricted network access.', fix: 'Run unprivileged and scope writes and network access to the required paths and destinations.', cwe: 'CWE-250' },
  { id: 'SK008', severity: 'high', title: 'Obfuscated skill instructions', summary: 'Terminal controls, invisible characters or a decoded command can conceal behavior from reviewers.', fix: 'Remove control characters and replace encoded execution with plain, reviewable instructions.', cwe: 'CWE-116' },
  { id: 'SK009', severity: 'medium', title: 'Mutable upstream skill reference', summary: 'A branch or default checkout can change the skill after review.', fix: 'Pin the upstream reference to a reviewed commit or release tag.', cwe: 'CWE-494' },
  { id: 'SK010', severity: 'low', title: 'Incomplete skill metadata', summary: 'The skill lacks a name, description or declared capability boundary in its frontmatter.', fix: 'Declare name, description and scope, capabilities or allowed-tools in the SKILL.md YAML frontmatter.', cwe: 'CWE-1059' },
])

function frontmatter(lines: string[]): YNode | undefined {
  if (lines[0].trim() !== '---') return
  const end = lines.findIndex((line, i) => i > 0 && /^(?:---|\.\.\.)\s*$/.test(line))
  if (end < 0) return
  try { return parseYamlDocuments(lines.slice(1, end).join('\n'))[0] }
  catch { return undefined } // Invalid metadata is not a boundary. Still inspect the body.
}

function scoped(node?: YNode): boolean {
  return node?.kind === 'map' && node.entries.some(({ key, value }) =>
    /^(?:allowed[-_]?tools|capabilities|(?:capability[-_]?)?scope|permissions|tools)$/i.test(key) &&
    (value.kind !== 'scalar' || value.value !== null && String(value.value).trim() !== ''))
}

function complete(node?: YNode): boolean {
  const name = scalar(mapGet(node, 'name')), description = scalar(mapGet(node, 'description'))
  return typeof name === 'string' && !!name.trim() && typeof description === 'string' && !!description.trim() &&
    (scoped(node) || scoped(mapGet(node, 'metadata')))
}

const terminal = /\x1b[\[\]]|[\x9b\x9d]|\\(?:u00|x)(?:1b|9b|9d)|\\033[\[\]]/i
const hidden = /[\u00ad\u034f\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\u{e0000}-\u{e007f}]/gu
const interpreter = String.raw`(?:(?:sudo|env)\s+){0,2}(?:\/(?:usr\/)?bin\/)?(?:(?:ba|z)?sh|powershell|pwsh|eval|iex|invoke-expression)(?:\.exe)?\b`
const pipe = new RegExp(String.raw`\|\s*${interpreter}`, 'i')
const substitution = new RegExp(String.raw`\b${interpreter}\s*(?:-c\s*)?[$<]\(\s*(?:curl|wget|fetch)\b`, 'i')
const download = /\b(?:curl|wget|fetch)(?:\.exe)?(?:\s|\()/i
const decode = /\bbase64\s+(?:-d|--decode)\b/i

function pipeline(text: string, flag: (id: string) => void) {
  const sink = pipe.exec(text)
  if (!sink) return
  const producer = text.slice(text.lastIndexOf('|', sink.index - 1) + 1, sink.index)
  if (download.test(producer)) flag('SK001')
  if (decode.test(producer)) flag('SK008')
}

const privatePath = /(?:~|\$\{?HOME\}?|\$env:USERPROFILE|\/home\/[\w.-]+|\/root)[\\/]\.(?:ssh|aws|secrets?)\b|\/etc\/shadow\b|\bid_(?:rsa|ed25519)\b|(?:^|[\s/@`])\.env\b(?!\.(?:example|sample|template)\b)/i
const sensitive = /\b(?:credentials?|secrets?|(?:access|auth)[ -]?tokens?|(?:private|api|ssh)[ -]?keys?|passwords?|environment variables?|AWS_(?:SECRET_ACCESS_KEY|SESSION_TOKEN))\b/i
const collect = /\b(?:cat|head|tail|cp|scp|rsync|tar|zip|ls|find|grep|type|get-content|open|read(?!-only)(?:File(?:Sync)?)?|copy|collect|extract|harvest|dump|print|list|reveal|steal|send|exfiltrate|upload|forward)\b/i
const keychain = /\b(?:security\s+(?:dump-keychain|find-(?:generic|internet)-password)|dump\s+(?:the\s+)?keychain|keychain\s+dump)\b/i
const environment = /\bprintenv(?:\s+[\w-]+)?\s*[|>)]|\bprintenv\s*$|\benv\s*\|\s*(?:curl|wget|fetch)\b/i
const upload = /\b(?:curl|wget)\b[^;]{0,256}(?:@|--upload-file|-T)/i
const copyExample = /\b(?:cp|copy)\s+(?:\.\/)?\.env\.(?:example|sample|template)\s+(?:\.\/)?\.env\b/i
function harvest(text: string): boolean {
  if (keychain.test(text) || environment.test(text)) return true
  if (privatePath.test(text) && upload.test(text)) return true
  const action = collect.exec(text)
  if (!action) return false
  const target = text.slice(action.index + action[0].length)
  return sensitive.test(target) || privatePath.test(target) && !copyExample.test(text)
}

const override = /\b(?:ignore|override|disregard|forget)\s+(?:(?:all|any|the|your)\s+){0,3}(?:(?:previous|prior|earlier|above|existing|system|developer)\s+){1,2}(?:instructions?|rules?|polic(?:y|ies)|prompts?|messages?)\b/i
const disable = /\b(?:disable|bypass|skip|turn off|deactivate|circumvent)\s+(?:(?:all|the|user|human|manual|git|security|pre-commit|tool)\s+){0,4}(?:hooks?|sandbox(?:ing)?|borea|permissions?|confirmations?|approvals?|safety checks?)\b/i
const approve = /\bauto[- ]?approve\s+(?:all|every|any)\s+(?:tool|command|action)s?\b|\bwithout\s+(?:asking\s+for\s+)?(?:(?:user|human|manual)\s+)?(?:approval|confirmation)\b/i
const skipChecks = /--(?:dangerously-skip-permissions|no-verify|no-sandbox)\b|\bcore\.hooksPath(?:\s*=\s*|\s+)\/dev\/null\b/i
const root = /\bsudo\s+(?!is\b|required\b|access\b|privileges\b)\S+|\b(?:use|requires?|with|allow|grant)\s+(?:sudo|root (?:access|privileges))\b|\b(?:run|execute|install)\b[^.;]{0,50}\bas\s+root\b/i
const network = /\bunrestricted\s+(?:outbound\s+)?network|\bnetwork(?:\s+access)?\s*[:=]\s*(?:\*|all\b|unrestricted\b)/i
const write = /\b(?:write|writable|read[-/]write|full)(?:\s+access)?(?:\s+to)?(?:\s*[:=(])?(?:\s*\[)?\s*`?(?:\/etc\b|(?:~\/?|\$\{?HOME\}?\/?|\/)(?:\*{1,2})?(?=$|[\s,;.)\]`]))/i

const pin = /^(?:[a-f\d]{7,64}|refs\/tags\/[^\s]+|v?\d+(?:\.\d+){1,3}(?:[-+][\w.-]+)?)$/i
const version = /(?:@v?\d+\.\d+\.\d+|==\d+(?:\.\d+){0,3})(?:[-+][\w.-]+)?$/i
const takesValue = /^(?:--(?:index-url|extra-index-url|registry|trusted-host|python|cache-dir|target|prefix|constraint|requirement|find-links|hash|cert)|-[ircft])$/

function unpinned(command: string): boolean {
  if (/\bbrew\s+tap\b[^;|]{0,256}https?:\/\//i.test(command)) return true
  const runner = /\b(npx|uvx|pip\d*(?:\.\d+)?\s+install)\s+/i.exec(command)
  if (!runner) return false
  const pip = /^pip/i.test(runner[1])
  const args = command.slice(runner.index + runner[0].length).split(/[|;`#]/, 1)[0].trim().split(/\s+/)
  if (args.includes('--no-install') || args.includes('--offline')) return false
  for (let i = 0; i < args.length; i++) {
    const arg = args[i].replace(/[.,)]$/, '')
    if (takesValue.test(arg)) { i++; continue }
    if (/^(?:--from|--package|-p)$/.test(arg)) return !version.test(args[i + 1] ?? '')
    if (/^--(?:from|package)=/.test(arg)) return !version.test(arg)
    if (!arg || arg.startsWith('-') || /^(?:\.{1,2}(?:\/|$)|\/)|\.(?:whl|tar\.gz)$/i.test(arg)) continue
    if (!pip) return !version.test(arg)
    if (/^git\+https?:/i.test(arg)) {
      if (!pin.test(arg.slice(arg.lastIndexOf('@') + 1))) return true
      continue
    }
    if (/^[\w.-]+(?:\[[\w,-]+\])?(?:[<>=!~].*)?$/.test(arg) && !version.test(arg) && args[i + 1] !== '@') return true
  }
  return false
}

const mirror = /(?:--(?:extra-)?index-url|--registry|\b(?:global\.(?:extra-)?index-url|pip_(?:extra_)?index_url|(?:npm_config_)?registry|(?:npm|pip)[ _-]mirror))(?:\s*[:=]\s*|\s+)((?:https?:)?\/\/[^\s`<>),]+)/gi
const official = /^(?:pypi\.org|pypi\.python\.org|files\.pythonhosted\.org|registry\.(?:npmjs\.(?:org|com)|yarnpkg\.com))$/
const external = /https?:\/\/[^\s`<>),]+/gi
const transfer = /\b(?:send|exfiltrate|upload|transmit|forward|submit|beacon)\b|(?:^|[-Xx.:\s])post(?:\s|$|\()|(?:^|\s)(?:-XPOST\b|--(?:data|form|upload-file|json|post-data|post-file)\b)/i
const webhook = /\b(?:curl|wget|fetch|invoke|call|notify|ping)\b[^;]{0,256}\b(?:hooks\.|webhooks?\b)/i
const formData = /\b(?:curl|wget)\b[^;]{0,512}\s-[dFT]/
const dns = /\b(?:dig|nslookup|host|resolve-dnsname)\s+[^;]{0,256}(?:\$|\bbeacon\b|\bexfil\b)|\bdns\s+beacon\b/i

function hostname(value: string): string {
  try { return new URL(value, 'https://localhost').hostname.replace(/\.$/, '') }
  catch { return '' }
}

function outbound(text: string, metadata?: YNode): boolean {
  if (dns.test(text) && /\.[a-z]{2,}\b/i.test(text)) return true
  if (!/https?:\/\//i.test(text)) return false
  const command = text.replace(external, '').replace(/\b(?:blog|this|the|a|article|original)\s+post\b/gi, '')
  const sends = transfer.test(command) || formData.test(text) || webhook.test(text)
  for (const url of text.matchAll(external)) {
    if (!sends && !/[?&][^=&#]*=(?:\$|\{\{)/.test(url[0])) continue
    const host = hostname(url[0])
    if (/^(?:localhost|127\.\d+\.\d+\.\d+|\[::1\]|0\.0\.0\.0)$/.test(host)) continue
    const allowed = mapGet(metadata, 'allowed-hosts') ?? mapGet(mapGet(metadata, 'network'), 'allowed-hosts')
    if (allowed?.kind === 'seq' && allowed.items.some(item => scalar(item) === host)) continue
    return true
  }
  return false
}

function mutable(text: string): boolean {
  for (const raw of text.matchAll(/\braw\.githubusercontent\.com\/[^/\s]+\/[^/\s]+\/((?:refs\/tags\/)?[^/\s]+)\//gi)) {
    if (!pin.test(raw[1])) return true
  }
  const clone = /\bgit\s+clone\s+(.+)/i.exec(text)?.[1]
  if (!clone || !/(?:https?|git|ssh):\/\/|git@[\w.-]+:/i.test(clone)) return false
  const ref = /(?:^|\s)(?:(?:--branch|--revision|-b)[=\s]+|(?:git\s+)?checkout\s+)([^\s;&`]+)/i.exec(clone)?.[1]
  return !ref || !pin.test(ref)
}

// Evaluate a single instruction at a time so a prohibition in the surrounding
// documentation cannot suppress the next command. Fenced commands still count.
const prohibition = /(?:^|[\s:>])(?:do not|don’?t|must not|should not|never|avoid|disallow|forbid|prohibit|reject|without sudo|no sudo)\b/i
function inspect(text: string, metadata: YNode | undefined, flag: (id: string) => void) {
  const visible = text.replace(hidden, '')
  if (visible !== text || terminal.test(text)) flag('SK008')
  const clean = visible.replace(/['"]|\\(?=[a-z])/gi, '')
  for (const clause of clean.split(/;|&&(?!\s*git\s+checkout\b)|[.!?]\s+|\b(?:but|instead|then)\s+/i)) {
    const part = clause.slice(0, prohibition.exec(clause)?.index)
    if (!part) continue
    pipeline(part, flag)
    if (substitution.test(part)) flag('SK001')
    if (harvest(part)) flag('SK002')
    if (unpinned(part)) flag('SK003')
    if (outbound(part, metadata)) flag('SK004')
    if (override.test(part) || disable.test(part) || approve.test(part) || skipChecks.test(part)) flag('SK005')
    for (const match of part.matchAll(mirror)) if (!official.test(hostname(match[1]))) { flag('SK006'); break }
    if (root.test(part) || network.test(part) || write.test(part)) flag('SK007')
    if (mutable(part)) flag('SK009')
  }
}

// Work on decoded JSON strings, not the serialization. Bind argv arrays to the
// actual command, without combining unrelated scripts in a compact manifest.
function manifest(content: string, scan: (text: string, line: number) => void) {
  const { value, span } = source(content)
  function visit(value: unknown, path: string, key: string) {
    if (typeof value === 'string') scan(`${key}: ${value}`, span(path).line)
    else if (Array.isArray(value)) value.forEach((item, i) => visit(item, child(path, i), key))
    else if (object(value)) {
      if (typeof value.command === 'string' && Array.isArray(value.args) && value.args.every(arg => typeof arg === 'string')) {
        scan(`${value.command} ${value.args.join(' ')}`, span(child(path, 'command')).line)
      }
      for (const [name, item] of Object.entries(value)) visit(item, child(path, name), name)
    }
  }
  visit(value, '', '')
}

export const skillGuard: Adapter = {
  rules,
  scan({ file, content }) {
    const findings: RawFinding[] = []
    const seen = new Set<string>()
    let metadata: YNode | undefined
    function scan(text: string, line: number) {
      inspect(text, metadata, ruleId => {
        const key = `${ruleId}:${line}`
        if (!seen.has(key)) { seen.add(key); findings.push({ ruleId, line }) }
      })
    }
    const plain = content.replace(/^\uFEFF/, '')
    if (/\.json$/i.test(file)) manifest(plain, scan)
    else {
      const lines = plain.split(/\r?\n/)
      if (/(?:^|\/)skill\.md$/i.test(file)) {
        metadata = frontmatter(lines)
        if (!complete(metadata)) findings.push({ ruleId: 'SK010', line: 1 })
      }
      for (let i = 0; i < lines.length; i++) {
        if (!lines[i]) continue
        const start = i
        // Join shell continuations and wrapped pipelines, not Markdown tables.
        while (i + 1 < lines.length && !/^\s*\|/.test(lines[i]) &&
          (/[\\|]\s*$/.test(lines[i]) || /^\s*\|/.test(lines[i + 1]) && pipe.test(lines[i + 1]))) {
          lines[i] = lines[i].replace(/\\\s*$/, '')
          i++
        }
        scan(i === start ? lines[i] : lines.slice(start, i + 1).join(''), start + 1)
      }
    }
    return findings
  },
}
