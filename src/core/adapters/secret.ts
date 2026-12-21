import { sha256Hex } from '../../vendor/planbrake/sha256.ts'
import type { Adapter, RawFinding } from '../types.ts'
import { rulesFor } from './shared.ts'

const rules = rulesFor('SecretGuard', [
  { id: 'SC001', severity: 'critical', title: 'AWS access key pair', summary: 'An AWS access key ID occurs near secret access key material.', fix: 'Deactivate the exposed key, audit its use and switch to short-lived role credentials.', cwe: 'CWE-798' },
  { id: 'SC002', severity: 'critical', title: 'GitHub access token', summary: 'A literal GitHub personal, OAuth or application token can grant repository access.', fix: 'Revoke the token, review its activity and inject a scoped replacement at runtime.', cwe: 'CWE-798' },
  { id: 'SC003', severity: 'critical', title: 'Private cryptographic key', summary: 'The file contains a private key header.', fix: 'Rotate the key pair, revoke trust in the exposed key and store its replacement in a key manager.', cwe: 'CWE-321' },
  { id: 'SC004', severity: 'critical', title: 'Provider API credential', summary: 'A provider-specific API key is embedded in the source.', fix: 'Revoke the key, review usage and supply a restricted replacement from a secret manager.', cwe: 'CWE-798' },
  { id: 'SC005', severity: 'critical', title: 'Password in a connection URL', summary: 'A database or message broker URL includes a literal password.', fix: 'Rotate the password and pass credentials separately using a protected runtime configuration.', cwe: 'CWE-259' },
  { id: 'SC006', severity: 'high', title: 'Hardcoded high-entropy credential', summary: 'A sensitive setting contains a high-entropy literal rather than a secret reference.', fix: 'Rotate the value and load it from a secret manager instead of storing it in source.', cwe: 'CWE-798' },
  { id: 'SC007', severity: 'high', title: 'Hardcoded bearer JWT', summary: 'An authorization header includes a signed bearer token.', fix: 'Invalidate the token and obtain short-lived tokens at runtime.', cwe: 'CWE-798' },
  { id: 'SC008', severity: 'critical', title: 'Service account private key', summary: 'A cloud service account document contains private key material.', fix: 'Disable the key, audit the service account and prefer workload identity over key files.', cwe: 'CWE-321' },
  { id: 'SC009', severity: 'high', title: 'Webhook signing secret', summary: 'A literal signing secret can be used to forge webhook deliveries.', fix: 'Rotate the signing secret at the provider and load it from protected runtime configuration.', cwe: 'CWE-798' },
  { id: 'SC010', severity: 'medium', title: 'Credential in client configuration', summary: 'A client configuration file embeds a password or authentication token.', fix: 'Revoke the credential and use a credential helper or a runtime secret reference.', cwe: 'CWE-522' },
])

const clientConfig = /(?:^|[\\/])\.(?:npmrc|pypirc|netrc)$/i
// No extension allowlist: a credential in a log or an extensionless script matters too.
const signal = /AKIA|ASIA|gh[puos]_|github_pat_|sk[-_]|rk_live_|polar_oat_|xox[bpas]-|AIza|whsec_|-----BEGIN |(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?|amqps?):\/\/|key\b|password\b|token\b|secret\b|service_account|bearer|eyJ/i
export function secretCandidate(file: string, content: string): boolean {
  return clientConfig.test(file) || /(?:^|[\\/])\.env(?:\.|$)/i.test(file) || signal.test(content)
}

const sample = /(?:^|[\\/._-])(?:__)?(?:examples?|samples?|templates?|dummy|demos?|tests?|fixtures?|placeholder|mock|fake)(?:__)?(?:[\\/._-]|$)/i
const reference = /^(?:\$(?:[({]|\w+$)|%\w+%|<|\{\{|\[REDACTED\]|\*+$|(?:(?:process|import\.meta|bun|deno)\.env|os\.(?:environ|getenv)|getenv|env|secrets?|vault|config|settings)(?:[.:[(/]|$))|\$\{|\{\{/i
const placeholder = /^(?:pass(?:word)?|p[a@]ssw0rd|secret|token|admin|user|root|none|null|undefined|x+|\.+|123456(?:78)?)$|^(?:your[-_]|replace[-_]?me|change[-_]?me|insert[-_]|not[-_]?a[-_]?real|redacted|example|sample|template|dummy|test|demo|placeholder|mock|fake)/i
const assignment = /\b((?:[\w-]{0,64}[_-])?(?:api[_-]?key|secret[_-]?key|auth[_-]?token|client[_-]?secret|password|(?:aws[_-]?)?secret[_-]?access[_-]?key|private[_-]?key))['"`]?\s*(?::=?|=>?)\s*(?:"((?:[^"\\\r\n]|\\.)+)"|'([^'\r\n]+)'|`([^`\r\n]+)`|([^\s"'`,;\]}]+))/gi
// The short sk- prefix also occurs at the end of words like task- and mask-.
const provider = /(?:gh[puos]_|github_pat_|(?<![a-zA-Z0-9])sk-(?:(?:proj|ant)-)?|sk_live_|rk_live_|polar_oat_|xox[bpas]-|AIza|whsec_)[\w-]{12,}/
const providers = new RegExp(provider.source, 'g')
const connection = /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?|amqps?):\/\/[^\s:/@'"`]+:([^\s/'"`?#]+)@(?=[\w[.-])/gi
const privateHeader = /-----BEGIN ((?:(?:RSA|EC|OPENSSH|ED25519|PGP|DSA|ENCRYPTED) )?PRIVATE KEY(?: BLOCK)?)-----/g
const jwt = /(?:\bbearer\s+)?(eyJ[\w-]+\.eyJ[\w-]+\.[\w-]+)/gi

function highEntropy(value: string): boolean {
  if (value.length < 16 || value.length > 512 || !/[a-z]/i.test(value) || !/[\d+/=_!@#$%^&*-]/.test(value)) return false
  if (/\s|:\/\/|[()[\]]|\.\.\.|example|placeholder|dummy|test|changeme|replace_me|redacted/i.test(value) || sample.test(value)) return false
  const frequencies = new Map<string, number>()
  for (const c of value) frequencies.set(c, (frequencies.get(c) ?? 0) + 1)
  let entropy = 0
  for (const n of frequencies.values()) {
    const p = n / value.length
    entropy -= p * Math.log2(p)
  }
  return entropy >= 3.5
}

// An absent ruleId means mask this span even though it is insufficient evidence
// for a diagnostic (e.g. a detached key ID or a JWT without its Bearer prefix).
interface Match { start: number; end: number; ruleId?: string; value: string }

// Associate type and private_key only within the same JSON object, in either
// order. Keep offsets in the original input, but hash decoded key material.
function serviceAccounts(text: string, matches: Match[]) {
  const objects: { account?: boolean; key?: Match }[] = []
  const tokens = /"(type|private_key)"\s*:\s*"((?:[^"\\]|\\.)*)"|"(?:[^"\\]|\\.)*"|[{}]/g
  for (const token of text.matchAll(tokens)) {
    if (token[0] === '{') { objects.push({}); continue }
    const current = objects.at(-1)
    if (!current) continue
    if (token[0] === '}') {
      if (current.account && current.key) matches.push(current.key)
      objects.pop()
    } else if (token[1] === 'type') current.account = token[2] === 'service_account'
    else if (token[1] === 'private_key' && token[2] && !reference.test(token[2]) && !placeholder.test(token[2])) {
      const end = token.index + token[0].length - 1
      let value = token[2]
      try { value = JSON.parse(`"${value}"`) } catch { /* keep malformed literal masked */ }
      current.key = { start: end - token[2].length, end, value, ruleId: 'SC008' }
    }
  }
}

function collect(text: string, file: string): Match[] {
  const matches: Match[] = []
  if (!signal.test(text)) return matches
  function add(start: number, value: string, ruleId?: string) {
    matches.push({ start, end: start + value.length, value, ruleId })
  }
  if (text.includes('service_account') && text.includes('private_key')) serviceAccounts(text, matches)
  if (text.includes('-----BEGIN ')) {
    let end = 0
    for (const m of text.matchAll(privateHeader)) {
      if (m.index < end) continue
      const footer = `-----END ${m[1]}-----`
      const close = text.indexOf(footer, m.index + m[0].length)
      end = close < 0 ? text.length : close + footer.length
      add(m.index, text.slice(m.index, end), 'SC003')
    }
  }
  for (const m of text.matchAll(providers)) {
    const value = m[0]
    add(m.index, value, value.startsWith('gh') || value.startsWith('github_pat_') ? 'SC002' : value.startsWith('whsec_') ? 'SC009' : 'SC004')
  }
  for (const m of text.matchAll(connection)) {
    const password = m[1]
    let value = password
    try { value = decodeURIComponent(password) } catch { /* non-encoded password */ }
    if (!reference.test(value)) {
      const end = m.index + m[0].length - 1
      matches.push({ start: end - password.length, end, value, ruleId: placeholder.test(value) ? undefined : 'SC005' })
    }
  }
  if (text.includes('eyJ')) {
    for (const m of text.matchAll(jwt)) add(m.index + m[0].length - m[1].length, m[1], m[0] === m[1] ? undefined : 'SC007')
  }
  const client = clientConfig.test(file)
  const example = sample.test(file)
  const aws: Match[] = []
  for (const m of text.matchAll(assignment)) {
    const key = m[1], value = m[2] ?? m[3] ?? m[4] ?? m[5]
    if (reference.test(value)) continue
    const start = m.index + m[0].length - value.length - (m[5] ? 0 : 1)
    let id: string | undefined
    if (/secret[_-]?access[_-]?key$/i.test(key)) {
      if (!placeholder.test(value) && /^[\w+/=-]{16,}$/.test(value)) aws.push({ start, end: start + value.length, value })
    } else if (client && /^(?:_authToken|password)$/i.test(key)) {
      if (!placeholder.test(value)) id = 'SC010'
    } else if (!example && !sample.test(key) && !placeholder.test(value) && !/private[_-]?key$/i.test(key) &&
        !provider.test(value) && highEntropy(value)) id = 'SC006'
    if (id || value.length >= 8 || client) add(start, value, id)
  }
  if (client || !file) {
    for (const m of text.matchAll(/(?:^[ \t]*|\blogin[ \t]+\S+[ \t]+)password[ \t]+(?:"([^"\r\n]+)"|'([^'\r\n]+)'|([^\s=:"']+))[ \t]*(?=$|#|\b(?:account|machine|login)\b)/gim)) {
      const value = m[1] ?? m[2] ?? m[3]
      if (reference.test(value)) continue
      add(m.index + m[0].trimEnd().length - value.length - (m[3] ? 0 : 1), value, client && !placeholder.test(value) ? 'SC010' : undefined)
    }
  }
  let key = 0
  for (const m of text.matchAll(/\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g)) {
    while (key < aws.length && aws[key].end < m.index - 512) key++
    const secret = aws[key]
    const paired = secret && secret.start <= m.index + 512
    add(m.index, m[0], paired ? 'SC001' : undefined)
    if (paired) key++
  }
  return matches.sort((a, b) => a.start - b.start || b.end - a.end)
}

export const secretGuard: Adapter = {
  rules,
  scan({ content, file }) {
    const findings: RawFinding[] = []
    let end = 0, line = 1, lineStart = 0, newline = content.indexOf('\n')
    for (const match of collect(content, file)) {
      if (!match.ruleId || match.start < end) continue
      while (newline >= 0 && newline < match.start) {
        line++
        lineStart = newline + 1
        newline = content.indexOf('\n', lineStart)
      }
      findings.push({ ruleId: match.ruleId, line, column: match.start - lineStart + 1, secretFingerprint: sha256Hex(match.value) })
      end = match.end
    }
    return findings
  },
}

const mask = '[REDACTED]'

/** Mask before escaping or splitting into lines so multiline keys are covered. */
export function redactSecrets(text: string, file = ''): string {
  let result = '', end = 0
  for (const match of collect(text, file)) {
    if (match.start >= end) result += text.slice(end, match.start) + mask
    end = Math.max(end, match.end)
  }
  return end ? result + text.slice(end) : text
}

/** Identifying fields can themselves contain credentials. Never use the
 * redacted display string as an imported finding's deduplication key. */
export function evidenceLabel(value: string): string {
  if (value.length > 2048 || /[\x00-\x1f\x7f]|\bbearer\s|(?:password|secret|token|api[-_]?key)\s*[:=]|:\/\/[^/\s]+@/i.test(value)) return mask
  return redactSecrets(value)
}

/** Redact values copied out of their original context, including bare passwords
 * interpolated into another engine's diagnostic or repeated in a waiver. */
export function secretRedactor(content: string, file = ''): (text: string) => string {
  const values = new Set<string>()
  for (const { start, end, value } of collect(content, file)) {
    values.add(content.slice(start, end))
    values.add(value)
    if (value.includes('-----BEGIN ')) {
      for (const line of value.split(/\r?\n|(?:\\+r)?\\+n/)) {
        const body = line.trim()
        if (body && !body.startsWith('-----')) values.add(body)
      }
    }
  }
  const ordered = [...values].sort((a, b) => b.length - a.length)
  return text => {
    for (const value of ordered) if (text.includes(value)) text = text.replaceAll(value, mask)
    return text
  }
}
