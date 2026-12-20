import { closeSync, constants, fstatSync, lstatSync, openSync, readFileSync } from 'node:fs'
import { dirname, extname, resolve } from 'node:path'
import { parseEngineList } from './core/engines.ts'
import { severities, type ScanOptions, type Severity, type Threshold } from './core/types.ts'

export interface RepositoryPolicy {
  file?: string
  failOn?: Threshold
  only?: ScanOptions['only']
  exclude?: ScanOptions['exclude']
  disableRules?: ScanOptions['disableRules']
  ignorePaths?: readonly string[]
  severityOverrides?: ScanOptions['severityOverrides']
  baselinePath?: string
  maxWaiverDays?: number
  requireMcpLock?: boolean
}

const names = ['.borea.toml', '.borea.json']
const keys = ['fail_on', 'only', 'exclude_engines', 'disable_rules', 'ignore_paths', 'severity_overrides', 'baseline', 'max_waiver_days', 'require_mcp_lock']
const severityNames: readonly string[] = severities
const invalid = () => new Error('Invalid Borea config.')

function record(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function text(value: unknown): value is string {
  return typeof value === 'string' && value.length > 0 && !/[\x00-\x1f\x7f]/.test(value)
}

function array(value: unknown): string[] {
  if (!Array.isArray(value) || !value.every(text)) throw invalid()
  return value
}

function engines(value: unknown) {
  const names = array(value)
  if (names.some(name => name.includes(','))) throw invalid()
  return names.length ? parseEngineList(names.join(',')) : []
}

function policy(data: unknown, file: string): RepositoryPolicy {
  if (!record(data) || Object.keys(data).some(key => !keys.includes(key))) throw invalid()
  const result: RepositoryPolicy = { file }
  for (const [key, value] of Object.entries(data)) {
    switch (key) {
      case 'fail_on':
        if (value !== 'none' && (typeof value !== 'string' || !severityNames.includes(value))) throw invalid()
        result.failOn = value as Threshold
        break
      case 'only': result.only = engines(value); break
      case 'exclude_engines': result.exclude = engines(value); break
      case 'disable_rules': result.disableRules = array(value); break
      case 'ignore_paths': result.ignorePaths = array(value); break
      case 'severity_overrides': {
        if (!record(value)) throw invalid()
        const overrides: Record<string, Severity> = Object.create(null)
        for (const [rule, severity] of Object.entries(value)) {
          if (!text(rule) || typeof severity !== 'string' || !severityNames.includes(severity)) throw invalid()
          overrides[rule] = severity as Severity
        }
        result.severityOverrides = overrides
        break
      }
      case 'baseline':
        if (!text(value)) throw invalid()
        result.baselinePath = resolve(dirname(file), value)
        break
      case 'max_waiver_days':
        if (typeof value !== 'number' || !Number.isInteger(value) || value < 1 || value > 365) throw invalid()
        result.maxWaiverDays = value
        break
      case 'require_mcp_lock':
        if (typeof value !== 'boolean') throw invalid()
        result.requireMcpLock = value
        break
    }
  }
  return result
}

// Parse just the TOML constructs this policy uses: strings, string arrays, and
// a severity table. Never put input or JSON parse diagnostics in errors.
function toml(source: string): Record<string, unknown> {
  const doc: Record<string, unknown> = Object.create(null)
  let section = doc
  let pos = 0

  function skip(lines = false) {
    while (pos < source.length) {
      if (source[pos] === ' ' || source[pos] === '\t' || source[pos] === '\r' || (lines && source[pos] === '\n')) pos++
      else if (source[pos] === '#') {
        const newline = source.indexOf('\n', pos)
        pos = newline < 0 ? source.length : newline
      } else break
    }
  }

  function take(char: string) {
    if (source[pos] !== char) throw invalid()
    pos++
  }

  function quoted(): string {
    const quote = source[pos++]
    let result = ''
    while (pos < source.length) {
      const char = source[pos++]
      if (char === quote) return result
      if (char < ' ' && char !== '\t') throw invalid()
      if (char !== '\\' || quote === "'") { result += char; continue }
      const escape = source[pos++]
      switch (escape) {
        case '"': case '\\': result += escape; break
        case 'b': result += '\b'; break
        case 't': result += '\t'; break
        case 'n': result += '\n'; break
        case 'f': result += '\f'; break
        case 'r': result += '\r'; break
        case 'u': case 'U': {
          const digits = escape === 'u' ? 4 : 8
          const hex = source.slice(pos, pos + digits)
          if (hex.length !== digits || !/^[\da-f]+$/i.test(hex)) throw invalid()
          const point = Number.parseInt(hex, 16)
          if (point > 0x10ffff || (point >= 0xd800 && point <= 0xdfff)) throw invalid()
          result += String.fromCodePoint(point)
          pos += digits
          break
        }
        default: throw invalid()
      }
    }
    throw invalid()
  }

  const bareKey = /[A-Za-z0-9_-]+/y
  function key() {
    if (source[pos] === '"' || source[pos] === "'") return quoted()
    bareKey.lastIndex = pos
    const name = bareKey.exec(source)?.[0]
    if (!name) throw invalid()
    pos += name.length
    return name
  }

  function value() {
    if (source[pos] === '"' || source[pos] === "'") return quoted()
    if (source[pos] === '[') {
      const values: string[] = []
      pos++
      skip(true)
      while (source[pos] !== ']') {
        if (source[pos] !== '"' && source[pos] !== "'") throw invalid()
        values.push(quoted())
        skip(true)
        if (source[pos] === ']') break
        take(',')
        skip(true)
      }
      pos++
      return values
    }
    if (source[pos] === '{') {
      const table: Record<string, string> = Object.create(null)
      pos++
      skip()
      if (source[pos] !== '}') {
        while (true) {
          const name = key()
          skip()
          take('=')
          skip()
          if (Object.hasOwn(table, name) || (source[pos] !== '"' && source[pos] !== "'")) throw invalid()
          table[name] = quoted()
          skip()
          if (source[pos] === '}') break
          take(',')
          skip()
        }
      }
      pos++
      return table
    }
    if (source.startsWith('true', pos) && (pos + 4 === source.length || /[\s#,\r\n}]/.test(source[pos + 4]))) {
      pos += 4
      return true
    }
    if (source.startsWith('false', pos) && (pos + 5 === source.length || /[\s#,\r\n}]/.test(source[pos + 5]))) {
      pos += 5
      return false
    }
    const intMatch = /^\d+(?=$|[\s#,\r\n}])/.exec(source.slice(pos))
    if (intMatch) {
      pos += intMatch[0].length
      const n = Number(intMatch[0])
      if (!Number.isSafeInteger(n)) throw invalid()
      return n
    }
    throw invalid()
  }

  skip(true)
  while (pos < source.length) {
    if (source[pos] === '[') {
      pos++
      skip()
      const name = key()
      if (name !== 'severity_overrides' || Object.hasOwn(doc, name)) throw invalid()
      skip()
      take(']')
      section = Object.create(null)
      doc[name] = section
    } else {
      const name = key()
      if (Object.hasOwn(section, name)) throw invalid()
      skip()
      take('=')
      skip()
      section[name] = value()
    }
    skip()
    if (pos < source.length && source[pos] !== '\n') throw invalid()
    skip(true)
  }
  return doc
}

export function parsePolicyToml(source: string, file: string): RepositoryPolicy {
  if (/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\uD800-\uDFFF]|\r(?!\n)/u.test(source)) throw invalid()
  try { return policy(toml(source.replace(/^\uFEFF/, '')), file) }
  catch { throw invalid() }
}

export function loadConfig(root: string, configPath?: string): RepositoryPolicy {
  let file: string | undefined
  let source: string
  try {
    for (const name of configPath === undefined ? names : [configPath]) {
      const candidate = resolve(root, name)
      const stat = lstatSync(candidate, { throwIfNoEntry: false })
      if (!stat && configPath === undefined) continue
      if (!stat?.isFile()) throw new Error()
      file = candidate
      break
    }
    if (!file) return {}
    const fd = openSync(file, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | constants.O_NONBLOCK)
    try {
      if (!fstatSync(fd).isFile()) throw new Error()
      source = readFileSync(fd, 'utf8')
    } finally { closeSync(fd) }
  } catch {
    throw new Error('Cannot read Borea config; expected a regular file.')
  }
  const extension = extname(file).toLowerCase()
  if (extension === '.toml') return parsePolicyToml(source, file)
  if (extension === '.json') {
    try { return policy(JSON.parse(source.replace(/^\uFEFF/, '')), file) }
    catch { throw invalid() }
  }
  throw invalid()
}

export function ignoreMatcher(patterns: readonly string[] = []): (file: string) => boolean {
  const matchers = patterns.map(pattern => {
    const slash = pattern.replace(/\\/g, '/')
    const normalized = slash.replace(/^(?:\.\/)+/, '').replace(/\/+$/, '')
    const anchored = slash.startsWith('./') || normalized.startsWith('/') || normalized.includes('/')
    const glob = normalized.replace(/^\//, '').replace(/\/\*\*$/, '')
    const expression = glob.replace(/\*{2,}\/|\*{2,}|\*|\?|[.+^${}()|\[\]\\]/g, part => {
      if (part.endsWith('/') && part.startsWith('*')) return '(?:[^/]+/)*'
      if (part === '*') return '[^/]*'
      if (part.startsWith('*')) return '.*'
      if (part === '?') return '[^/]'
      return `\\${part}`
    })
    return new RegExp(`${anchored ? '^' : '(?:^|/)'}${expression}(?:/|$)`, 's')
  })
  return file => matchers.some(matcher => matcher.test(file))
}
