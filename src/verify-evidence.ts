import { createHash } from 'node:crypto'
import { closeSync, constants, fstatSync, lstatSync, openSync, readdirSync, readFileSync, realpathSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { redactSecrets } from './core/adapters/secret.ts'
import { resolveReceiptKey, validReceipt } from './receipts.ts'
import { resolveKey, verifyHmac } from './signatures.ts'
import { object } from './vendor/mcpguard/source.ts'

function check(ok: unknown): asserts ok {
  if (!ok) throw Error('Invalid evidence.')
}

function fields(value: unknown, ...names: string[]): asserts value is Record<string, unknown> {
  check(object(value) && Object.keys(value).length === names.length && names.every(name => Object.hasOwn(value, name)))
}

function clean(text: string) {
  check(!/(?:^|[^a-zA-Z0-9])CANARY(?:$|[^a-zA-Z0-9])/.test(text) && redactSecrets(text) === text)
}

// JSON.parse silently discards duplicate keys and rounds numbers. Never let
// distinct signed values collapse to the same JSON.stringify input.
export function parseStrictJson(text: string): unknown {
  let value: unknown
  try { value = JSON.parse(text) }
  catch { throw Error('Invalid JSON.') }
  const keys: Set<string>[] = []
  for (const [token] of text.matchAll(/"(?:[^"\\]|\\.)*"\s*:?|[{}]|-?\d[\d.eE+-]*/g)) {
    if (token === '{') keys.push(new Set())
    else if (token === '}') keys.pop()
    else if (token.endsWith(':')) {
      const name = JSON.parse(token.slice(0, -1)), current = keys.at(-1)!
      check(!current.has(name))
      current.add(name)
    } else if (token[0] !== '"') check(String(Number(token)) === token)
  }
  return value
}

function parse(text: string) {
  const value = parseStrictJson(text)
  clean(text)
  if (text.includes('\\')) clean(JSON.stringify(value))
  return value
}

const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true })
function read(path: string) {
  check(lstatSync(path).isFile())
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK)
  try {
    check(fstatSync(fd).isFile())
    return decoder.decode(readFileSync(fd))
  } finally { closeSync(fd) }
}

// Walk the actual tree, not paths supplied by the manifest. This also rejects
// unlisted children (including empty subdirectories) and symlink components.
function* files(root: string, prefix = ''): Generator<string> {
  const entries = readdirSync(join(root, prefix), { withFileTypes: true })
  check(entries.length)
  for (const entry of entries) {
    const name = prefix + entry.name
    if (entry.isDirectory()) yield* files(root, `${name}/`)
    else {
      check(entry.isFile())
      if (name !== 'manifest.json') yield name
    }
  }
}

function inventory(value: unknown) {
  const digests = new Map<string, string>()
  function add(path: unknown, digest: unknown) {
    check(typeof path === 'string' && path !== 'manifest.json' && !/[\\:\x00-\x1f\x7f]/.test(path) &&
      path.split('/').every(part => part && part !== '.' && part !== '..') && !digests.has(path))
    check(typeof digest === 'string' && /^[a-f0-9]{64}$/.test(digest))
    digests.set(path, digest)
  }
  if (Array.isArray(value)) {
    for (const entry of value) {
      fields(entry, 'path', 'sha256')
      add(entry.path, entry.sha256)
    }
  } else {
    check(object(value))
    for (const [path, digest] of Object.entries(value)) add(path, digest)
  }
  check(digests.size)
  return digests
}

function bound(value: unknown, end: boolean) {
  check(typeof value === 'string' && /^\d{4}-\d\d-\d\d(?:T\d\d:\d\d:\d\d(?:\.\d{3})?Z)?$/.test(value))
  const iso = value.length === 10 ? value + (end ? 'T23:59:59.999Z' : 'T00:00:00.000Z') : value.replace(/(\d\d:\d\d:\d\d)Z$/, '$1.000Z')
  const date = new Date(iso)
  check(date.toISOString() === iso)
  return date.getTime()
}

const repoName = /^(?!\.{1,2}\/)[\w.-]+\/(?!\.{1,2}$)[\w.-]+$/
function coverage(value: unknown) {
  fields(value, 'total', 'covered', 'uncovered')
  const { total, covered, uncovered } = value
  check(typeof total === 'number' && Number.isSafeInteger(total) && total > 0)
  if (typeof covered === 'number' && typeof uncovered === 'number') {
    check(Number.isSafeInteger(covered) && Number.isSafeInteger(uncovered) && covered >= 0 && uncovered >= 0 && covered + uncovered === total)
    return covered
  }
  check(Array.isArray(covered) && Array.isArray(uncovered) && covered.length + uncovered.length === total)
  const repos = new Set<string>(), missing = new Set<string>()
  for (const list of [covered, uncovered]) {
    const target = list === covered ? repos : missing
    for (const repo of list) {
      check(typeof repo === 'string' && repoName.test(repo) && !repos.has(repo.toLowerCase()))
      target.add(repo.toLowerCase())
    }
  }
  check(repos.size + missing.size === total)
  return repos
}

function verifyManifest(value: unknown, key?: string) {
  check(object(value))
  const { signature, ...record } = value
  fields(record, 'schemaVersion', 'period', 'coverage', 'artifacts')
  check(record.schemaVersion === 1)
  if (key !== undefined || signature !== undefined) check(key && verifyHmac(record, signature, key))
  fields(record.period, 'from', 'to')
  const from = bound(record.period.from, false), to = bound(record.period.to, true)
  check(from <= to)
  const covered = coverage(record.coverage), digests = inventory(record.artifacts)
  const ids = new Set<string>(), observed = new Set<string>()
  let receiptKey: string | undefined

  function inspect(data: unknown, name = '') {
    if (/^(?:runtime[-_]?)?receipts$/i.test(name)) {
      check(Array.isArray(data))
      for (const receipt of data) inspect(receipt, 'receipt')
    } else if (/^(?:runtime[-_]?)?receipt$/i.test(name) || (object(data) && 'argsSha256' in data)) {
      receiptKey ??= resolveReceiptKey() ?? key
      check(receiptKey && validReceipt(data, receiptKey) && !ids.has(data.id))
      const timestamp = Date.parse(data.timestamp)
      check(timestamp >= from && timestamp <= to)
      ids.add(data.id)
      for (const child of Object.values(data)) inspect(child)
    } else if (Array.isArray(data)) {
      for (const item of data) inspect(item)
    } else if (object(data)) {
      if ('repo' in data) {
        check(typeof data.repo === 'string' && repoName.test(data.repo))
        const repo = data.repo.toLowerCase()
        if (typeof covered === 'number') {
          observed.add(repo)
          check(observed.size <= covered)
        } else check(covered.has(repo))
      }
      for (const [field, child] of Object.entries(data)) inspect(child, field)
    } else if (typeof data === 'string') {
      clean(data)
      if (/^(?:token|secret|authorization)$/i.test(name)) clean(`password=${JSON.stringify(data)}`)
    }
  }

  function verify(name: string, data: unknown) {
    const text = typeof data === 'string' ? data : JSON.stringify(data)
    check(createHash('sha256').update(text).digest('hex') === digests.get(name))
    if (typeof data === 'string') {
      if (/\.(?:jsonl|ndjson)$/i.test(name)) data = text.replace(/\r?\n$/, '').split(/\r?\n/).map(parse)
      else if (/\.json$/i.test(name) || /^\s*(?:\{\s*"|\[\s*[\[{"\]])/.test(text)) data = parse(text)
    }
    inspect(data, name.slice(name.lastIndexOf('/') + 1).replace(/\.(?:jsonl?|ndjson)$/i, ''))
  }
  return { digests, verify, ids }
}

export function verifyEvidence(path: string, trustKey = process.env.BOREA_EVIDENCE_TRUST_KEY) {
  try {
    const key = resolveKey(trustKey, 'evidence trust key')
    const root = resolve(path), stat = lstatSync(root)
    check(path && realpathSync(root) === root && (stat.isDirectory() || stat.isFile()))
    let manifest: unknown, inline: Record<string, unknown> | undefined
    if (stat.isDirectory()) manifest = parse(read(join(root, 'manifest.json')))
    else {
      const bundle = parse(read(root))
      fields(bundle, 'manifest', 'artifacts')
      check(object(bundle.artifacts))
      manifest = bundle.manifest
      inline = bundle.artifacts
    }
    const { digests, verify, ids } = verifyManifest(manifest, key)
    const artifacts = digests.size
    for (const name of inline ? Object.keys(inline) : files(root)) {
      check(digests.has(name))
      verify(name, inline ? inline[name] : read(join(root, name)))
      digests.delete(name)
    }
    check(!digests.size)
    return { ok: true, artifacts, receipts: ids.size, signed: !!key }
  } catch {
    // Never echo paths, parser diagnostics, or fields from untrusted evidence.
    return { ok: false, artifacts: 0, receipts: 0, signed: false }
  }
}
