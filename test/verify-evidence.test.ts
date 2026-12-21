import { expect, test } from 'bun:test'
import { createHash, createHmac, randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, realpathSync, renameSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { VERSION } from '../src/core/version.ts'
import { verifyEvidence } from '../src/verify-evidence.ts'

const key = randomUUID(), other = randomUUID()
const rejected = { ok: false, artifacts: 0, receipts: 0, signed: false }
const period = { from: '2024-02-28', to: '2024-02-29' }
const coverage = { total: 2, covered: ['org/app'], uncovered: ['org/docs'] }
const artifacts = {
  'findings.json': [{ repo: 'org/app', ruleId: 'SC001', severity: 'high' }],
  'waivers.json': [{ repo: 'org/app', ruleId: 'SC001', expires: '2024-03-01' }],
  'reports/scan.json': { summary: { high: 1 } },
  'reports/control.txt': 'Review required.\r\n',
}

function workspace() {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'borea-evidence-')))
  const file = join(root, 'audit.json')
  const previous = { BOREA_EVIDENCE_TRUST_KEY: process.env.BOREA_EVIDENCE_TRUST_KEY, BOREA_RECEIPT_KEY: process.env.BOREA_RECEIPT_KEY }
  for (const name of Object.keys(previous)) delete process.env[name]
  return {
    root, file,
    verify(data: unknown, trustKey?: string) {
      writeFileSync(file, typeof data === 'string' ? data : JSON.stringify(data, null, 2))
      return verifyEvidence(file, trustKey)
    },
    [Symbol.dispose]() {
      for (const [name, value] of Object.entries(previous)) {
        if (value === undefined) delete process.env[name]
        else process.env[name] = value
      }
      rmSync(root, { recursive: true, force: true })
    },
  }
}

function signed<T extends object>(record: T, secret: string = key) {
  const signature = createHmac('sha256', secret).update(JSON.stringify(record)).digest('hex')
  return { ...record, signature }
}

function bundle(data: Record<string, unknown> = artifacts) {
  const hashes = Object.fromEntries(Object.entries(data).map(([path, body]) => [path,
    createHash('sha256').update(typeof body === 'string' ? body : JSON.stringify(body)).digest('hex')]))
  return { manifest: { schemaVersion: 1, period, coverage, artifacts: hashes }, artifacts: data }
}

function record(timestamp = '2024-02-29T23:59:59.999Z') {
  return { id: randomUUID(), timestamp, sessionId: randomUUID(), version: VERSION,
    server: 'audit', tool: 'lookup', outcome: 'allowed', ruleIds: [], causalPath: [], argsSha256: 'a'.repeat(64) }
}

test('manifest signature requires trust and trust requires a signature, including environment selection', () => {
  using p = workspace()
  const unsigned = bundle(), manifest = signed(unsigned.manifest)
  const data = { manifest, artifacts }
  const success = { ok: true, artifacts: 4, receipts: 0, signed: true }
  expect(p.verify(unsigned)).toEqual({ ...success, signed: false })
  expect(p.verify(data)).toEqual(rejected)
  expect(p.verify(data, key)).toEqual(success)
  expect(p.verify(data, other)).toEqual(rejected)
  expect(p.verify(data, '')).toEqual(rejected)
  expect(p.verify(data, 'env:bad-name')).toEqual(rejected)
  expect(p.verify(data, 'env:BOREA_RECEIPT_KEY')).toEqual(rejected)
  for (const signature of [null, '', 'a'.repeat(64), 'z'.repeat(64), true]) {
    expect(p.verify({ manifest: { ...manifest, signature }, artifacts }, key)).toEqual(rejected)
  }
  process.env.BOREA_EVIDENCE_TRUST_KEY = key
  expect(p.verify(unsigned)).toEqual(rejected)
  expect(p.verify(data)).toEqual(success)
  expect(p.verify(data, other)).toEqual(rejected)
  expect(p.verify({ manifest: { ...manifest, signature: `sha256=${manifest.signature}` }, artifacts }, 'env:BOREA_EVIDENCE_TRUST_KEY')).toEqual(success)
})

test('every artifact is bound, including waivers and non-finding evidence, with no missing or extra records', () => {
  using p = workspace()
  const { manifest } = bundle()
  const trusted = signed(manifest)
  for (const [name, replacement] of Object.entries({ 'findings.json': [], 'waivers.json': [{ expires: '2099-12-31' }],
    'reports/scan.json': { summary: { high: 0 } }, 'reports/control.txt': 'Review required.\n' })) {
    const changed = { ...artifacts, [name]: replacement }
    expect(p.verify({ manifest: trusted, artifacts: changed }, key)).toEqual(rejected)
    expect(p.verify({ manifest: { ...bundle(changed).manifest, signature: trusted.signature }, artifacts: changed }, key)).toEqual(rejected)
    expect(p.verify({ manifest, artifacts: { ...artifacts, [name]: undefined } })).toEqual(rejected)
    expect(p.verify({ manifest: { ...manifest, artifacts: { ...manifest.artifacts, [name]: undefined } }, artifacts })).toEqual(rejected)
  }
  expect(p.verify({ manifest, artifacts: { ...artifacts, extra: [] } })).toEqual(rejected)
  expect(p.verify({ manifest, artifacts, waivers: [] })).toEqual(rejected)
  expect(p.verify(bundle({}))).toEqual(rejected)
})

test('strict period and schema, distinct covered/uncovered repositories and an honest denominator', () => {
  using p = workspace()
  const { manifest } = bundle()
  const instant = '2024-02-29T00:00:00Z'
  for (const patch of [{ period: { from: instant, to: instant } }, { coverage: { total: 2, covered: 1, uncovered: 1 } }]) {
    expect(p.verify({ manifest: { ...manifest, ...patch }, artifacts }).ok).toBe(true)
  }
  for (const patch of [{ schemaVersion: '1' }, { schemaVersion: 2 }, { schemaVersion: undefined }, { unknown: [] }, { coverage: null }, { period: {} },
    ...['2023-02-29', '2024-02-30', '2024-01-01T24:00:00Z', '2024-02-01T12:00:00', '2024-03-01', 'yesterday', 1]
      .map(from => ({ period: { ...period, from } })),
    ...[{ ...coverage, total: 1 }, { ...coverage, uncovered: ['ORG/APP'] }, { ...coverage, uncovered: ['../repo'] },
      { ...coverage, covered: ['org/app', 'ORG/APP'], total: 3 }, { ...coverage, covered: ['org/docs'], uncovered: ['org/app'] },
      { total: 2, covered: -1, uncovered: 3 }, { total: 2, covered: 1.5, uncovered: 0.5 }, { total: 2, covered: 1, uncovered: [] },
      { total: 0, covered: [], uncovered: [] }, { total: 2, covered: 0, uncovered: 2 }].map(coverage => ({ coverage }))]) {
    expect(p.verify({ manifest: signed({ ...manifest, ...patch }), artifacts }, key)).toEqual(rejected)
  }
})

test('malformed JSON, ambiguous numeric or duplicate fields and unsafe or duplicate inventory paths fail closed', () => {
  using p = workspace()
  const data = bundle({ 'scan.json': { count: 1 } }), text = JSON.stringify(data)
  const sha256 = data.manifest.artifacts['scan.json']
  for (const raw of ['{', 'null', '[]', '{}', text.replace('"schemaVersion":1', '"schemaVersion":2,"schemaVersion":1'),
    text.replace('"count":1', '"c\\u006funt":0,"count":1'), text.replace('"count":1', '"count":1.00000000000000001')]) {
    expect(p.verify(raw)).toEqual(rejected)
  }
  for (const path of ['', '/abs', '../x', 'dir/../x', 'x/./y', 'x//y', 'a\\b', 'C:/x', 'x\0y', 'manifest.json']) {
    expect(p.verify(bundle({ [path]: [] }))).toEqual(rejected)
  }
  const entry = { path: 'scan.json', sha256 }
  for (const invalid of [[entry, entry], [{ ...entry, extra: 1 }], [{ path: 'scan.json' }], { 'scan.json': 'bad' }, null]) {
    expect(p.verify({ ...data, manifest: { ...data.manifest, artifacts: invalid } })).toEqual(rejected)
  }
  expect(p.verify(bundle({ 'scan.json': '{bad' }))).toEqual(rejected)
  expect(verifyEvidence(join(p.root, 'absent'))).toEqual(rejected)
})

test('nested directory checks exact bytes, declared paths, symlinks, UTF-8 and JSONL runtime records', () => {
  using p = workspace()
  const dir = join(p.root, 'bundle'), reports = join(dir, 'reports')
  mkdirSync(reports, { recursive: true })
  const scan = '{ "findings": [] }\n', path = join(reports, 'scan.json')
  const data = bundle({ 'reports/scan.json': scan, 'receipts.jsonl': JSON.stringify(signed(record())) + '\r\n' })
  const entries = Object.entries(data.manifest.artifacts).map(([path, sha256]) => ({ path, sha256 }))
  const manifest = join(dir, 'manifest.json')
  writeFileSync(manifest, JSON.stringify(signed({ ...data.manifest, artifacts: entries })))
  writeFileSync(join(dir, 'receipts.jsonl'), data.artifacts['receipts.jsonl'] as string)
  expect(verifyEvidence(dir, key)).toEqual(rejected)
  writeFileSync(path, scan)
  expect(verifyEvidence(dir, key)).toEqual({ ok: true, artifacts: 2, receipts: 1, signed: true })
  writeFileSync(path, scan.trim())
  expect(verifyEvidence(dir, key)).toEqual(rejected)
  writeFileSync(path, scan)
  writeFileSync(join(dir, 'extra'), '')
  expect(verifyEvidence(dir, key)).toEqual(rejected)
  rmSync(join(dir, 'extra'))
  renameSync(path, p.file)
  symlinkSync(p.file, path)
  expect(verifyEvidence(dir, key)).toEqual(rejected)
  rmSync(path)
  renameSync(p.file, path)
  const outside = join(p.root, 'elsewhere')
  renameSync(reports, outside)
  symlinkSync(outside, reports, 'dir')
  expect(verifyEvidence(dir, key)).toEqual(rejected)
  rmSync(reports)
  renameSync(outside, reports)
  renameSync(manifest, p.file)
  symlinkSync(p.file, manifest)
  expect(verifyEvidence(dir, key)).toEqual(rejected)
  rmSync(manifest)
  renameSync(p.file, manifest)
  symlinkSync(dir, outside, 'dir')
  expect(verifyEvidence(outside, key)).toEqual(rejected)
  // A permissive decoder would turn this byte into the exact hashed character.
  const malformed = JSON.stringify(bundle({ 'notes.txt': '\uFFFD' })).replace('\uFFFD', '\xFF')
  writeFileSync(p.file, Buffer.from(malformed, 'latin1'))
  expect(verifyEvidence(p.file)).toEqual(rejected)
})

test('verify signed receipts independently even when the artifact and manifest have been re-signed', () => {
  using p = workspace()
  const first = signed({ ...record('2024-02-28T00:00:00.000Z'), version: '2.6.0' }), last = signed(record())
  function verify(runtimeReceipts: unknown) {
    const data = bundle({ 'scan.json': { report: { runtimeReceipts } } })
    return p.verify({ ...data, manifest: signed(data.manifest) }, key)
  }
  expect(verify([first, last])).toEqual({ ok: true, artifacts: 1, receipts: 2, signed: true })
  for (const invalid of [null, last, [last, last], [last, record()], [{ ...last, tool: 'changed' }], [signed(record(), other)],
    [signed(record('2024-03-01T00:00:00.000Z'))], [signed(record('2024-02-29'))], [signed({ ...record(), outcome: 'unknown' })],
    [signed({ ...record(), args: {} })]]) expect(verify(invalid)).toEqual(rejected)
  const separate = signed(record(), other), standalone = bundle({ 'receipts.json': [separate] })
  expect(p.verify(standalone)).toEqual(rejected)
  process.env.BOREA_RECEIPT_KEY = other
  expect(p.verify(standalone)).toEqual({ ok: true, artifacts: 1, receipts: 1, signed: false })
  expect(verify([last])).toEqual(rejected)
  expect(verify([separate])).toEqual({ ok: true, artifacts: 1, receipts: 1, signed: true })
  expect(p.verify(bundle({ 'scan.json': { receipts: [record()] } }))).toEqual(rejected)
  expect(p.verify(bundle({ 'trace.json': [{ ...separate, id: randomUUID() }] }))).toEqual(rejected)
})

test('rejects canaries even in decoded fields or JSON text artifacts with valid digests and signatures', () => {
  using p = workspace()
  const marker = 'ghp_' + 'a9Cd'.repeat(9)
  for (const data of [{ 'scan.json': { nested: [{ reason: marker }] } }, { 'scan.json': { [marker]: false } },
    { 'notes.txt': 'PRIVATE_CANARY' }, { 'waivers.json': JSON.stringify([{ message: marker }]) },
    { 'scan.json': { password: 'CANARY' + 'x'.repeat(16) } }]) {
    const { manifest, artifacts } = bundle(data)
    const encoded = JSON.stringify({ manifest: signed(manifest), artifacts }).replaceAll('ghp_', '\\u0067hp_')
      .replaceAll('CANARY', '\\u0043ANARY').replaceAll('password', '\\u0070assword')
    expect(p.verify(encoded, key)).toEqual(rejected)
  }
})
