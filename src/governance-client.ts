import { createHmac, timingSafeEqual } from 'node:crypto'
import { resolve } from 'node:path'
import { writeFileAtomically } from './baseline.ts'
import { parsePolicyToml } from './config.ts'
import type { ScanResult } from './core/types.ts'
import { VERSION } from './core/version.ts'

function endpoint(value: string, path: '/api/scans' | '/api/policy' | '/api/receipts'): URL {
  let url: URL
  try { url = new URL(value) } catch { throw Error('Invalid governance URL.') }
  if (url.username || url.password) throw Error('Do not put credentials in the governance URL.')
  const host = url.hostname
  if (url.protocol !== 'https:' && (url.protocol !== 'http:' ||
      !(host === 'localhost' || host === '[::1]' || /^127(?:\.\d{1,3}){3}$/.test(host)))) {
    throw Error('Governance URL must use HTTPS or loopback HTTP.')
  }
  if (url.search || url.hash) throw Error('Use a governance base URL without a query or fragment.')
  url.pathname = url.pathname.replace(/\/+$/, '') + path
  return url
}

function bearer(token: string | undefined): string | undefined {
  if (token?.startsWith('env:')) {
    const name = token.slice(4)
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(name)) throw Error('Invalid governance token environment reference.')
    token = process.env[name]
    if (!token) throw Error('The governance token environment variable is not set.')
  } else token ??= process.env.BOREA_GOV_TOKEN || undefined
  if (token !== undefined && !/^[A-Za-z0-9._~+/-]+=*$/.test(token)) throw Error('Invalid governance bearer token.')
  return token
}

async function request(url: URL, auth: string | undefined, body?: string) {
  const headers = new Headers({ Accept: 'application/json' })
  if (auth !== undefined) headers.set('Authorization', `Bearer ${auth}`)
  if (body !== undefined) headers.set('Content-Type', 'application/json')
  let response: Response
  try {
    response = await fetch(url, {
      method: body === undefined ? 'GET' : 'POST', headers, body,
      redirect: 'manual', signal: AbortSignal.timeout(10000),
    })
  } catch { throw Error('Could not reach the governance endpoint.') }
  if (!response.ok) {
    await response.body?.cancel().catch(() => {})
    throw Error(`Governance request failed (HTTP ${response.status}).`)
  }
  try { return { bytes: new Uint8Array(await response.arrayBuffer()), headers: response.headers } }
  catch { throw Error('Could not read the governance response.') }
}

function json(bytes: Uint8Array): unknown {
  try { return bytes.length ? JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)) : undefined }
  catch { throw Error('Invalid governance response; expected JSON.') }
}

export async function pushScan(url: string, repo: string, report: ScanResult, token?: string): Promise<unknown> {
  if (!/^[\w.-]+\/[\w.-]+$/.test(repo)) throw Error('A repository name in owner/repo form is required for governance scans.')
  if (report.parseError) throw Error('Cannot push an invalid Borea scan report.')
  const { summary, findings, suppressedCount } = report
  const response = await request(endpoint(url, '/api/scans'), bearer(token), JSON.stringify({ repo, version: VERSION, summary, findings, suppressedCount,
    coverage: report.coverage, checkedEngines: report.checkedEngines, disabledRules: report.disabledRules }))
  return json(response.bytes)
}

export function receiptPublisher(base: string, token?: string) {
  const url = endpoint(base, '/api/receipts'), auth = bearer(token)
  return async (record: string) => { await request(url, auth, record) }
}

function signatureField(value: unknown): value is string {
  return typeof value === 'string' && value.trim().length > 0 && !/[\x00-\x1f\x7f]/.test(value)
}

function policyKey(value = process.env.BOREA_POLICY_TRUST_KEY): string | undefined {
  if (value === undefined) return
  if (value.startsWith('env:')) {
    const name = value.slice(4)
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(name)) throw Error('Invalid policy trust key environment reference.')
    value = process.env[name]
  }
  if (!value?.trim()) throw Error('The policy trust key is missing or empty.')
  return value
}

function verifyPolicy(key: string, header: string | null, payload: Uint8Array, toml: string) {
  const signature = /^(?:sha256=)?([a-f0-9]{64})$/i.exec(header ?? '')
  if (!signature) throw Error('Missing or malformed policy signature.')
  const received = Buffer.from(signature[1], 'hex')
  const matches = (value: string | Uint8Array) => timingSafeEqual(received, createHmac('sha256', key).update(value).digest())
  // Signers may authenticate the complete wire envelope or just its exact TOML payload.
  // No other envelope fields are used to select a key, algorithm or installation target.
  if (!matches(payload) && !matches(toml)) throw Error('Policy signature verification failed.')
}

export async function pullPolicy(url: string, output = '.borea.toml', token?: string, trustKey?: string): Promise<void> {
  const key = policyKey(trustKey)
  const { bytes, headers } = await request(endpoint(url, '/api/policy'), bearer(token))
  const body = key && /^(?:application\/toml|text\/(?:plain|toml))\b/i.test(headers.get('content-type') ?? '')
    ? new TextDecoder('utf-8', { fatal: true }).decode(bytes) : undefined
  const envelope = body !== undefined && !body.trimStart().startsWith('{') ? { toml: body } : json(bytes)
  if (typeof envelope !== 'object' || envelope === null || Array.isArray(envelope) ||
      !('toml' in envelope) || typeof envelope.toml !== 'string' || !envelope.toml.trim() ||
      (!key && (!('signature' in envelope) || !signatureField(envelope.signature))) ||
      ('keyId' in envelope && !signatureField(envelope.keyId)) ||
      ('algorithm' in envelope && !signatureField(envelope.algorithm))) {
    throw Error('Invalid governance policy envelope; expected TOML and signature fields.')
  }
  if (key) verifyPolicy(key, headers.get('X-Borea-Policy-Signature'), bytes, envelope.toml)
  const file = resolve(output)
  try { parsePolicyToml(envelope.toml, file) }
  catch { throw Error('Invalid governance repository policy.') }
  try { writeFileAtomically(file, envelope.toml, 0o600) }
  catch { throw Error('Cannot write governance policy; expected a writable regular file.') }
}
