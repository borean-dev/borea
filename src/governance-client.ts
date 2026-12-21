import { createHmac, timingSafeEqual } from 'node:crypto'
import { resolve } from 'node:path'
import { writeFileAtomically } from './baseline.ts'
import { parsePolicyToml } from './config.ts'
import type { ScanResult } from './core/types.ts'
import { VERSION } from './core/version.ts'
import type { DeploymentReceipt } from './deploy-receipt.ts'
import { resolveKey } from './signatures.ts'

function secureUrl(value: string, service: string): URL {
  let url: URL
  try { url = new URL(value) } catch { throw Error(`Invalid ${service} URL.`) }
  if (url.username || url.password) throw Error(`Do not put credentials in the ${service} URL.`)
  const host = url.hostname
  if (url.protocol !== 'https:' && (url.protocol !== 'http:' ||
      !(host === 'localhost' || host === '[::1]' || /^127(?:\.\d{1,3}){3}$/.test(host)))) {
    throw Error(`The ${service} URL must use HTTPS or loopback HTTP.`)
  }
  return url
}

function endpoint(value: string, path: '/api/scans' | '/api/auth/oidc' | '/api/policy' | '/api/receipts' | '/api/deployments'): URL {
  const url = secureUrl(value, 'governance')
  if (url.search || url.hash) throw Error('Use a governance base URL without a query or fragment.')
  url.pathname = url.pathname.replace(/\/+$/, '') + path
  return url
}

function validBearer(value: unknown): value is string {
  return typeof value === 'string' && /^[A-Za-z0-9._~+/-]+=*$/.test(value)
}

function bearer(token: string | undefined): string | undefined {
  if (token?.startsWith('env:')) {
    const name = token.slice(4)
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(name)) throw Error('Invalid governance token environment reference.')
    token = process.env[name]
    if (!token) throw Error('The governance token environment variable is not set.')
  } else token ??= process.env.BOREA_GOV_TOKEN || undefined
  if (token !== undefined && !validBearer(token)) throw Error('Invalid governance bearer token.')
  return token
}

async function send(url: URL, auth: string | undefined, body?: string, service = 'governance') {
  const headers = new Headers({ Accept: 'application/json' })
  if (auth !== undefined) headers.set('Authorization', `Bearer ${auth}`)
  if (body !== undefined) headers.set('Content-Type', 'application/json')
  let response: Response
  try {
    response = await fetch(url, {
      method: body === undefined ? 'GET' : 'POST', headers, body,
      redirect: 'manual', signal: AbortSignal.timeout(10000),
    })
  } catch { throw Error(`Could not reach the ${service} endpoint.`) }
  if (!response.ok) {
    await response.body?.cancel().catch(() => {})
    throw Error(`The ${service} request failed (HTTP ${response.status}).`)
  }
  return response
}

async function publish(url: URL, auth: string | undefined, body: string) {
  const response = await send(url, auth, body)
  await response.body?.cancel().catch(() => {})
}

async function request(url: URL, auth: string | undefined, body?: string, service = 'governance') {
  const response = await send(url, auth, body, service)
  try { return { bytes: new Uint8Array(await response.arrayBuffer()), headers: response.headers } }
  catch { throw Error(`Could not read the ${service} response.`) }
}

function json(bytes: Uint8Array, service = 'governance'): unknown {
  try { return bytes.length ? JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)) : undefined }
  catch { throw Error(`Invalid ${service} response; expected JSON.`) }
}

async function oidcRequest(service: string, url: URL, auth: string, body?: string) {
  const response = await request(url, auth, body, service)
  const data = json(response.bytes, service)
  if (!data || typeof data !== 'object' || Array.isArray(data)) throw Error(`Invalid ${service} response.`)
  return data as Record<string, unknown>
}

async function exchangeOidc(base: string, repo: string, oidc?: boolean, commit?: string) {
  if (!oidc && process.env.BOREA_GOV_OIDC !== '1') return
  const url = endpoint(base, '/api/auth/oidc')
  const { ACTIONS_ID_TOKEN_REQUEST_URL: source, ACTIONS_ID_TOKEN_REQUEST_TOKEN: requestToken,
    GITHUB_REPOSITORY: repository, GITHUB_REF: ref, GITHUB_SHA: sha, GITHUB_RUN_ATTEMPT: attempt } = process.env
  if (!source || !validBearer(requestToken)) {
    throw Error('GitHub Actions OIDC requires ACTIONS_ID_TOKEN_REQUEST_URL and ACTIONS_ID_TOKEN_REQUEST_TOKEN. Grant the job id-token: write.')
  }
  if (repository && repository.toLowerCase() !== repo.toLowerCase()) throw Error('OIDC repository must match GITHUB_REPOSITORY.')
  const runAttempt = Number(attempt)
  if (!signatureField(ref) || !sha || !/^[a-f0-9]{40}(?:[a-f0-9]{24})?$/i.test(sha) ||
      !attempt || !/^[1-9]\d*$/.test(attempt) || !Number.isSafeInteger(runAttempt)) {
    throw Error('GitHub Actions OIDC requires valid GITHUB_REF, GITHUB_SHA and GITHUB_RUN_ATTEMPT.')
  }

  if (commit !== undefined && commit.toLowerCase() !== sha.toLowerCase()) throw Error('OIDC deployment commit must match GITHUB_SHA.')
  const issuer = secureUrl(source, 'GitHub Actions OIDC')
  if (issuer.hash) throw Error('The GitHub Actions OIDC URL must not contain a fragment.')
  issuer.searchParams.set('audience', url.origin)
  const { value: jwt } = await oidcRequest('GitHub Actions OIDC', issuer, requestToken)
  if (!validBearer(jwt) || jwt === requestToken) throw Error('Invalid GitHub Actions OIDC token response.')

  // Governance verifies the signed claims against this binding before minting a scoped token.
  const binding = JSON.stringify({ repo, ref, sha, runAttempt })
  const exchange = await oidcRequest('governance OIDC exchange', url, jwt, binding)
  const token = exchange.token ?? exchange.access_token
  if (!validBearer(token) || token === jwt || token === requestToken ||
      ('token_type' in exchange && (typeof exchange.token_type !== 'string' || exchange.token_type.toLowerCase() !== 'bearer')) ||
      ('expires_in' in exchange && (typeof exchange.expires_in !== 'number' || !Number.isSafeInteger(exchange.expires_in) || exchange.expires_in <= 0))) {
    throw Error('Invalid governance OIDC bearer token response.')
  }
  return { token, jwt, requestToken }
}

export async function pushScan(url: string, repo: string, report: ScanResult, token?: string, oidc?: boolean): Promise<unknown> {
  if (!/^[\w.-]+\/[\w.-]+$/.test(repo)) throw Error('A repository name in owner/repo form is required for governance scans.')
  if (report.parseError) throw Error('Cannot push an invalid Borea scan report.')
  const scans = endpoint(url, '/api/scans')
  const identity = await exchangeOidc(url, repo, oidc)
  const auth = identity ? identity.token : bearer(token)
  const { summary, findings, suppressedCount } = report
  const response = await request(scans, auth, JSON.stringify({ repo, version: VERSION, summary, findings, suppressedCount,
    coverage: report.coverage, checkedEngines: report.checkedEngines, disabledRules: report.disabledRules, inventory: report.inventory }))
  const result = json(response.bytes)
  // The CLI prints even successful responses. Drop any echo, including JSON-escaped keys and values.
  if (auth && result !== undefined) {
    const text = JSON.stringify(result)
    if (text.includes(auth) || (identity && (text.includes(identity.jwt) || text.includes(identity.requestToken)))) return
  }
  return result
}

export async function pushDeployment(url: string, receipt: DeploymentReceipt, token?: string, oidc?: boolean): Promise<void> {
  const deployments = endpoint(url, '/api/deployments')
  const body = JSON.stringify(receipt)
  const identity = await exchangeOidc(url, receipt.repo, oidc, receipt.commit)
  await publish(deployments, identity ? identity.token : bearer(token), body)
}

export function receiptPublisher(base: string, token?: string) {
  const url = endpoint(base, '/api/receipts'), auth = bearer(token)
  return (record: string) => publish(url, auth, record)
}

function signatureField(value: unknown): value is string {
  return typeof value === 'string' && value.trim().length > 0 && !/[\x00-\x1f\x7f]/.test(value)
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
  const key = resolveKey(trustKey ?? process.env.BOREA_POLICY_TRUST_KEY, 'policy trust key')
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
