import { expect, test } from 'bun:test'
import { createHmac, randomBytes } from 'node:crypto'
import { createDeploymentReceipt, verifyClosure } from '../src/deploy-receipt.ts'
import { pushDeployment } from '../src/governance-client.ts'

const repo = 'example/service', commit = 'ab'.repeat(20), artifact = `sha256:${'cd'.repeat(32)}`
const deployment = { repo, commit, artifact, env: 'production' }
const scan = { commit, coverage: { status: 'complete' }, findings: [] }
const key = randomBytes(32).toString('hex')

function environment(changes: Record<string, string | undefined>) {
  const saved = new Map<string, string | undefined>()
  for (const [name, value] of Object.entries(changes)) {
    saved.set(name, process.env[name])
    if (value === undefined) delete process.env[name]
    else process.env[name] = value
  }
  return { [Symbol.dispose]() {
    for (const [name, value] of saved) {
      if (value === undefined) delete process.env[name]
      else process.env[name] = value
    }
  } }
}

test('deployment signatures bind the exact receipt, survive JSON transport and require a matching key', () => {
  using env = environment({ BOREA_RECEIPT_KEY: undefined, BOREA_TEST_SIGNER: key })
  const receipt = createDeploymentReceipt({ ...deployment, commit: commit.toUpperCase(), artifact: artifact.slice(7).toUpperCase(),
    replicasUpdated: '3', replicasTotal: '3', receiptKey: 'env:BOREA_TEST_SIGNER' })
  const json = JSON.stringify(receipt)
  expect(json.includes(key)).toBe(false)
  const { signature, ...unsigned } = JSON.parse(json)
  expect(unsigned).toMatchObject({ ...deployment, status: 'rolled_out', replicasUpdated: 3, replicasTotal: 3 })
  expect(signature).toBe(createHmac('sha256', key).update(JSON.stringify(unsigned)).digest('hex'))
  expect(verifyClosure(scan, JSON.parse(json), key)).toBe('verified_in_production')
  expect(verifyClosure(scan, receipt)).toBe('unverified')
  expect(verifyClosure(scan, unsigned, key)).toBe('unverified')
  expect(verifyClosure(scan, receipt, randomBytes(32).toString('hex'))).toBe('unverified')
  for (const change of [
    { repo: 'other/service' }, { commit: 'ef'.repeat(20) }, { artifact: `sha256:${'ef'.repeat(32)}` },
    { env: 'staging' }, { status: 'partial' }, { replicasUpdated: 2 }, { replicasTotal: 4 },
    { timestamp: '2001-01-01T00:00:00.000Z' }, { signature: '00'.repeat(32) }, { signature: null }, { extra: 1 },
  ]) expect(verifyClosure(scan, { ...receipt, ...change }, key)).toBe('unverified')
  process.env.BOREA_RECEIPT_KEY = key
  expect(verifyClosure(scan, receipt)).toBe('verified_in_production')
  expect(verifyClosure(scan, unsigned)).toBe('unverified')
  expect(verifyClosure(scan, createDeploymentReceipt(deployment), key)).toBe('verified_in_production')
})

test('unsigned deployments require no configured key and no signature field at all', () => {
  using env = environment({ BOREA_RECEIPT_KEY: undefined, BOREA_MISSING_SIGNER: undefined })
  const receipt = createDeploymentReceipt(deployment)
  expect(verifyClosure(scan, receipt)).toBe('verified_in_production')
  expect(verifyClosure(scan, { ...receipt, status: 'rolled_out', replicasUpdated: 1, replicasTotal: 2 })).toBe('partial_rollout')
  for (const signature of [null, '', 0, false, '00'.repeat(32)]) {
    expect(verifyClosure(scan, { ...receipt, signature })).toBe('unverified')
  }
  for (const receiptKey of ['', '   ', 'env:', 'env:BOREA_MISSING_SIGNER']) {
    expect(() => createDeploymentReceipt({ ...deployment, receiptKey })).toThrow()
    expect(verifyClosure(scan, receipt, receiptKey)).toBe('unverified')
  }
})

test('only complete production rollouts close the deployment, independently of status and count claims', () => {
  const cases = [
    [{}, 'verified_in_production'], [{ env: 'staging' }, 'verified_in_code_only'],
    [{ env: 'production-preview' }, 'verified_in_code_only'], [{ status: 'rolled_back' }, 'verified_in_code_only'],
    [{ status: 'rolled_back', replicasUpdated: 4, replicasTotal: 4 }, 'verified_in_code_only'],
    [{ status: 'partial' }, 'partial_rollout'], [{ status: 'partial', replicasUpdated: 4, replicasTotal: 4 }, 'partial_rollout'],
    [{ status: 'rolled_out', replicasUpdated: 3, replicasTotal: 4 }, 'partial_rollout'],
    [{ replicasUpdated: 0, replicasTotal: 4 }, 'partial_rollout'],
  ] as const
  for (const [change, state] of cases) {
    const receipt = createDeploymentReceipt({ ...deployment, ...change, receiptKey: key })
    if (state === 'partial_rollout') expect(receipt.status).toBe('partial')
    expect(verifyClosure(scan, receipt, key)).toBe(state)
  }
})

test('closure rejects stale, malformed or contradictory scan evidence even with a signed deployment', () => {
  const receipt = createDeploymentReceipt({ ...deployment, receiptKey: key })
  for (const invalid of [null, [], {}, { ...scan, commit: 'ef'.repeat(20) }, { ...scan, commit: commit.slice(0, 8) },
    { ...scan, repo: 'other/service' }, { ...scan, artifact: 'ef'.repeat(32) }, { ...scan, findings: null },
    { ...scan, findings: [{}] }, { ...scan, failOn: 'never' }, { ...scan, summary: { high: 1 } }, { ...scan, suppressedCount: 1 }]) {
    expect(verifyClosure(invalid, receipt, key)).toBe('unverified')
  }
  for (const coverage of [undefined, { status: 'skipped' }, { status: 'partial' }, { status: 'complete', skippedFiles: 1 },
    { status: 'complete', scannedFiles: 0 }, { status: 'complete', skippedEngines: ['SecretGuard'] }]) {
    expect(verifyClosure({ ...scan, coverage }, receipt, key)).toBe('incomplete_coverage')
  }
  expect(verifyClosure({ ...scan, parseError: 'invalid' }, receipt, key)).toBe('incomplete_coverage')
  const sha256 = 'ab'.repeat(32)
  const longSha = createDeploymentReceipt({ ...deployment, commit: sha256, receiptKey: key })
  expect(verifyClosure(scan, longSha, key)).toBe('unverified')
  expect(verifyClosure({ ...scan, commit: sha256, repo, artifact }, longSha, key)).toBe('verified_in_production')
})

test('closure uses the effective fail threshold, recomputes active findings and rechecks waiver expiry', () => {
  const receipt = createDeploymentReceipt({ ...deployment, receiptKey: key })
  const high = { severity: 'high' }, medium = { severity: 'medium' }
  expect(verifyClosure({ ...scan, findings: [medium] }, receipt, key)).toBe('verified_in_production')
  expect(verifyClosure({ ...scan, findings: [medium], failOn: 'medium' }, receipt, key)).toBe('unverified')
  expect(verifyClosure({ ...scan, findings: [high], summary: { high: 0 } }, receipt, key)).toBe('unverified')
  for (const failOn of ['critical', 'none']) {
    expect(verifyClosure({ ...scan, findings: [high], failOn }, receipt, key)).toBe('unverified')
    expect(verifyClosure({ ...scan, findings: [{ severity: 'critical' }], failOn }, receipt, key)).toBe('unverified')
  }
  for (const suppressed of [true, {}, { reason: 'reviewed', expired: true }, { reason: 'reviewed', expired: false, expires: '2000-01-01' },
    { reason: 'reviewed', expires: '2099-02-31' }]) {
    expect(verifyClosure({ ...scan, findings: [{ ...high, suppressed }] }, receipt, key)).toBe('unverified')
  }
  for (const suppressed of [{ reason: 'baseline' }, { reason: 'reviewed', expires: '2999-01-01' }]) {
    expect(verifyClosure({ ...scan, findings: [{ ...high, suppressed }], suppressedCount: 1, summary: { total: 0, high: 0 } }, receipt, key))
      .toBe('verified_in_production')
  }
})

test('invalid bindings, secret-shaped identifiers and ambiguous replica counts never produce receipts', () => {
  using env = environment({ BOREA_RECEIPT_KEY: undefined })
  const receipt = createDeploymentReceipt(deployment)
  const canary = 'ghp_' + randomBytes(18).toString('hex')
  for (const change of [
    { repo: 'example' }, { repo: '../service' }, { repo: `example/${canary}` }, { commit: 'abcdef' }, { commit: '0'.repeat(40) },
    { artifact: 'latest' }, { artifact: `sha1:${commit}` }, { env: 'prod\n' }, { env: canary }, { status: 'complete' },
    { replicasUpdated: -1 }, { replicasTotal: 0 }, { replicasUpdated: 2 }, { replicasUpdated: 0.5 }, { replicasTotal: '1e2' },
    { replicasUpdated: '' }, { replicasUpdated: ' 1' }, { replicasTotal: Number.MAX_SAFE_INTEGER + 1 },
  ]) {
    let rejected = false
    try { createDeploymentReceipt({ ...deployment, replicasTotal: 1, replicasUpdated: 1, ...change }) }
    catch (error) { rejected = error instanceof Error && !error.message.includes(canary) }
    expect(rejected).toBe(true)
    expect(verifyClosure(scan, { ...receipt, ...change })).toBe('unverified')
  }
  let reflected = true
  try { createDeploymentReceipt({ ...deployment, artifact: key, receiptKey: key }) }
  catch (error) { reflected = !(error instanceof Error) || error.message.includes(key) }
  expect(reflected).toBe(false)
  expect(() => createDeploymentReceipt({ ...deployment, replicasTotal: 3 })).toThrow()
  expect(() => createDeploymentReceipt({ ...deployment, replicasUpdated: 3 })).toThrow()
  for (const invalid of [null, [], {}, { ...receipt, extra: 1 }, { ...receipt, timestamp: 'invalid' }, { ...receipt, replicasTotal: '1' }]) {
    expect(verifyClosure(scan, invalid)).toBe('unverified')
  }
})

test('deployment POST uses only the bearer header and never reflects success, error or redirect bodies', async () => {
  const token = randomBytes(24).toString('hex')
  using env = environment({ BOREA_GOV_TOKEN: token, BOREA_GOV_OIDC: undefined })
  const receipt = createDeploymentReceipt({ ...deployment, receiptKey: key })
  const calls: boolean[] = []
  let status = 200
  const server = Bun.serve({ hostname: '127.0.0.1', port: 0, async fetch(req) {
    const body = await req.text()
    calls.push(req.method === 'POST' && req.url === `${server.url.origin}/tenant/api/deployments` &&
      req.headers.get('authorization') === `Bearer ${token}` && req.headers.get('content-type') === 'application/json' &&
      body === JSON.stringify(receipt) && !body.includes(key) && !body.includes(token))
    return new Response(token, { status, headers: { Location: '/forwarded' } })
  } })
  try {
    const url = `${server.url.origin}/tenant/`
    expect(await pushDeployment(url, receipt, 'env:BOREA_GOV_TOKEN')).toBeUndefined()
    for (status of [307, 403]) {
      let safe = false
      try { await pushDeployment(url, receipt) }
      catch (error) { safe = error instanceof Error && error.message.includes(`HTTP ${status}`) && !error.message.includes(token) }
      expect(safe).toBe(true)
    }
    expect(calls).toEqual([true, true, true])
  } finally { await server.stop(true) }
})

test('deployment OIDC authenticates the exact run and never falls back to a static token on mismatch', async () => {
  const [requestToken, jwt, scoped, fallback] = Array.from({ length: 4 }, () => randomBytes(24).toString('base64url'))
  const ref = 'refs/heads/main'
  const receipt = createDeploymentReceipt({ ...deployment, receiptKey: key })
  const calls: boolean[] = []
  let deny = false
  const server = Bun.serve({ hostname: '127.0.0.1', port: 0, async fetch(req) {
    const url = new URL(req.url), body = await req.text(), auth = req.headers.get('authorization')
    const safe = ![requestToken, jwt, scoped, fallback, key].some(value => body.includes(value) || req.url.includes(value))
    if (url.pathname === '/identity') {
      calls.push(safe && req.method === 'GET' && auth === `Bearer ${requestToken}` && url.searchParams.get('audience') === server.url.origin)
      return Response.json({ value: jwt })
    }
    if (url.pathname === '/api/auth/oidc') {
      calls.push(safe && req.method === 'POST' && auth === `Bearer ${jwt}` && body === JSON.stringify({ repo, ref, sha: commit, runAttempt: 2 }))
      return Response.json({ token: deny ? jwt : scoped })
    }
    calls.push(safe && req.method === 'POST' && url.pathname === '/api/deployments' && auth === `Bearer ${scoped}` && body === JSON.stringify(receipt))
    return new Response(null, { status: 204 })
  } })
  try {
    const url = server.url.origin
    using env = environment({ BOREA_GOV_OIDC: undefined, BOREA_GOV_TOKEN: fallback, GITHUB_REPOSITORY: repo, GITHUB_REF: ref,
      GITHUB_RUN_ATTEMPT: '2', GITHUB_SHA: commit, ACTIONS_ID_TOKEN_REQUEST_URL: `${url}/identity`, ACTIONS_ID_TOKEN_REQUEST_TOKEN: requestToken })
    await pushDeployment(url, receipt, fallback, true)
    expect(calls).toEqual([true, true, true])
    process.env.BOREA_GOV_OIDC = '1'
    await expect(pushDeployment(url, { ...receipt, commit: 'ef'.repeat(20) })).rejects.toThrow('GITHUB_SHA')
    await expect(pushDeployment(url, { ...receipt, repo: 'other/service' })).rejects.toThrow('GITHUB_REPOSITORY')
    expect(calls).toHaveLength(3)
    deny = true
    await expect(pushDeployment(url, receipt)).rejects.toThrow('OIDC')
    expect(calls).toEqual([true, true, true, true, true])
  } finally { await server.stop(true) }
})
