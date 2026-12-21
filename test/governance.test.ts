import { expect, test } from 'bun:test'
import { createHmac, randomBytes } from 'node:crypto'
import { VERSION } from '../src/core/version.ts'
import { existsSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'

const cli = resolve('dist/cli.js'), action = resolve('dist/action.js')
const nginx = 'server {\n  listen 80;\n  server_tokens on;\n  # local-only-source-marker\n}\n'
const migration = 'CREATE INDEX users_email ON users(email);\n'

async function node(entry: string, args: string[], cwd: string, env: Record<string, string> = {}) {
  const run = Bun.spawn(['node', entry, ...args], {
    cwd, stdin: 'ignore', stdout: 'pipe', stderr: 'pipe',
    env: { ...process.env, BOREA_GOV_TOKEN: '', GITHUB_REPOSITORY: '', ...env },
  })
  const [code, out, err] = await Promise.all([run.exited, new Response(run.stdout).text(), new Response(run.stderr).text()])
  return { code, out, err }
}

async function workspace(handle: (request: Request) => Response | Promise<Response>, run: (root: string, url: string) => Promise<void>) {
  const root = mkdtempSync(join(tmpdir(), 'borea-governance-test-'))
  const server = Bun.serve({ hostname: '127.0.0.1', port: 0, fetch: handle })
  try { await run(root, server.url.origin) }
  finally {
    await server.stop(true)
    rmSync(root, { recursive: true, force: true })
  }
}

interface CapturedRequest {
  method: string
  url: string
  auth: string | null
  type: string | null
  body: string
}

async function capture(request: Request): Promise<CapturedRequest> {
  return {
    method: request.method, url: new URL(request.url).pathname,
    auth: request.headers.get('authorization'), type: request.headers.get('content-type'),
    body: await request.text(),
  }
}

test('compiled CLI pushes report metadata before a failing scan threshold', async () => {
  const received: CapturedRequest[] = []
  await workspace(async request => {
    received.push(await capture(request))
    return Response.json({ posture: 'review', compliance: { soc2: 'review' } })
  }, async (root, url) => {
    const path = join(root, 'nginx.conf')
    writeFileSync(path, nginx)
    const pushed = await node(cli, ['push', 'nginx.conf', '--url', url, '--repo', 'owner/manual', '--token', 'env:LOCAL_GOV_TOKEN'], root, {
      LOCAL_GOV_TOKEN: 'named-test-token', BOREA_GOV_TOKEN: 'not-selected', GITHUB_REPOSITORY: 'owner/ignored',
    })
    expect(pushed.code).toBe(0)
    expect(JSON.parse(pushed.out)).toEqual({ posture: 'review', compliance: { soc2: 'review' } })
    const scanned = await node(cli, ['scan', 'nginx.conf', '--push', `${url}/reports/`, '--fix', '--dry-run', '--fail-on', 'info'], root, {
      GITHUB_REPOSITORY: 'owner/from-runner', BOREA_GOV_TOKEN: 'default-test-token',
    })
    expect(scanned.code).toBe(2)
    expect(scanned.err).toContain('-  server_tokens on;')
    expect(readFileSync(path, 'utf8')).toBe(nginx)
    const explicit = await node(cli, ['scan', 'nginx.conf', '--push', url, '--repo', 'owner/explicit', '--fail-on', 'none', '--quiet'], root, {
      GITHUB_REPOSITORY: 'owner/ignored',
    })
    expect(explicit.code).toBe(0)
    expect(received).toEqual([
      expect.objectContaining({ method: 'POST', url: '/api/scans', type: 'application/json', auth: 'Bearer named-test-token' }),
      expect.objectContaining({ method: 'POST', url: '/reports/api/scans', type: 'application/json', auth: 'Bearer default-test-token' }),
      expect.objectContaining({ method: 'POST', url: '/api/scans', type: 'application/json', auth: null }),
    ])
    const first = JSON.parse(received[0].body)
    expect(first).toEqual({
      repo: 'owner/manual', version: VERSION, summary: expect.objectContaining({ total: expect.any(Number) }),
      coverage: { status: 'complete', scannedFiles: 1, skippedFiles: 0, enginesRun: ['CSPForge', 'NginxSec'], skippedEngines: [], reasons: [] },
      findings: expect.arrayContaining([expect.objectContaining({ ruleId: 'NG007', file: 'nginx.conf' })]), suppressedCount: 0,
      checkedEngines: ['CSPForge', 'NginxSec'],
    })
    expect(JSON.parse(received[1].body)).toEqual({ ...first, repo: 'owner/from-runner' })
    expect(JSON.parse(received[2].body)).toEqual({ ...first, repo: 'owner/explicit' })
    expect(received[1].body).not.toMatch(/local-only-source-marker|server_tokens on;|server_tokens off;/)
  })
})

test('compiled policy pull installs TOML that the scanner uses without exposing its token', async () => {
  const received: CapturedRequest[] = []
  const toml = 'fail_on = "info"\n\n[severity_overrides]\n"DDLWatch/DW001" = "info"\n'
  await workspace(async request => {
    received.push(await capture(request))
    return Response.json({ toml, signature: 'test-signature', keyId: 'test-key', algorithm: 'test-algorithm' })
  }, async (root, url) => {
    writeFileSync(join(root, 'migration.sql'), migration)
    const policy = join(root, 'repository-policy.toml')
    writeFileSync(policy, 'fail_on = "none"\n')
    const token = 'direct-pull-test-token'
    const result = await node(cli, ['policy', 'pull', '--url', url, '--output', policy, '--token', token], root)
    expect(result.code).toBe(0)
    expect(`${result.out}${result.err}`).not.toContain(token)
    expect(received).toEqual([{ method: 'GET', url: '/api/policy', auth: `Bearer ${token}`, type: null, body: '' }])
    expect(readFileSync(policy, 'utf8')).toBe(toml)
    const enforced = await node(cli, ['scan', 'migration.sql', '--config', policy, '--format', 'json'], root)
    expect(enforced.code).toBe(2)
    expect(JSON.parse(enforced.out).findings).toContainEqual(expect.objectContaining({ ruleId: 'DW001', severity: 'info' }))
    const defaulted = await node(cli, ['policy', 'pull', '--url', url], root, { BOREA_GOV_TOKEN: 'default-policy-test-token' })
    expect(defaulted.code).toBe(0)
    expect(received[1]?.auth).toBe('Bearer default-policy-test-token')
    expect(readFileSync(join(root, '.borea.toml'), 'utf8')).toBe(toml)
  })
})

test('pinned policy pulls verify exact signed bytes before replacement and fail closed without leaking the key', async () => {
  const key = randomBytes(32).toString('hex')
  const toml = 'fail_on = "low"\n'
  const body = JSON.stringify({ toml }, null, 2)
  await workspace(request => {
    const route = new URL(request.url).pathname.split('/')[1]
    const signed = route === 'toml' ? toml : body
    const signature = createHmac('sha256', key).update(signed).digest('hex')
    const headers = new Headers()
    if (route !== 'missing') headers.set('X-Borea-Policy-Signature', route === 'malformed' ? 'sha256=aa' : `sha256=${signature}`)
    return new Response(route === 'tampered' ? body.replace('low', 'none') : body, { headers })
  }, async (root, url) => {
    const path = join(root, '.borea.toml')
    for (const [route, arg, valid] of [
      ['wire', 'env:PIN', true], ['toml', key, true], ['wire', undefined, true],
      ['wire', 'env:UNSET_PIN', false], ['wire', 'wrong', false], ['tampered', undefined, false],
      ['missing', 'env:PIN', false], ['malformed', 'env:PIN', false],
    ] as const) {
      const initial = 'fail_on = "high"\n'
      writeFileSync(path, initial)
      const args = ['policy', 'pull', '--url', `${url}/${route}`, ...(arg ? ['--trust-key', arg] : [])]
      const result = await node(cli, args, root, { BOREA_POLICY_TRUST_KEY: key, PIN: key, UNSET_PIN: '' })
      expect(result.code).toBe(valid ? 0 : 1)
      expect((result.out + result.err).includes(key)).toBe(false)
      expect(readFileSync(path, 'utf8')).toBe(valid ? toml : initial)
    }
  })
})

test('compiled policy pull rejects invalid envelopes and policies without replacing the file', async () => {
  const secret = 'untrusted-server-body'
  const valid = { toml: 'fail_on = "info"\n', signature: 'test-signature' }
  await workspace(request => {
    switch (new URL(request.url).pathname.replace(/\/api\/policy$/, '')) {
      case '/missing-signature': return Response.json({ toml: valid.toml })
      case '/bad-key': return Response.json({ ...valid, keyId: 42 })
      case '/invalid-toml': return Response.json({ ...valid, toml: `[${secret}` })
      case '/invalid-policy': return Response.json({ ...valid, toml: `fail_on = "${secret}"` })
      case '/not-json': return new Response(secret)
      default: return Response.json(valid)
    }
  }, async (root, url) => {
    const original = 'fail_on = "none"\n'
    const path = join(root, '.borea.toml')
    writeFileSync(path, original)
    for (const [route, diagnostic] of [
      ['missing-signature', 'policy envelope'], ['bad-key', 'policy envelope'],
      ['invalid-toml', 'repository policy'], ['invalid-policy', 'repository policy'], ['not-json', 'expected JSON'],
    ]) {
      const result = await node(cli, ['policy', 'pull', '--url', `${url}/${route}`, '--output', path], root)
      expect(result.code).toBe(1)
      expect(result.err).toContain(diagnostic)
      expect(`${result.out}${result.err}`).not.toContain(secret)
      expect(readFileSync(path, 'utf8')).toBe(original)
    }
    const link = join(root, 'link.toml')
    symlinkSync(path, link)
    const blocked = await node(cli, ['policy', 'pull', '--url', `${url}/valid`, '--output', link], root)
    expect(blocked.code).toBe(1)
    expect(blocked.err).toContain('regular file')
    expect(readFileSync(path, 'utf8')).toBe(original)
  })
})

test('failed compiled CLI pushes do not follow redirects or echo remote errors and credentials', async () => {
  const requested: string[] = []
  const bodySecret = 'untrusted-remote-error', inlineToken = 'inline-test-token', urlSecret = 'private-url-token'
  await workspace(request => {
    const path = new URL(request.url).pathname
    requested.push(path)
    if (path === '/redirect/api/scans') return new Response(null, { status: 307, headers: { Location: `/forwarded?token=${urlSecret}` } })
    return new Response(bodySecret, { status: 403 })
  }, async (root, url) => {
    writeFileSync(join(root, 'migration.sql'), migration)
    const host = new URL(url).host
    const cases = [
      [`${url}/reject`, inlineToken, 'HTTP 403'],
      [`${url}/reject?token=${urlSecret}`, inlineToken, 'without a query or fragment'],
      [`${url}/redirect`, inlineToken, 'HTTP 307'],
      [`${url}/not-contacted`, 'env:LOCAL_GOV_MISSING', 'environment variable is not set'],
      [`http://user:${urlSecret}@${host}/not-contacted`, inlineToken, 'credentials in the governance URL'],
      [`http://0.0.0.0:${new URL(url).port}/not-contacted`, inlineToken, 'must use HTTPS'],
    ]
    for (const [endpoint, token, diagnostic] of cases) {
      const result = await node(cli, ['scan', 'migration.sql', '--quiet', '--fail-on', 'info', '--push', endpoint, '--repo', 'owner/override', '--token', token], root, {
        LOCAL_GOV_MISSING: '', GITHUB_REPOSITORY: 'owner/ignored',
      })
      expect(result.code).toBe(1)
      expect(result.err).toContain(diagnostic)
      expect(`${result.out}${result.err}`).not.toMatch(new RegExp(`${bodySecret}|${inlineToken}|${urlSecret}`))
    }
    expect(requested).toEqual(['/reject/api/scans', '/redirect/api/scans'])
  })
})

test('compiled Action pushes with GITHUB_REPOSITORY and still writes outputs before enforcing the threshold', async () => {
  const received: CapturedRequest[] = []
  await workspace(async request => {
    received.push(await capture(request))
    return Response.json({ accepted: true })
  }, async (root, url) => {
    writeFileSync(join(root, 'migration.sql'), migration)
    const output = join(root, 'outputs'), summary = join(root, 'summary')
    const result = await node(action, [], root, {
      GITHUB_EVENT_PATH: '', GITHUB_OUTPUT: output, GITHUB_STEP_SUMMARY: summary,
      GITHUB_REPOSITORY: 'owner/action', RUNNER_TEMP: root, BOREA_PATH: '.', BOREA_CONFIG: '', BOREA_BASELINE: '',
      BOREA_ONLY: 'DDLWatch', BOREA_EXCLUDE: '', BOREA_CHANGED: 'false', BOREA_FAIL: 'info', BOREA_COMMENT: 'false',
      BOREA_GOVERNANCE_URL: `${url}/action`, BOREA_GOVERNANCE_TOKEN: 'action-test-token',
    })
    expect(result.code).toBe(2)
    expect(result.err).toBe('')
    expect(received).toEqual([expect.objectContaining({ method: 'POST', url: '/action/api/scans', auth: 'Bearer action-test-token' })])
    const report = JSON.parse(received[0].body)
    expect(report.repo).toBe('owner/action')
    expect(report.findings).toContainEqual(expect.objectContaining({ ruleId: 'DW001', file: 'migration.sql' }))
    const sarif = readFileSync(output, 'utf8').match(/^sarif=(.+)$/m)?.[1]
    expect(sarif && existsSync(sarif)).toBe(true)
    expect(readFileSync(summary, 'utf8')).toContain('DDLWatch')
  })
})
