import { expect, test } from 'bun:test'
import { randomBytes } from 'node:crypto'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'

const repo = 'example/service', ref = 'refs/pull/42/merge', sha = 'ab'.repeat(20)
const purl = 'pkg:npm/example@1.2.3'
const stages = ['/identity', '/tenant/api/auth/oidc', '/tenant/api/scans']
const nonce = () => randomBytes(24).toString('base64url')

function fixture() {
  const root = mkdtempSync(join(tmpdir(), 'borea-oidc-'))
  writeFileSync(join(root, 'migration.sql'), 'CREATE INDEX users_email ON users(email);\n')
  writeFileSync(join(root, 'bom.json'), JSON.stringify({
    bomFormat: 'CycloneDX', specVersion: '1.5', version: 1,
    components: [{ type: 'library', name: 'example', version: '1.2.3', 'bom-ref': 'lib', purl }],
  }))
  const requestToken = nonce(), jwt = [nonce(), nonce(), nonce()].join('.'), scoped = nonce(), fallback = nonce()
  const credentials = [requestToken, jwt, scoped, fallback]
  const leaks = (text: string) => credentials.some(value => text.includes(value))
  const replies = [() => Response.json({ value: jwt }), () => Response.json({ token: scoped }), () => Response.json({ accepted: true })]
  const calls: { path: string; method: string; authorized: boolean; secretOutsideHeader: boolean; body: string; query: URLSearchParams }[] = []
  const serve = (issuer: boolean) => Bun.serve({ hostname: '127.0.0.1', port: 0, async fetch(request) {
    const { pathname: path, searchParams: query } = new URL(request.url)
    const stage = stages.indexOf(path)
    const body = await request.text()
    const secretOutsideHeader = leaks(request.url) || leaks(body)
    calls.push({ path, method: request.method, query,
      authorized: (stage === 0) === issuer && request.headers.get('authorization') === `Bearer ${credentials[stage]}`,
      secretOutsideHeader, body: secretOutsideHeader ? '' : body })
    return replies[stage]?.() ?? new Response(null, { status: 404 })
  } })
  const github = serve(true), governance = serve(false)
  const url = `${governance.url.origin}/tenant/`
  const push = ['push', 'migration.sql', '--url', url, '--repo', repo, '--fail-on', 'none']
  async function run(args: string[], env: Record<string, string> = {}) {
    calls.length = 0
    const child = Bun.spawn(['node', resolve(args.length ? 'dist/cli.js' : 'dist/action.js'), ...args], {
      cwd: root, stdin: 'ignore', stdout: 'pipe', stderr: 'pipe', env: {
        PATH: process.env.PATH, GITHUB_REPOSITORY: repo, GITHUB_REF: ref, GITHUB_SHA: sha, GITHUB_RUN_ATTEMPT: '2',
        ACTIONS_ID_TOKEN_REQUEST_URL: `${github.url.origin}/identity?api-version=2&audience=old`, ACTIONS_ID_TOKEN_REQUEST_TOKEN: requestToken,
        ...env,
      },
    })
    const [code, out, err] = await Promise.all([child.exited, new Response(child.stdout).text(), new Response(child.stderr).text()])
    expect(leaks(out + err)).toBe(false)
    expect(calls.every(call => call.authorized && !call.secretOutsideHeader)).toBe(true)
    return { code, out, err }
  }
  return { root, url, calls, replies, push, run, credentials, leaks,
    async [Symbol.asyncDispose]() {
      await Promise.all([github.stop(true), governance.stop(true)])
      rmSync(root, { recursive: true, force: true })
    },
  }
}

test('OIDC binds the GitHub identity to the run and uses only the scoped token on every CLI push route', async () => {
  await using f = fixture()
  for (const args of [
    [...f.push, '--oidc'],
    ['scan', 'migration.sql', '--push', f.url, '--oidc', '--fail-on', 'none'],
    ['import', 'bom.json', '--push', f.url, '--repo', repo, '--oidc', '--fail-on', 'none'],
    f.push,
  ]) {
    const result = await f.run(args, args === f.push ? { BOREA_GOV_OIDC: '1', BOREA_GOV_TOKEN: f.credentials[3] } : {})
    expect(result.code).toBe(0)
    if (args[0] === 'push') expect(JSON.parse(result.out)).toEqual({ accepted: true })
    expect(f.calls.map(call => call.path)).toEqual(stages)
    expect(f.calls.map(call => call.method)).toEqual(['GET', 'POST', 'POST'])
    const [identity, exchange, scan] = f.calls
    expect(identity.body).toBe('')
    expect(identity.query.get('api-version')).toBe('2')
    expect(identity.query.getAll('audience')).toEqual([new URL(f.url).origin])
    expect(JSON.parse(exchange.body)).toEqual({ repo, ref, sha, runAttempt: 2 })
    const report = JSON.parse(scan.body)
    expect(report.repo).toBe(repo)
    if (args[0] === 'import') expect(report.inventory).toContainEqual(expect.objectContaining({ purl, version: '1.2.3' }))
    else expect(report.findings).toContainEqual(expect.objectContaining({ ruleId: 'DW001' }))
  }
})

test('Action OIDC pushes without a static secret before applying its threshold and keeps credentials out of artifacts', async () => {
  await using f = fixture()
  const output = join(f.root, 'output'), summary = join(f.root, 'summary')
  const result = await f.run([], {
    GITHUB_OUTPUT: output, GITHUB_STEP_SUMMARY: summary, RUNNER_TEMP: f.root, BOREA_PATH: 'migration.sql', BOREA_FAIL: 'info',
    BOREA_GOVERNANCE_URL: f.url, BOREA_GOVERNANCE_OIDC: 'true',
  })
  expect(result.code).toBe(2)
  expect(f.calls.map(call => call.path)).toEqual(stages)
  const outputs = readFileSync(output, 'utf8')
  const sarif = outputs.match(/^sarif=(.+)$/m)![1]
  expect(f.leaks(outputs + readFileSync(summary, 'utf8') + readFileSync(sarif, 'utf8'))).toBe(false)
})

test('OIDC rejects missing or unsafe runner inputs before sending anything, even with a static token available', async () => {
  await using f = fixture()
  const invalid: Record<string, string>[] = [
    { ACTIONS_ID_TOKEN_REQUEST_TOKEN: '' }, { ACTIONS_ID_TOKEN_REQUEST_URL: '' },
    { ACTIONS_ID_TOKEN_REQUEST_URL: `http://example.invalid/${f.credentials[0]}` },
    { ACTIONS_ID_TOKEN_REQUEST_URL: f.url.replace('://', `://user:${f.credentials[0]}@`) },
    { GITHUB_REPOSITORY: 'other/service' }, { GITHUB_REF: '' }, { GITHUB_SHA: '' }, { GITHUB_RUN_ATTEMPT: '0' },
  ]
  for (const env of invalid) {
    const result = await f.run([...f.push, '--oidc'], { BOREA_GOV_TOKEN: f.credentials[3], ...env })
    expect(result.code).toBe(1)
    expect(result.err).toContain('OIDC')
    expect(f.calls).toEqual([])
  }
})

test('OIDC refuses redirects, HTTP errors and malformed responses at every hop without echoing remote data or retrying', async () => {
  await using f = fixture()
  for (let stage = 0; stage < stages.length; stage++) {
    const original = f.replies[stage]
    for (const status of [307, 403, 200]) {
      f.replies[stage] = () => new Response(f.credentials.join(' '), { status, headers: { Location: '/forwarded' } })
      const result = await f.run([...f.push, '--oidc'], { BOREA_GOV_TOKEN: f.credentials[3] })
      expect(result.code).toBe(1)
      expect(result.err).toContain(status === 200 ? 'expected JSON' : `HTTP ${status}`)
      expect(f.calls.map(call => call.path)).toEqual(stages.slice(0, stage + 1))
    }
    f.replies[stage] = original
  }
})

test('OIDC never forwards a missing, invalid, or reflected token to the next hop', async () => {
  await using f = fixture()
  for (const stage of [0, 1]) {
    const original = f.replies[stage]
    for (const value of [undefined, f.credentials[stage], `${f.credentials[stage]}\ninvalid`]) {
      f.replies[stage] = () => Response.json({ [stage === 0 ? 'value' : 'token']: value })
      const result = await f.run([...f.push, '--oidc'])
      expect(result.code).toBe(1)
      expect(f.calls.map(call => call.path)).toEqual(stages.slice(0, stage + 1))
    }
    f.replies[stage] = original
  }
})

test('OIDC rejects expired or non-bearer exchange credentials before uploading a scan', async () => {
  await using f = fixture()
  for (const metadata of [{ expires_in: 0 }, { token_type: 'Basic' }]) {
    f.replies[1] = () => Response.json({ access_token: f.credentials[2], ...metadata })
    const result = await f.run([...f.push, '--oidc'])
    expect(result.code).toBe(1)
    expect(f.calls.map(call => call.path)).toEqual(stages.slice(0, 2))
  }
})

test('successful scan responses cannot echo credentials in JSON keys or nested values', async () => {
  await using f = fixture()
  f.replies[1] = () => Response.json({ access_token: f.credentials[2], token_type: 'Bearer', expires_in: 300 })
  for (const value of f.credentials.slice(0, 3)) {
    f.replies[2] = () => Response.json({ accepted: true, details: [{ [value]: `Bearer ${value}` }] })
    const result = await f.run([...f.push, '--oidc'])
    expect(result.code).toBe(0)
    expect(result.out.trim()).toBe('Scan sent.')
  }
})
