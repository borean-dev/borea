import { expect, test } from 'bun:test'
import { createHash } from 'node:crypto'
import { complianceFrameworks, diffSpecs, engineNames, explainRule, listRules, parseProfile, profileNames, redactSecrets, scanContent } from '../src/core/index.ts'
import { complianceIds } from '../src/core/compliance.ts'
import { secretRedactor } from '../src/core/adapters/secret.ts'

// Assemble nonfunctional tokens at runtime so the scanner can scan this tree.
const material = ['pL3bT6wY', 'u9N8R0Ck', 'j5vQ2zDa', 'F7hW1sX4', 'eSoUOiMr'].join('')
const options = { only: ['SecretGuard'] as const }
const scan = (content: string, file = 'settings.conf') => scanContent(file, content, options).findings
const ids = (content: string, file?: string) => scan(content, file).map(f => f.ruleId)
const digest = (value: string) => createHash('sha256').update(value).digest('hex')
const pem = (label: string) => `-----BEGIN ${label}-----\n${material}\n-----END ${label}-----`

test('SecretGuard ships all ten rules with remediation, severity and mappings in all seven frameworks', () => {
  expect(engineNames.length).toBe(29)
  expect(listRules().length).toBe(415)
  const catalog = listRules({ engine: 'SecretGuard' })
  expect(catalog.map(r => [r.id, r.severity])).toEqual([
    ['SC001', 'critical'], ['SC002', 'critical'], ['SC003', 'critical'], ['SC004', 'critical'], ['SC005', 'critical'],
    ['SC006', 'high'], ['SC007', 'high'], ['SC008', 'critical'], ['SC009', 'high'], ['SC010', 'medium'],
  ])
  for (const rule of catalog) {
    expect(explainRule(`SecretGuard/${rule.id}`)).toEqual(rule)
    expect(rule.fix).toMatch(/rotate|revoke|deactivate|invalidate|disable/i)
    for (const framework of complianceFrameworks) expect(complianceIds(rule.compliance, framework).length).toBeGreaterThan(0)
  }
})

test('every built-in profile checks extensionless files even during discovery, and engine exclusions still work', () => {
  const content = `token: ghp_${material}`
  for (const profile of profileNames) {
    const result = scanContent('deploy', content, { ...parseProfile(profile), direct: false })
    expect(result.findings.map(f => f.ruleId)).toEqual(['SC002'])
  }
  expect(scanContent('deploy', content, { exclude: ['SecretGuard'] }).findings).toEqual([])
  expect(scanContent('deploy', content, { disableRules: ['SecretGuard/SC002'] }).findings).toEqual([])
})

test('SC001 requires a nearby literal secret, accepts short-lived and static IDs in either order', () => {
  for (const prefix of ['AKIA', 'ASIA']) {
    const id = prefix + material.slice(0, 16).toUpperCase()
    const content = `AWS_ACCESS_KEY_ID=${id}\r\nAWS_SECRET_ACCESS_KEY=${material}`
    expect(scan(content, '.env')).toMatchObject([{ ruleId: 'SC001', line: 1, column: 19 }])
    expect(ids(JSON.stringify({ secretAccessKey: material, accessKeyId: id }), 'credentials.json')).toEqual(['SC001'])
    expect(ids(id)).toEqual([])
    expect(ids(`${id}\nAWS_SECRET_ACCESS_KEY=` + '${KEY}')).toEqual([])
    expect(ids(`${id}\n${' '.repeat(600)}AWS_SECRET_ACCESS_KEY=${material}`)).toEqual([])
    expect(redactSecrets(content)).not.toContain(id)
    expect(redactSecrets(content)).not.toContain(material)
  }
})

test('SC002, SC004 and SC009 recognize the provider families before generic assignments', () => {
  const families: Record<string, string[]> = {
    SC002: ['ghp_', 'gho_', 'ghu_', 'ghs_', 'github_pat_'],
    SC004: ['sk-proj-', 'sk-', 'sk-ant-', 'sk_live_', 'rk_live_', 'polar_oat_', 'xoxb-', 'xoxp-', 'xoxa-', 'xoxs-', 'AIza'],
    SC009: ['whsec_'],
  }
  for (const [ruleId, prefixes] of Object.entries(families)) {
    for (const prefix of prefixes) {
      const value = prefix + material
      const findings = scan(`\r\n  API_KEY="${value}"`)
      expect(findings).toMatchObject([{ ruleId, line: 2, column: 12, secretFingerprint: digest(value) }])
      expect(JSON.stringify(findings)).not.toContain(material)
    }
  }
  expect(ids('task-some-long-label mask-documentation ghp_short sk_test_' + material)).toEqual([])
  expect(ids(`prefix_sk-${material}`)).toEqual(['SC004'])
})

test('SC003 masks key bodies through the matching footer, including escaped JSON newlines', () => {
  for (const label of ['RSA PRIVATE KEY', 'EC PRIVATE KEY', 'OPENSSH PRIVATE KEY', 'ED25519 PRIVATE KEY', 'PGP PRIVATE KEY BLOCK', 'DSA PRIVATE KEY', 'PRIVATE KEY']) {
    const key = pem(label)
    expect(scan(`header\n${key}`, 'key.pem')).toMatchObject([{ ruleId: 'SC003', line: 2, secretFingerprint: digest(key) }])
    expect(redactSecrets(`prefix ${key} suffix`)).toBe('prefix [REDACTED] suffix')
    expect(redactSecrets(JSON.stringify({ key }))).not.toContain(material)
  }
  expect(ids(pem('PUBLIC KEY'))).toEqual([])
  expect(ids(pem('CERTIFICATE'))).toEqual([])
  expect(ids(pem('RSA PRIVATE KEY').split('\n')[0])).toEqual(['SC003'])
})

test('SC005 inspects database and broker authorities, not hosts, templates, or URL queries', () => {
  const password = material.slice(0, 12) + '@phrase'
  for (const scheme of ['postgres', 'postgresql', 'mysql', 'mongodb', 'mongodb+srv', 'redis', 'rediss', 'amqp', 'amqps']) {
    const url = `${scheme}://svc:${encodeURIComponent(password)}@db.internal:1234/app`
    expect(scan(url)).toMatchObject([{ ruleId: 'SC005', secretFingerprint: digest(password) }])
    expect(redactSecrets(url)).not.toContain(encodeURIComponent(password))
  }
  for (const value of ['${DB_PASSWORD}', '%24%7BPASS%7D', '<password>', 'your_password', 'changeme', 'dummy', 'pass', 'password', 'REPLACE_ME']) {
    expect(ids(`postgres://svc:${value}@host/db`)).toEqual([])
  }
  expect(ids('postgres://db/app?account=user:pass@host')).toEqual([])
  expect(ids('redis://host:6379/0')).toEqual([])
})

test('SC006 checks entropy only for literal sensitive assignments and rejects examples, references and weak strings', () => {
  for (const name of ['API_KEY', 'SECRET_KEY', 'AUTH_TOKEN', 'CLIENT_SECRET', 'PASSWORD', 'db_password', 'clientSecret']) {
    expect(scan(`export ${name} = '${material}'`)).toMatchObject([{ ruleId: 'SC006', secretFingerprint: digest(material) }])
  }
  for (const value of ['${API_KEY}', '$API_KEY', '${{ secrets.API_KEY }}', 'process.env.LONG_LIVED_CREDENTIAL', 'os.environ["CLIENT_SECRET"]',
    'import.meta.env.PUBLIC_API_KEY', 'env("SECRET_KEY")', '<your-password-here>', 'a1B2'.repeat(10), 'abc123', 'not-a-real-password-0123456789',
    ...['EXAMPLE', 'dummy', 'Test', 'placeholder', 'change-me', 'your-key', 'sample', 'fake'].map(part => `${part}_${material}`)]) {
    expect(ids(`API_KEY=${value}`)).toEqual([])
  }
  for (const path of ['.env.example', 'test/production.ts', 'config.sample.json', 'src/auth.test.js']) {
    expect(ids(JSON.stringify({ PASSWORD: material }), path)).toEqual([])
  }
  expect(ids(`REQUEST_ID=${material}\nTEST_API_KEY=${material}\nPASSWORD_HASH=${material}`)).toEqual([])
})

test('SC007 distinguishes a signed bearer credential from a detached or unsigned JWT', () => {
  const jwt = ['eyJ' + material.slice(0, 20), 'eyJ' + material.slice(-16), material].join('.')
  expect(scan(`authorization: bEaReR\t${jwt}`)).toMatchObject([{ ruleId: 'SC007', secretFingerprint: digest(jwt) }])
  expect(ids(jwt)).toEqual([])
  expect(ids('Bearer ' + jwt.slice(0, jwt.lastIndexOf('.') + 1))).toEqual([])
  expect(redactSecrets(jwt)).not.toContain(material)
})

test('SC008 binds the private key to the same service-account object and hashes decoded JSON', () => {
  const key = pem('PRIVATE KEY') + '\n'
  const account = { private_key: key, project_id: 'catalog', type: 'service_account' }
  const document = JSON.stringify({ cloud: [account] }, null, 2)
  expect(scan(document, 'key.json')).toMatchObject([{ ruleId: 'SC008', line: 4, secretFingerprint: digest(key) }])
  expect(redactSecrets(document)).not.toContain(material)
  expect(ids(JSON.stringify({ type: 'service_account', private_key: material }))).toEqual(['SC008'])
  expect(ids(JSON.stringify([{ type: 'service_account' }, { private_key: material }]))).toEqual([])
  expect(ids(JSON.stringify({ type: 'service_account', private_key_id: material, private_key: '${KEY}' }))).toEqual([])
})

test('SC010 is scoped to client files, with INI, registry and netrc syntax', () => {
  for (const [file, content] of [['dir/.npmrc', `//registry.example/:_authToken=${material}`],
    ['.pypirc', `[repository]\npassword = "${material}"`], ['dir\\.netrc', `machine internal login service password ${material}`]]) {
    expect(scan(content, file)).toMatchObject([{ ruleId: 'SC010', secretFingerprint: digest(material) }])
    expect(redactSecrets(content, file)).not.toContain(material)
    expect(ids(content.replace(material, '${REGISTRY_TOKEN}'), file)).toEqual([])
  }
  expect(ids('password = short', 'config.ini')).toEqual([])
})

test('independent credentials on one line have stable distinct fingerprints and baseline entries', () => {
  const first = 'ghp_' + material, second = 'gho_' + material
  const content = `${first} ${second}`
  const findings = scan(content)
  expect(findings.map(f => f.secretFingerprint)).toEqual([digest(first), digest(second)])
  expect(scan(`\n${first}`, 'elsewhere')[0].secretFingerprint).toBe(findings[0].secretFingerprint)
  const filtered = scanContent('settings.conf', content, { ...options, baseline: new Set([findings[0].fingerprint]) })
  expect(filtered.suppressedCount).toBe(1)
  expect(filtered.summary.critical).toBe(1)
})

test('malformed JSON and a disabled SecretGuard do not bypass source protection', () => {
  const broken = scanContent('mcp.json', `{"token":"gho_${material}"`)
  expect(broken.parseError).toBe('Invalid JSON: mcp.json')
  expect(broken.findings.map(f => f.ruleId)).toEqual(['SC002'])
  expect(JSON.stringify(broken)).not.toContain(material)
  const sql = `-- API_KEY=${material}\n-- borea-ignore: DW001 -- tracked ${material}\nCREATE INDEX users_email ON users(email);`
  const result = scanContent('db.sql', sql, { only: ['DDLWatch'] })
  expect(result.findings.find(f => f.ruleId === 'DW001')?.suppressed?.reason).toBe('tracked [REDACTED]')
  expect(secretRedactor(sql)(`credential: ${material}`)).toBe('credential: [REDACTED]')
})

test('contract reports redact paths copied from either input, including compatible changes', () => {
  const spec = (path: string) => JSON.stringify({ openapi: '3.1.0', info: { title: 'People', version: '1.0' },
    paths: { [path]: { get: { responses: { '200': { description: 'OK' } } } } } })
  const result = diffSpecs('old.json', spec('/ghp_' + material), 'new.json', spec('/ghs_' + material))
  expect(result.findings.some(finding => finding.message.includes('[REDACTED]'))).toBe(true)
  expect(JSON.stringify(result.changes)).toContain('[REDACTED]')
  expect(JSON.stringify(result)).not.toContain(material)
})
