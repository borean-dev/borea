import { expect, test } from 'bun:test'
import { fixContent, scanContent, type EngineName } from '../src/core/index.ts'
import { encodeJwt } from '../src/vendor/jwtlint/jwt.ts'
import { scan as scanMcpLock } from '../src/vendor/mcpguard/index.ts'

const stamp = 1_900_000_000
const jwtClaims = { iss: 'https://login.example.test', aud: 'catalog', iat: stamp, exp: stamp + 300 }
const mcpManifest = (description: string) => JSON.stringify({ tools: [{ name: 'lookup', description, inputSchema: { type: 'object' } }] })
const webhookConfig = {
  provider: 'github', verify: true, algorithm: 'sha256', signingSecret: '${WEBHOOK_SECRET}',
  idempotency: true, maxBodyBytes: 262144, callbackAllowlist: ['api.example.test'],
}
const cspPolicy = "default-src 'none'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; upgrade-insecure-requests"
const cspHeaders = {
  'Content-Security-Policy': cspPolicy,
  'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
  'X-Content-Type-Options': 'nosniff',
}
const oauthClient = {
  client_id: 'catalog', client_type: 'public', grant_types: ['authorization_code'], response_types: ['code'],
  code_challenge_method: 'S256', token_endpoint_auth_method: 'none', use_state: true,
  redirect_uris: ['https://app.example.test/callback'],
}
const jwk = { kty: 'EC', crv: 'P-256', kid: 'fixture', use: 'sig', alg: 'ES256', x: 'AA', y: 'AA' }
const nginxSecurity = 'server { server_tokens off; client_max_body_size 1m; }'

interface AuditCase { engine: EngineName; file: string; rule: string; bad: string; good: string }
const cases: AuditCase[] = [
  { engine: 'PGSec', file: 'pg_hba.conf', rule: 'PG001',
    bad: 'hostssl all all 192.0.2.0/24 trust', good: 'hostssl all all 192.0.2.0/24 scram-sha-256' },
  { engine: 'PGSec', file: 'postgresql.conf', rule: 'PG005', bad: 'ssl = off', good: 'ssl = on' },
  { engine: 'PGSec', file: 'permissions.sql', rule: 'PG011',
    bad: 'ALTER ROLE app SUPERUSER;', good: 'ALTER ROLE app NOSUPERUSER;' },
  { engine: 'MCPGuard', file: 'mcp-tools.json', rule: 'MG003',
    bad: mcpManifest('Find matching re\u200bcords.'), good: mcpManifest('Find matching records.') },
  { engine: 'LLMGate', file: 'catalog-prompt.json', rule: 'LG001',
    bad: JSON.stringify({ system_prompt: 'Summarize {{user_input}}.' }),
    good: JSON.stringify({ system_prompt: 'Summarize documents. Refuse out-of-scope requests.' }) },
  { engine: 'NginxSec', file: 'nginx.conf', rule: 'NG007',
    bad: nginxSecurity.replace('tokens off', 'tokens on'), good: nginxSecurity },
  { engine: 'WebhookSec', file: 'webhook-config.json', rule: 'WH003',
    bad: JSON.stringify({ ...webhookConfig, verify: false }), good: JSON.stringify(webhookConfig) },
  { engine: 'CSPForge', file: 'site.csp', rule: 'CS001',
    bad: "Content-Security-Policy: default-src 'self'; script-src 'unsafe-inline'",
    good: Object.entries(cspHeaders).map(([key, value]) => `${key}: ${value}`).join('\r\n') },
  { engine: 'CORSGate', file: 'site.cors', rule: 'CG001',
    bad: 'Access-Control-Allow-Origin: *\r\nAccess-Control-Allow-Credentials: true',
    good: 'Access-Control-Allow-Origin: https://app.example.test\r\nAccess-Control-Allow-Credentials: true\r\nVary: Origin' },
  { engine: 'JWTLint', file: 'token.jwt', rule: 'JL005',
    bad: encodeJwt({ alg: 'RS256' }, { iss: jwtClaims.iss, aud: jwtClaims.aud }),
    good: encodeJwt({ alg: 'RS256' }, jwtClaims) },
  { engine: 'JWTLint', file: 'jwks.json', rule: 'JL009',
    bad: JSON.stringify({ keys: [{ ...jwk, d: 'not-a-real-private-key' }] }), good: JSON.stringify({ keys: [jwk] }) },
  { engine: 'JWTLint', file: 'jwt-config.json', rule: 'JL014',
    bad: JSON.stringify({ algorithms: ['RS256', 'ES256'] }), good: JSON.stringify({ algorithms: ['RS256'] }) },
  { engine: 'OAuthLint', file: 'oauth-client.json', rule: 'OA003',
    bad: JSON.stringify({ ...oauthClient, code_challenge_method: 'plain' }), good: JSON.stringify(oauthClient) },
  { engine: 'OAuthLint', file: 'authorization-url.txt', rule: 'OA006',
    bad: 'https://login.example.test/authorize?response_type=code&code_challenge=fixture&code_challenge_method=S256',
    good: 'https://login.example.test/authorize?response_type=code&code_challenge=fixture&code_challenge_method=S256&state=fixture' },
]

for (const { engine, file, rule, bad, good } of cases) {
  test(`${engine} detects ${rule} and accepts the hardened ${file}`, () => {
    const options = { only: [engine] }
    const badResult = scanContent(file, bad, options)
    expect(badResult.parseError).toBeUndefined()
    expect(badResult.findings).toContainEqual(expect.objectContaining({ ruleId: rule, engine, file }))
    const cleanResult = scanContent(file, good, options)
    expect(cleanResult.parseError).toBeUndefined()
    expect(cleanResult.findings).toEqual([])
  })
}

test('WebhookSec distinguishes a signature comparison from unrelated comparisons in the same file', () => {
  const handler = [
    "const signature = req.headers.get('webhook-signature');",
    "const expected = createHmac('sha256', signingKey).update(rawBody).digest('hex');",
    "if (provider === 'signed-integration') recordEvent();",
    'if (digest === duplicate.digest) return respond(200);',
    'if (signature === expected) respond(200);',
    'if (received === expected) respond(200);',
  ].join('\n')
  const audit = scanContent('handler.ts', handler, { only: ['WebhookSec'] })
  expect(audit.findings.filter(f => f.ruleId === 'WH001').map(f => f.line)).toEqual([5, 6])
})

test('JWTLint finds a compact token in a header file without printing the token', () => {
  const token = encodeJwt({ alg: 'RS256' }, { iss: jwtClaims.iss, aud: jwtClaims.aud })
  const report = scanContent('request.txt', `Accept: application/json\nAuthorization: Bearer ${token}\nUser-Agent: example\n`, { only: ['JWTLint'] })
  expect(report.findings).toContainEqual(expect.objectContaining({ ruleId: 'JL005', line: 2 }))
  expect(JSON.stringify(report)).not.toContain(token)
})

test('Nginx rule-scoped fix keeps comments and protocols and does not replace routing or directory policy', () => {
  const options = { only: ['NginxSec'] as const }
  const source = 'server {\r\n  server_tokens on; # version banner\r\n  client_max_body_size 1m;\r\n' +
    '  ssl_protocols TLSv1 TLSv1.2; # compatibility reviewed separately\r\n' +
    '  location /list/ { autoindex on; }\r\n}\r\n'
  const result = fixContent('nginx.conf', source, options)
  expect(result.appliedRules.toSorted()).toEqual(['NG005', 'NG007'])
  expect(result.fixed).toBe(source.replace('tokens on;', 'tokens off;').replace('TLSv1 TLSv1.2', 'TLSv1.2'))
  expect(scanContent('nginx.conf', result.fixed, options).findings.map(f => f.ruleId)).toEqual(['NG008'])
})

test('Nginx fix does not guess a modern protocol or override a waived directive', () => {
  const source = 'server {\n  # borea-ignore: NG007 -- Public banner policy\n  server_tokens on;\n  client_max_body_size 1m;\n  ssl_protocols TLSv1;\n}\n'
  const options = { only: ['NginxSec'] as const }
  expect(scanContent('nginx.conf', source, options).findings).toContainEqual(expect.objectContaining({
    ruleId: 'NG007', suppressed: expect.objectContaining({ reason: 'Public banner policy' }),
  }))
  const result = fixContent('nginx.conf', source, options)
  expect(result.fixed).toBe(source)
  expect(result.appliedRules).toEqual([])
})

test('MCP fix removes literal and escaped controls without reserializing a manifest', () => {
  const source = '{\r\n  "tools": [{ "name": "lookup", "description": "Find re\\u200bcords\u200f.", "inputSchema": {} }]\r\n}\r\n'
  const options = { only: ['MCPGuard'] as const }
  const result = fixContent('mcp-tools.json', source, options)
  expect(result.appliedRules).toEqual(['MG003'])
  expect(result.fixed).toBe(source.replace('\\u200b', '').replace('\u200f', ''))
  expect(scanContent('mcp-tools.json', result.fixed, options).findings).toEqual([])
})

test('MCP fix refuses to collapse a key onto an existing one', () => {
  const source = '{"tools":[{"name":"lookup","description":"Find records.","description\\u200b":"Find items."}]}'
  const options = { only: ['MCPGuard'] as const, direct: false }
  expect(scanContent('mcp-tools.json', source, options).findings).toContainEqual(expect.objectContaining({ ruleId: 'MG003' }))
  expect(fixContent('mcp-tools.json', source, options).changed).toBe(false)
})

test('MCP lock scan still finds pinned schema differences', async () => {
  const { lock } = await scanMcpLock(mcpManifest('Find matching records.'))
  const result = await scanMcpLock(mcpManifest('Locate matching records.'), lock)
  expect(result.findings).toContainEqual(expect.objectContaining({ ruleId: 'MG013', tool: 'lookup' }))
})

const headerConfigCases = [
  ['vercel.json', (headers: Record<string, string>) => JSON.stringify({
    headers: [{ source: '/(.*)', headers: Object.entries(headers).map(([key, value]) => ({ key, value })) }],
  })],
  ['netlify.toml', (headers: Record<string, string>) => {
    const entries = Object.entries(headers).map(([key, value]) => `  "${key}" = """${value}"""`).join('\n')
    return `[[headers]]\nfor = "/*"\n[headers.values]\n${entries}\n`
  }],
  ['nginx.conf', (headers: Record<string, string>) => {
    const entries = Object.entries(headers).map(([key, value]) => `  add_header ${key} "${value}" always;`).join('\n')
    return `server {\n${entries}\n}\n`
  }],
] as const

for (const [file, source] of headerConfigCases) {
  test(`CSPForge reads header definitions from ${file}, not unrelated settings`, () => {
    const options = { only: ['CSPForge'] as const }
    const weak = { ...cspHeaders, 'Content-Security-Policy': `${cspPolicy}; script-src-attr 'unsafe-inline'` }
    expect(scanContent(file, source(weak), options).findings).toContainEqual(expect.objectContaining({ ruleId: 'CS001' }))
    expect(scanContent(file, source(cspHeaders), options).findings).toEqual([])
    expect(scanContent(file, source({ 'Cache-Control': 'max-age=60' }), options).findings).toEqual([])
  })
}

test('CSPForge reports a missing enforcing policy in an observed response', () => {
  const result = scanContent('site.csp', 'HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n', { only: ['CSPForge'] })
  expect(result.findings).toContainEqual(expect.objectContaining({ ruleId: 'CS016' }))
})

test('JWTLint audits static verifier options, not code comments or string snippets', () => {
  const marker = "jwt.verify(token, key, { algorithms: ['RS256', 'ES256'] })"
  const source = `// ${marker}\nconst text = ${JSON.stringify(marker)};\n${marker};\n`
  const options = { only: ['JWTLint'] as const }
  const result = scanContent('verify.ts', source, options)
  expect(result.findings.map(({ ruleId, line }) => ({ ruleId, line }))).toEqual([{ ruleId: 'JL014', line: 3 }])
  expect(scanContent('verify.ts', source.replace(`${marker};`, "jwt.verify(token, key, { algorithms: ['RS256'] });"), options).findings).toEqual([])
})

test('application findings and parse errors do not echo credential-bearing source', () => {
  const secret = 'fixture-not-a-secret-lyp6jd'
  const malformed = scanContent('catalog-prompt.json', `{"system_prompt": ${secret}}`, { only: ['LLMGate'] })
  expect(malformed.parseError).toBeDefined()
  const csp = scanContent('site.csp', `Content-Security-Policy: img-src http://app.example.test/${secret}`, { only: ['CSPForge'] })
  expect(csp.findings).toContainEqual(expect.objectContaining({ ruleId: 'CS011' }))
  const jwt = scanContent('jwt-config.json', JSON.stringify({ algorithms: ['RS256', secret] }), { only: ['JWTLint'] })
  expect(jwt.findings).toContainEqual(expect.objectContaining({ ruleId: 'JL014' }))
  const oauth = scanContent('oauth-client.json', JSON.stringify({ ...oauthClient, code_challenge_method: secret }), { only: ['OAuthLint'] })
  expect(oauth.findings).toContainEqual(expect.objectContaining({ ruleId: 'OA003' }))
  expect(JSON.stringify([malformed, csp, jwt, oauth])).not.toContain(secret)
})
