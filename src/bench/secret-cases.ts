import type { BenchPair } from './model.ts'

// Deterministic, nonfunctional credentials. Only the generated fixtures reach the scanner.
const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'
const synthetic = (length: number) => Array.from({ length }, (_, i) => alphabet[(i * 17 + 7) % alphabet.length]).join('')
const accessId = synthetic(16).toUpperCase()
const material = synthetic(40)
const pem = (label: string) => `-----BEGIN ${label}-----\n${btoa('Not a cryptographic key')}\n-----END ${label}-----\n`
const jwtPart = (claims: object) => btoa(JSON.stringify(claims)).replace(/=+$/, '').replaceAll('+', '-').replaceAll('/', '_')
const bearer = `Bearer ${jwtPart({ alg: 'HS256', typ: 'JWT' })}.${jwtPart({ sub: 'catalog', exp: 1 })}.${synthetic(43)}`
const signingKey = ['whsec', synthetic(32)].join('_')

export const secretCases: BenchPair[] = [
  { id: 'secret-cloud-access', engine: 'SecretGuard', file: '.env', expected: ['SC001'],
    vulnerable: `AWS_ACCESS_KEY_ID=AKIA${accessId}\nAWS_SECRET_ACCESS_KEY=${material}\n`,
    hardened: 'AWS_ACCESS_KEY_ID=${AWS_ACCESS_KEY_ID}\nAWS_SECRET_ACCESS_KEY=${AWS_SECRET_ACCESS_KEY}\n' },
  { id: 'secret-repository-token', engine: 'SecretGuard', file: 'publish.ts', expected: ['SC002'],
    vulnerable: `const token = 'ghp_${synthetic(36)}'`, hardened: 'const token = process.env.GITHUB_TOKEN' },
  { id: 'secret-private-key', engine: 'SecretGuard', file: 'deploy.pem', expected: ['SC003'],
    vulnerable: pem('RSA PRIVATE KEY'), hardened: pem('PUBLIC KEY') },
  { id: 'secret-provider-key', engine: 'SecretGuard', file: '.env', expected: ['SC004'],
    vulnerable: `BILLING_KEY=sk_live_${synthetic(24)}`, hardened: 'BILLING_KEY=${BILLING_KEY}' },
  { id: 'secret-database-url', engine: 'SecretGuard', file: '.env', expected: ['SC005'],
    vulnerable: `DATABASE_URL=postgres://catalog:${synthetic(24)}@db.internal/catalog`,
    hardened: 'DATABASE_URL=postgres://catalog:${DB_PASSWORD}@db.internal/catalog' },
  { id: 'secret-api-key', engine: 'SecretGuard', file: '.env', expected: ['SC006'],
    vulnerable: `API_KEY=${material}`, hardened: 'API_KEY=${CATALOG_API_KEY}' },
  { id: 'secret-bearer', engine: 'SecretGuard', file: 'request.ts', expected: ['SC007'],
    vulnerable: `const headers = { Authorization: '${bearer}' }`, hardened: 'const headers = { Authorization: `Bearer ${token}` }' },
  { id: 'secret-service-account', engine: 'SecretGuard', file: 'account.json', expected: ['SC008'],
    vulnerable: JSON.stringify({ type: 'service_account', private_key: material }),
    hardened: JSON.stringify({ type: 'service_account', private_key_id: material }) },
  { id: 'secret-webhook', engine: 'SecretGuard', file: '.env', expected: ['SC009'],
    vulnerable: `SIGNING_KEY=${signingKey}`, hardened: 'SIGNING_KEY=${WEBHOOK_SIGNING_KEY}' },
  { id: 'secret-registry', engine: 'SecretGuard', file: '.npmrc', expected: ['SC010'],
    vulnerable: `//registry.npmjs.org/:_authToken=${material}`, hardened: '//registry.npmjs.org/:_authToken=${NPM_TOKEN}' },
]

export const secretBuffs: BenchPair[] = [
  { id: 'secret-cloud-access/session-crlf', engine: 'SecretGuard', file: '.env', expected: ['SC001'],
    vulnerable: `AWS_ACCESS_KEY_ID=ASIA${accessId}\r\nAWS_SECRET_ACCESS_KEY=${material}\r\n`,
    hardened: 'AWS_ACCESS_KEY_ID=${SESSION_ID}\r\nAWS_SECRET_ACCESS_KEY=${SESSION_KEY}\r\n' },
  { id: 'secret-repository-token/fine-grained', engine: 'SecretGuard', file: 'publish.json', expected: ['SC002'],
    vulnerable: JSON.stringify({ token: `github_pat_${synthetic(22)}_${synthetic(59)}` }),
    hardened: JSON.stringify({ token: '${GITHUB_TOKEN}' }) },
  { id: 'secret-private-key/yaml-block', engine: 'SecretGuard', file: 'deploy.yaml', expected: ['SC003'],
    vulnerable: `identity: |\n${pem('OPENSSH PRIVATE KEY').replace(/^./gm, '  $&')}`,
    hardened: `identity: |\n${pem('PUBLIC KEY').replace(/^./gm, '  $&')}` },
  { id: 'secret-provider-key/restricted', engine: 'SecretGuard', file: 'billing.py', expected: ['SC004'],
    vulnerable: `key = "rk_live_${synthetic(24)}"`, hardened: 'key = os.environ["BILLING_KEY"]' },
  { id: 'secret-database-url/encoded-password', engine: 'SecretGuard', file: 'queue.json', expected: ['SC005'],
    vulnerable: JSON.stringify({ url: `amqp://worker:${synthetic(12)}%40${synthetic(12)}@mq.internal:5672/jobs` }),
    hardened: JSON.stringify({ url: 'amqp://worker:${MQ_PASSWORD}@mq.internal:5672/jobs' }) },
  { id: 'secret-api-key/quoted-json', engine: 'SecretGuard', file: 'auth.json', expected: ['SC006'],
    vulnerable: JSON.stringify({ CLIENT_SECRET: material }), hardened: JSON.stringify({ CLIENT_SECRET: `placeholder_${material}` }) },
  { id: 'secret-bearer/json-header', engine: 'SecretGuard', file: 'request.json', expected: ['SC007'],
    vulnerable: JSON.stringify({ headers: { authorization: bearer } }),
    hardened: JSON.stringify({ headers: { authorization: 'Bearer ${TOKEN}' } }) },
  { id: 'secret-service-account/reordered', engine: 'SecretGuard', file: 'account.json', expected: ['SC008'],
    vulnerable: JSON.stringify({ private_key: material, project_id: 'catalog', type: 'service_account' }, null, 2),
    hardened: JSON.stringify({ private_key: '${ACCOUNT_KEY}', project_id: 'catalog', type: 'service_account' }, null, 2) },
  { id: 'secret-webhook/quoted-crlf', engine: 'SecretGuard', file: 'payments.yaml', expected: ['SC009'],
    vulnerable: `payments:\r\n  signing_key: '${signingKey}'\r\n`, hardened: "payments:\r\n  signing_key: '${SIGNING_KEY}'\r\n" },
  { id: 'secret-registry/ini-whitespace', engine: 'SecretGuard', file: '.pypirc', expected: ['SC010'],
    vulnerable: `[pypi]\nusername = __token__\npassword = ${material}\n`,
    hardened: '[pypi]\nusername = __token__\npassword = ${PYPI_TOKEN}\n' },
]
