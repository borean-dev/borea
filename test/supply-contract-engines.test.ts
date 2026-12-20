import { describe, expect, test } from 'bun:test'
import { diffSpecs, fixContent, scanContent, type EngineName } from '../src/core/index.ts'
import { buildCleanLeafPem, ruleSamplePem } from '../src/vendor/certlint/fixtures.ts'
import { example as sbomExample } from '../src/vendor/sbomvuln/examples.ts'

const now = new Date('2026-02-16T00:00:00Z')

function auditOptions(engine: EngineName) {
  return { only: [engine], now }
}

const cdn = 'https://cdn.example.test/v1.2.3/app.js'
const pin = 'sha384-E2J3W2wFgNiFy3OZtJdyZ0gkzUXtYvyqaRyTN2kwGNhun9WJCN0jWqs2DZQyHusf'
const html = `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src https://cdn.example.test">\n<script src="${cdn}"></script>\n`
const supplyOptions = { ...auditOptions('SRIHash'), sriAllowedHosts: ['cdn.example.test'] }

describe('supply and configuration engines', () => {
  test('SRIHash flags missing integrity; inserts the digest only for exact supplied bytes', () => {
    const findings = scanContent('index.html', html, supplyOptions).findings
    expect(findings.map(f => [f.ruleId, f.line])).toEqual([['SR001', 2]])
    expect(fixContent('index.html', html, supplyOptions).changed).toBe(false)
    const good = html.replace(`src="${cdn}">`, `src="${cdn}" integrity="${pin}" crossorigin="anonymous">`)
    const sriAssets = { [cdn]: new TextEncoder().encode('console.log("hello")') }
    const fixed = fixContent('index.html', html, { ...supplyOptions, sriAssets })
    expect(fixed.fixed).toBe(good)
    expect(fixed.appliedRules).toEqual(['SR001'])
    expect(scanContent('index.html', good, supplyOptions).findings).toEqual([])
    const credentials = html.replace(`src="${cdn}">`, `src="${cdn}" crossorigin="use-credentials">`)
    expect(fixContent('index.html', credentials, { ...supplyOptions, sriAssets }).fixed).toBe(credentials)
  })

  test('SBOMVuln locates a high-severity vulnerability missing its triage decision', () => {
    const { broken, fixed } = sbomExample('SB010')
    const source = JSON.stringify(broken, null, 2)
    const findings = scanContent('inventory.json', source, auditOptions('SBOMVuln')).findings
    const finding = findings.find(f => f.ruleId === 'SB010')
    expect(finding?.severity).toBe('critical')
    expect(finding && source.split('\n')[finding.line - 1]).toContain('CVE-2025-12345')
    expect(scanContent('inventory.json', JSON.stringify(fixed), auditOptions('SBOMVuln')).findings).toEqual([])
  })

  test('LicGuard applies the actual license policy to npm dependency releases', () => {
    const lock = (license: string) => JSON.stringify({
      name: 'application', lockfileVersion: 3, packages: {
        '': { dependencies: { widget: '1.0.0' } },
        'node_modules/widget': { version: '1.0.0', license },
      },
    }, null, 2)
    const findings = scanContent('nested/package-lock.json', lock('AGPL-3.0-only'), auditOptions('LicGuard')).findings
    expect(findings.map(f => f.ruleId)).toEqual(['license-policy'])
    expect(findings[0].message).toContain('application → widget@1.0.0')
    expect(scanContent('nested/package-lock.json', lock('Apache-2.0'), auditOptions('LicGuard')).findings).toEqual([])
  })

  test('LicGuard checks Go, Poetry, Composer, and Bundler releases with provided license metadata', () => {
    const options = { ...auditOptions('LicGuard'), licenseMetadata: {
      'example.test/mod@v1.2.3': 'MIT', 'py-demo@1.2.3': 'MIT', 'php/widget@1.2.3': 'MIT', 'gem-demo@1.2.3': 'MIT',
    } }
    const rows = {
      'go.sum': 'example.test/mod v1.2.3 h1:YWJjZA==\nexample.test/mod v1.2.3/go.mod h1:YWJjZA==\n',
      'poetry.lock': '[[package]]\nname = "py-demo"\nversion = "1.2.3"\n\n[package.dependencies]\nrequests = "*"\n',
      'composer.lock': '{"packages":[{"name":"php/widget","version":"1.2.3"}],"packages-dev":[]}',
      'Gemfile.lock': 'GEM\n  remote: https://example.test/\n  specs:\n    gem-demo (1.2.3)\n      subdependency (>= 1)\n\nDEPENDENCIES\n  gem-demo\n',
    }
    for (const [file, content] of Object.entries(rows)) {
      expect(scanContent(file, content, auditOptions('LicGuard')).findings.map(f => f.ruleId)).toEqual(['license-policy'])
      expect(scanContent(file, content, options).findings).toEqual([])
    }
  })

  test('CertLint flags a certificate that expired before the audit time', () => {
    const bad = `\n${ruleSamplePem('CL002', now.getTime())}`
    const findings = scanContent('server.pem', bad, auditOptions('CertLint')).findings
    expect(findings.map(f => [f.ruleId, f.line])).toContainEqual(['CL002', 2])
    expect(scanContent('server.pem', buildCleanLeafPem(now.getTime()), auditOptions('CertLint')).findings).toEqual([])
  })

  test('CronLint reports invalid schedules without changing deployment-local defaults', () => {
    const options = auditOptions('CronLint')
    const bad = 'CRON_TZ=UTC\n61 4 * * * /bin/backup\n'
    expect(scanContent('backup.cron', bad, options).findings.map(f => [f.ruleId, f.line])).toEqual([['CL001', 2]])
    expect(scanContent('backup.cron', bad.replace('61', '15'), options).findings).toEqual([])
    const implicit = '15 4 * * * /bin/backup\n'
    expect(scanContent('backup.cron', implicit, options).findings.map(f => f.ruleId)).toEqual(['CL011'])
    expect(fixContent('backup.cron', implicit, options).fixed).toBe(implicit)
  })

  test('CronLint reads timer schedules and CronJob properties at their source lines', () => {
    const options = auditOptions('CronLint')
    const timer = '[Timer]\nOnCalendar=*-*-* 04:60:00 UTC\n'
    expect(scanContent('backup.timer', timer, options).findings.map(f => [f.ruleId, f.line])).toEqual([['CL001', 2]])
    expect(scanContent('backup.timer', timer.replace(':60:', ':15:'), options).findings).toEqual([])
    const job = "apiVersion: batch/v1\nkind: CronJob\nmetadata:\n  name: backup\nspec:\n  schedule: '15 4 * * *'\n  timeZone: UTC\n"
    expect(scanContent('backup.yaml', job, options).findings.map(f => [f.ruleId, f.line])).toEqual([['CL010', 6]])
    expect(scanContent('backup.yaml', `${job}  startingDeadlineSeconds: 120\n`, options).findings).toEqual([])
  })

  test('CronLint pins the existing GitHub schedule default without modifying the expression or CRLF', () => {
    const options = auditOptions('CronLint'), file = '.github/workflows/backup.yml'
    const source = "on:\r\n  schedule:\r\n    - cron: '15 4 * * *' # backup\r\njobs:\r\n  backup:\r\n    runs-on: ubuntu-latest\r\n    steps:\r\n      - run: echo backup\r\n"
    expect(scanContent(file, source, options).findings.map(f => f.ruleId)).toEqual(['CL011'])
    const fixed = fixContent(file, source, options)
    expect(fixed.appliedRules).toEqual(['CL011'])
    expect(fixed.fixed).toBe(source.replace('jobs:', "      timezone: 'UTC'\r\njobs:"))
    expect(scanContent(file, fixed.fixed, options).findings).toEqual([])
  })

  test('EnvGuard detects production debug and validates Compose references against the provided contract', () => {
    const options = auditOptions('EnvGuard')
    const dotenv = 'NODE_ENV=production\nDEBUG=true\n'
    expect(scanContent('.env.production', dotenv, options).findings.map(f => f.ruleId)).toEqual(['EG010'])
    expect(scanContent('.env.production', dotenv.replace('true', 'false'), options).findings).toEqual([])
    const compose = 'services:\n  app:\n    image: "example.test/app:${APP_VERSION}"\n'
    const file = 'docker-compose.yml'
    expect(scanContent(file, compose, { ...options, envContract: 'PORT=8080\n' }).findings.map(f => [f.ruleId, f.line])).toEqual([['EG013', 3]])
    expect(scanContent(file, compose, { ...options, envContract: 'APP_VERSION=1.2.3\n' }).findings).toEqual([])
  })

  test('EnvGuard flags secret-like data in a Kubernetes ConfigMap', () => {
    const options = auditOptions('EnvGuard')
    const config = 'apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: app-config\ndata:\n  API_TOKEN: placeholder\n'
    expect(scanContent('config.yaml', config, options).findings.map(f => [f.ruleId, f.line])).toEqual([['EG014', 6]])
    expect(scanContent('config.yaml', config.replace('API_TOKEN: placeholder', 'APP_MODE: production'), options).findings).toEqual([])
  })

  test('DMARCLint accepts DNS answer text with adjacent TXT chunks and detects absent policies', () => {
    const options = auditOptions('DMARCLint'), file = 'example.test.zone'
    const origin = '$ORIGIN example.test.\n'
    const zone = origin + [
      'example.test. IN TXT "v=spf1 -all"',
      '_dmarc.example.test. IN TXT "v=DMARC1; p=reject; " "adkim=s; aspf=s; rua=mailto:reports@example.test"',
      '_mta-sts.example.test. IN TXT "v=STSv1; id=2026021601"',
      '_smtp._tls.example.test. IN TXT "v=TLSRPTv1; rua=mailto:tls@example.test"',
    ].join('\n')
    expect(scanContent(file, zone.replace('-all', '+all'), options).findings.map(f => [f.ruleId, f.line])).toEqual([['DM001', 2]])
    expect(scanContent(file, zone, options).findings).toEqual([])
    expect(scanContent(file, origin, options).findings.map(f => f.ruleId)).toEqual(['DM007', 'DM014'])
  })
})

describe('contract comparisons', () => {
  test('SpecDiff finds removed responses across JSON and YAML and retains compatible additions', () => {
    const before = JSON.stringify({ openapi: '3.0.3', info: { title: 'Pets', version: '1.0.0' }, paths: {
      '/pets': { get: { responses: { '200': { description: 'OK' } } } },
    } })
    const after = `openapi: '3.0.3'\ninfo: {title: Pets, version: '1.1.0'}\npaths:\n  /pets:\n    get:\n      responses:\n        '200': {description: OK}\n`
    const bad = diffSpecs('old.json', before, 'new.yaml', after.replace("'200'", "'204'"))
    expect(bad.engine).toBe('SpecDiff')
    expect(bad.findings.map(f => [f.ruleId, f.severity, f.line])).toContainEqual(['SD007', 'high', 4])
    const good = diffSpecs('old.json', before, 'new.yaml', `${after}  /status:\n    get:\n      responses:\n        '200': {description: OK}\n`)
    expect(good.findings).toEqual([])
    expect(good.changes).toContainEqual(expect.objectContaining({ rule: 'SD016' }))
    expect(scanContent('api.yaml', after, auditOptions('SpecDiff')).findings).toEqual([])
  })

  test('ProtoDiff distinguishes an incompatible wire change from addition on a fresh tag', () => {
    const before = 'syntax = "proto3";\nmessage Pet {\n  string name = 1;\n}\n'
    const bad = diffSpecs('old.proto', before, 'new.proto', before.replace('string name', 'int32 name'))
    expect(bad.engine).toBe('ProtoDiff')
    expect(bad.findings.map(f => [f.ruleId, f.severity, f.line])).toEqual([['PD004', 'high', 3]])
    const good = diffSpecs('old.proto', before, 'new.proto', before.replace('}', '  string owner = 2;\n}'))
    expect(good.findings).toEqual([])
    expect(good.changes).toContainEqual(expect.objectContaining({ path: 'Pet.owner #2', severity: 'compatible' }))
    expect(scanContent('new.proto', before, auditOptions('ProtoDiff')).findings).toEqual([])
  })

  test('invalid contracts surface parse diagnostics instead of fabricated findings', () => {
    expect(() => diffSpecs('old.proto', 'message Pet {}', 'new.proto', 'message Pet {\n  string name =')).toThrow(/Protobuf contract at line 2/)
    expect(() => diffSpecs('old.json', '{"openapi":"3.0.3","paths":{}}', 'new.yaml', 'openapi: [')).toThrow(/OpenAPI contract/)
    expect(() => diffSpecs('old.proto', '', 'new.yaml', '')).toThrow(/two OpenAPI documents or two .proto files/)
  })
})
