import { buildCleanLeafPem, ruleSamplePem } from '../vendor/certlint/fixtures.ts'
import type { BenchPair } from './model.ts'

const checkout = 'actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683'
function workflow(event: string, step: string, permissions = '  contents: read', runner = 'ubuntu-latest'): string {
  return `name: Review repository metadata
on: ${event}
permissions:
${permissions}
jobs:
  review:
    runs-on: ${runner}
    timeout-minutes: 10
    steps:
${step}
`
}
const checkoutStep = `      - uses: ${checkout}
        with:
          persist-credentials: false`
const noteStep = '      - run: echo "Metadata review"'

const cdn = 'https://cdn.example.test'
const scriptPath = '/ui/1.2.3/app.js'
const stylePath = '/ui/1.2.3/app.css'
const cssPin = 'sha384-Ux2l80J5BkryXlowhOxFFFjj4yrrrVN3M3Vequ72thipSCX9aemfyZUhtT8A/+zl'
function page(asset: string): string {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'self' ${cdn}; style-src ${cdn}">
  <title>Service status</title>
  ${asset}
</head>
<body><h1>Service status</h1></body>
</html>
`
}
const stylesheet = `<link rel="stylesheet" href="${cdn}${stylePath}">`
const pinnedStyle = `<link rel="stylesheet" href="${cdn}${stylePath}" integrity="${cssPin}" crossorigin="anonymous">`

function json(value: unknown): string {
  return `${JSON.stringify(value, null, 2)}\n`
}
const packageMetadata = {
  type: 'library', name: '@beacon/codec', 'bom-ref': 'codec', version: '2.0.1',
  purl: 'pkg:npm/%40beacon/codec@2.0.1',
  licenses: [{ license: { id: 'MIT' } }],
}
const supplier = { name: 'Beacon Labs' }
const hashes = [{ alg: 'SHA-256', content: '42c14be647e9c0542d2df2d98ca08b4bcfe9cb7d34625d60b91e0b43f0127592' }]
function inventory(omit?: 'supplier' | 'timestamp' | 'purl'): string {
  const { purl, ...component } = packageMetadata
  return json({
    bomFormat: 'CycloneDX', specVersion: '1.5', version: 1,
    serialNumber: 'urn:uuid:1c01f34a-c15d-4745-b925-75bb5df6b7c1',
    metadata: {
      timestamp: omit === 'timestamp' ? undefined : '2026-12-18T10:15:00Z',
      authors: [{ name: 'Release Engineering' }],
      tools: { components: [{ type: 'application', name: 'Beacon Builder', version: '1.3.1' }] },
      component: { type: 'application', name: 'Beacon Dashboard', 'bom-ref': 'dashboard', version: '1.0.0', supplier },
    },
    components: [{ ...component, purl: omit === 'purl' ? undefined : purl, supplier: omit === 'supplier' ? undefined : supplier, hashes }],
    dependencies: [{ ref: 'dashboard', dependsOn: ['codec'] }, { ref: 'codec', dependsOn: [] }],
  })
}
const fullInventory = inventory()

function npmLock(name: string, license: string): string {
  return json({
    name: 'beacon-dashboard', version: '1.0.0', lockfileVersion: 3, requires: true,
    packages: {
      '': { name: 'beacon-dashboard', version: '1.0.0', dependencies: { [name]: '2.1.0' } },
      [`node_modules/${name}`]: { version: '2.1.0', license },
    },
  })
}
function composerLock(name: string, license: string): string {
  return json({ packages: [{ name, version: '1.4.2', license: [license] }], 'packages-dev': [] })
}

// These builders emit deterministic parser fixtures, not usable TLS credentials.
const auditDate = Date.parse('2026-12-20T00:00:00Z')
const publicLeaf = buildCleanLeafPem(auditDate)

function job(schedule: string, zone = 'UTC'): string {
  return `CRON_TZ=${zone}\n${schedule} /usr/local/bin/export-ledger\n`
}

const spf = '@ 300 IN TXT "v=spf1 ip4:192.0.2.24 -all"'
const dmarc = '_dmarc 300 IN TXT "v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s; rua=mailto:reports@example.test"'
const zone = `$ORIGIN example.test.
${spf}
${dmarc}
_mta-sts 300 IN TXT "v=STSv1; id=2026121801"
_smtp._tls 300 IN TXT "v=TLSRPTv1; rua=mailto:tls@example.test"
`

type Operation = { get: { responses: Record<string, { description: string }>; parameters?: readonly unknown[] } }
function api(paths: Record<string, Operation>): string {
  return json({ openapi: '3.0.3', info: { title: 'Beacon Catalog', version: '1.0.0' }, paths })
}
const listAssets: Operation = { get: { responses: { 200: { description: 'Assets listed' }, 503: { description: 'Catalog unavailable' } } } }
const status: Operation = { get: { responses: { 200: { description: 'Catalog online' } } } }
const assets = api({ '/assets': listAssets })
const withStatus = api({ '/assets': listAssets, '/status': status })
const cursor = { name: 'cursor', in: 'query', schema: { type: 'string' } }
function assetMessage(fields: string): string {
  return `syntax = "proto3";
package beacon.catalog.v1;

message Asset {
${fields}
}
`
}
const stableField = '  string id = 1;'
const assetProto = assetMessage(stableField)

export const supplyCases: readonly BenchPair[] = [
  {
    id: 'gha-mutable-checkout', engine: 'GHALint', file: '.github/workflows/review.yml', expected: ['GA003'],
    vulnerable: workflow('push', checkoutStep.replace(checkout, 'actions/checkout@v4')),
    hardened: workflow('push', checkoutStep),
  },
  {
    id: 'gha-target-token-scope', engine: 'GHALint', file: '.github/workflows/pr-metadata.yml', expected: ['GA017'],
    vulnerable: workflow('pull_request_target', noteStep, '  contents: read\n  packages: write'),
    hardened: workflow('pull_request_target', noteStep),
  },
  {
    id: 'gha-target-runner-isolation', engine: 'GHALint', file: '.github/workflows/pr-review.yml', expected: ['GA008'],
    vulnerable: workflow('pull_request_target', noteStep, '  contents: read', 'self-hosted'),
    hardened: workflow('pull_request_target', noteStep),
  },
  {
    id: 'gha-checkout-credential-retention', engine: 'GHALint', file: '.github/workflows/source-review.yml', expected: ['GA010'],
    vulnerable: workflow('push', checkoutStep.replace('persist-credentials: false', 'persist-credentials: true')),
    hardened: workflow('push', checkoutStep),
  },
  {
    id: 'sri-unpinned-cdn-script', engine: 'SRIHash', file: 'status.html', expected: ['SR001', 'SR014'],
    vulnerable: page(`${pinnedStyle}\n  <script src="${cdn}${scriptPath}" defer></script>`),
    hardened: page(`${pinnedStyle}\n  <script src="${scriptPath}" defer></script>`).replace(`script-src 'self' ${cdn}`, "script-src 'self'"),
  },
  {
    id: 'sri-missing-stylesheet-integrity', engine: 'SRIHash', file: 'dashboard.html', expected: ['SR002'],
    vulnerable: page(stylesheet), hardened: page(pinnedStyle),
  },
  {
    id: 'sri-payment-sha256-only', engine: 'SRIHash', file: 'checkout.html', expected: ['SR007'],
    vulnerable: page(pinnedStyle.replace(cssPin, 'sha256-QsFL5kfpwFLS347YylLVBrObfLr1VpC58BK49rPPAS4=')).replaceAll('Service status', 'Payment status'),
    hardened: page(pinnedStyle).replaceAll('Service status', 'Payment status'),
  },
  {
    id: 'sbom-missing-supplier', engine: 'SBOMVuln', file: 'release.cdx.json', expected: ['SB001'],
    vulnerable: inventory('supplier'), hardened: fullInventory,
  },
  {
    id: 'sbom-missing-timestamp', engine: 'SBOMVuln', file: 'build.cdx.json', expected: ['SB002'],
    vulnerable: inventory('timestamp'), hardened: fullInventory,
  },
  {
    id: 'sbom-missing-package-identity', engine: 'SBOMVuln', file: 'dependencies.cdx.json', expected: ['SB003'],
    vulnerable: inventory('purl'), hardened: fullInventory,
  },
  {
    id: 'license-agpl-service-dependency', engine: 'LicGuard', file: 'dashboard/package-lock.json', expected: ['license-policy'],
    vulnerable: npmLock('hosted-report-renderer', 'AGPL-3.0-only'),
    hardened: npmLock('simple-report-renderer', 'Apache-2.0'),
  },
  {
    id: 'license-gpl-distributed-client', engine: 'LicGuard', file: 'client/package-lock.json', expected: ['license-policy'],
    vulnerable: npmLock('full-text-index', 'GPL-3.0-only'),
    hardened: npmLock('local-text-index', 'BSD-3-Clause'),
  },
  {
    id: 'license-composer-unasserted', engine: 'LicGuard', file: 'backend/composer.lock', expected: ['license-policy'],
    vulnerable: composerLock('beacon/metadata-reader', 'NOASSERTION'),
    hardened: composerLock('beacon/metadata-reader', 'MIT'),
  },
  {
    id: 'cert-expired-leaf', engine: 'CertLint', file: 'ingress/leaf.pem', expected: ['CL002'],
    vulnerable: ruleSamplePem('CL002', auditDate), hardened: publicLeaf,
  },
  {
    id: 'cert-sha1-signature', engine: 'CertLint', file: 'service/leaf.pem', expected: ['CL006'],
    vulnerable: ruleSamplePem('CL006', auditDate), hardened: publicLeaf,
  },
  {
    id: 'cert-key-in-public-bundle', engine: 'CertLint', file: 'ingress/public-chain.pem', expected: ['CL001'],
    vulnerable: ruleSamplePem('CL001', auditDate), hardened: publicLeaf,
  },
  {
    id: 'cron-february-thirtieth', engine: 'CronLint', file: 'billing.cron', expected: ['CL001'],
    vulnerable: job('15 4 30 2 *'), hardened: job('15 4 1 3 *'),
  },
  {
    id: 'cron-spring-forward-gap', engine: 'CronLint', file: 'overnight.cron', expected: ['CL002'],
    vulnerable: job('15 2 * * *', 'America/New_York'), hardened: job('15 3 * * *', 'America/New_York'),
  },
  {
    id: 'cron-fall-back-replay', engine: 'CronLint', file: 'settlement.cron', expected: ['CL003'],
    vulnerable: job('45 1 * * *', 'America/New_York'), hardened: job('45 3 * * *', 'America/New_York'),
  },
  {
    id: 'dns-spf-permissive-fallback', engine: 'DMARCLint', file: 'outbound.zone', expected: ['DM001'],
    vulnerable: zone.replace('-all', '+all'), hardened: zone,
  },
  {
    id: 'dns-dmarc-monitor-only', engine: 'DMARCLint', file: 'policy.zone', expected: ['DM007'],
    vulnerable: zone.replace('p=reject', 'p=none'), hardened: zone,
  },
  {
    id: 'dns-spf-conflicting-records', engine: 'DMARCLint', file: 'mail.zone', expected: ['DM005'],
    vulnerable: zone.replace(spf, `${spf}\n@ 300 IN TXT "v=spf1 ip4:192.0.2.25 -all"`),
    hardened: zone.replace('192.0.2.24 -all', '192.0.2.24 ip4:192.0.2.25 -all'),
  },
  {
    id: 'openapi-endpoint-removal', engine: 'SpecDiff', file: 'catalog/openapi.json', expected: ['SD001'],
    previous: assets, vulnerable: api({ '/status': status }), hardened: withStatus,
  },
  {
    id: 'openapi-required-query-input', engine: 'SpecDiff', file: 'search/openapi.json', expected: ['SD003'],
    previous: assets,
    vulnerable: api({ '/assets': { get: { ...listAssets.get, parameters: [{ ...cursor, required: true }] } } }),
    hardened: api({ '/assets': { get: { ...listAssets.get, parameters: [cursor] } } }),
  },
  {
    id: 'openapi-status-removal', engine: 'SpecDiff', file: 'assets/openapi.json', expected: ['SD007'],
    previous: assets,
    vulnerable: api({ '/assets': { get: { responses: { 200: { description: 'Assets listed' } } } } }),
    hardened: api({ '/assets': { get: { responses: { ...listAssets.get.responses, 200: { description: 'Assets listed in catalog order' } } } } }),
  },
  {
    id: 'proto-field-type-change', engine: 'ProtoDiff', file: 'identity.proto', expected: ['PD004'],
    previous: assetProto, vulnerable: assetMessage('  uint32 id = 1;'),
    hardened: assetMessage(`${stableField}\n  uint32 numeric_id = 2;`),
  },
  {
    id: 'proto-unreserved-field-removal', engine: 'ProtoDiff', file: 'asset.proto', expected: ['PD002'],
    previous: assetMessage(`${stableField}\n  string legacy_label = 2;`), vulnerable: assetProto,
    hardened: assetMessage(`${stableField}\n  reserved 2;\n  reserved "legacy_label";`),
  },
  {
    id: 'proto-tag-reuse', engine: 'ProtoDiff', file: 'catalog.proto', expected: ['PD003', 'PD012'],
    previous: assetProto, vulnerable: assetMessage('  string sku = 1;'),
    hardened: assetMessage(`${stableField}\n  string sku = 2;`),
  },
]
