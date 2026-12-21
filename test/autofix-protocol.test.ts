import { expect, test } from 'bun:test'
import { createHash } from 'node:crypto'
import { fixContent, scanContent } from '../src/core/index.ts'

test('fix recipes retain original offsets, line numbers and UTF-8 hash across CRLF and multibyte text', () => {
  const source = '# café\r\nserver {\r\n  server_tokens on;\r\n  client_max_body_size 1m;\r\n  ssl_protocols TLSv1 TLSv1.2;\r\n}\r\n'
  const result = fixContent('nginx.conf', source)
  const digest = createHash('sha256').update(source).digest('hex')
  expect(result.sourceSha256).toBe(digest)
  expect(result.status).toBe('verified')
  expect(result.fixed).toBe(source.replace('tokens on', 'tokens off').replace('TLSv1 TLSv1.2', 'TLSv1.2'))
  expect(result.fixes).toHaveLength(2)
  for (const fix of result.fixes) {
    expect(fix.sourceSha256).toBe(digest)
    expect(fix.status).toBe('verified')
    expect(fix.fixId).toBe(`NginxSec/${fix.ruleId}@v1`)
    const line = fix.ruleId === 'NG007' ? 3 : 5
    const [span] = fix.spans
    expect(span).toMatchObject({ startLine: line, endLine: line })
    expect(source.slice(span.start, span.end)).toBe(fix.ruleId === 'NG007' ? 'n' : ' TLSv1')
  }
  const shifted = fixContent('nginx.conf', '\n' + source)
  expect(shifted.fixes.map(f => f.fixId)).toEqual(result.fixes.map(f => f.fixId))
  expect(shifted.sourceSha256).not.toBe(digest)
  expect(fixContent('nginx.conf', result.fixed).fixes).toEqual([])
})

test('combines independent workflow insertions and pins against one source snapshot', () => {
  const path = '.github/workflows/ci.yml'
  const source = `on:
  schedule:
    - cron: '15 4 * * *'
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: echo ready
`
  const result = fixContent(path, source)
  expect(result.status).toBe('verified')
  expect(result.appliedRules.sort()).toEqual(['CL011', 'GA003', 'GA010', 'GA011'])
  expect(result.fixed).toContain("timezone: 'UTC'")
  expect(result.fixed).toContain('timeout-minutes: 15')
  expect(result.fixed).toContain('persist-credentials: false')
  const pin = result.fixes.find(f => f.ruleId === 'GA003')!.spans[0]
  expect(source.slice(pin.start, pin.end)).toBe('v4')
  expect(pin.startLine).toBe(10)
  const spans = result.fixes.flatMap(f => f.spans).sort((a, b) => a.start - b.start)
  for (let i = 1; i < spans.length; i++) expect(spans[i].start).toBeGreaterThanOrEqual(spans[i - 1].end)
  const remaining = scanContent(path, result.fixed).findings
  expect(remaining.some(f => result.appliedRules.includes(f.ruleId))).toBe(false)
})

test('overlapping IAM rewrites fail atomically instead of letting the first edit consume the second', () => {
  const source = JSON.stringify({ Statement: [
    { Effect: 'Allow', Action: ['*', 'logs:*', 'ec2:DescribeInstances'], Resource: '*' },
    { Effect: 'Deny', Action: '*', Resource: '*' },
  ] })
  const result = fixContent('identity.json', source)
  expect(result).toMatchObject({ changed: false, fixed: source, diff: '', status: 'failed', appliedRules: [] })
  expect(result.fixes.map(f => f.ruleId).sort()).toEqual(['IL001', 'IL016'])
  expect(result.fixes.every(f => f.status === 'failed')).toBe(true)
  expect(result.fixes[0].spans).toEqual(result.fixes[1].spans)
})

test('native post-fix rescan catches a newly exposed high finding even under a narrowed policy', () => {
  const path = 'mcp.json'
  const source = JSON.stringify({ tools: [{ name: 'lookup', description: 'Read \x1b\u200b[31m items.', inputSchema: {} }] })
  const exposed = source.replace('\u200b', '')
  expect(scanContent(path, source).findings.some(f => f.ruleId === 'MG015')).toBe(false)
  expect(scanContent(path, exposed).findings).toContainEqual(expect.objectContaining({ ruleId: 'MG015', severity: 'high' }))
  const result = fixContent(path, source, { only: ['MCPGuard'], disableRules: ['MG015'], severityOverrides: { MG015: 'info' } })
  expect(result).toMatchObject({ changed: false, fixed: source, status: 'failed', diff: '' })
  expect(result.fixes).toContainEqual(expect.objectContaining({ ruleId: 'MG003', status: 'failed' }))
})

test('a safe edit that would change a disabled finding’s fingerprint needs review', () => {
  const source = 'server { server_tokens on; ssl_protocols TLSv1 TLSv1.2; client_max_body_size 1m; }\n'
  const result = fixContent('nginx.conf', source, { disableRules: ['nginxsec/ng007'] })
  expect(result).toMatchObject({ changed: false, fixed: source, status: 'needs-review', appliedRules: [] })
  expect(result.fixes).toContainEqual(expect.objectContaining({ ruleId: 'NG005', status: 'needs-review' }))
})
