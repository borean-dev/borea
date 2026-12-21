import { describe, expect, test } from 'bun:test'
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { PassThrough } from 'node:stream'
import { spawnSync } from 'node:child_process'
import { classifyFile, fixContent, scanContent, VERSION } from '../src/core/index.ts'
import { scanPaths } from '../src/fs-scanner.ts'
import { runMcp } from '../src/mcp.ts'

describe('Borea v2.3.0 real-world precision & workflow upgrades', () => {
  test('LicGuard skips NOASSERTION noise on multi-engine scans while still catching AGPL/GPL', () => {
    const lock = JSON.stringify({
      name: 'demo',
      lockfileVersion: 3,
      packages: {
        '': { name: 'demo', version: '1.0.0' },
        'node_modules/unlabeled': { version: '1.0.0' },
        'node_modules/clean-mit': { version: '1.0.0', license: 'MIT' },
      },
    })
    const multi = scanContent('package-lock.json', lock).findings.filter(f => f.engine === 'LicGuard')
    expect(multi).toEqual([])

    const agplLock = JSON.stringify({
      name: 'demo',
      lockfileVersion: 3,
      packages: {
        '': { name: 'demo', version: '1.0.0' },
        'node_modules/copyleft-pkg': { version: '2.0.0', license: 'AGPL-3.0-only' },
      },
    })
    const caught = scanContent('package-lock.json', agplLock).findings.filter(f => f.engine === 'LicGuard')
    expect(caught.length).toBeGreaterThan(0)
  })

  test('WebhookSec skips UI components and generic mentions while catching real webhook handlers', () => {
    expect(classifyFile('src/PushScheduleSection.tsx', 'export const Label = () => <p>Add webhook URL</p>')).toEqual([])
    expect(classifyFile('scripts/bench.py', '# benchmark runner for webhook docs\nprint("ok")\n')).toEqual([])
    expect(classifyFile('src/webhooks/stripe.ts', 'export function handle(req) { const sig = req.headers["stripe-signature"]; return sig }'))
      .toContainEqual({ engine: 'WebhookSec', kind: 'webhook' })
  })

  test('LLMGate skips i18n/locales JSON bundles and CertLint skips test files by default', () => {
    expect(classifyFile('dashboard/src/i18n/locales/en-US/features/subagent.json', '{"agent":"Subagent"}')).toEqual([])
    const routes = classifyFile('pkg/mcplog/log_test.go', 'const key = "-----BEGIN PRIVATE KEY-----\\nabc\\n-----END PRIVATE KEY-----"')
    expect(routes.map(route => route.engine)).toEqual(['SecretGuard'])
  })

  test('fs-scanner skips fixtures/i18n/e2e directories by default unless includeTests is set', () => {
    const dir = mkdtempSync(join(tmpdir(), 'borea-v23-skip-'))
    try {
      mkdirSync(join(dir, 'fixtures'), { recursive: true })
      writeFileSync(join(dir, 'fixtures', 'Dockerfile'), 'FROM node:22-alpine\nCMD ["node"]\n')
      const defaultRes = scanPaths([], { root: dir, noConfig: true, noBaseline: true })
      expect(defaultRes.findings).toEqual([])
      const withTests = scanPaths([], { root: dir, noConfig: true, noBaseline: true, includeTests: true })
      expect(withTests.findings.some(f => f.ruleId === 'KG012')).toBe(true)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test('Expanded autofix fixes GA010 (multi-step), GA011 (timeout-minutes), and KG012 (Dockerfile USER)', () => {
    const wf = `name: CI
on: [push]
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
      - run: npm test
`
    const fixedWf = fixContent('.github/workflows/ci.yml', wf)
    expect(fixedWf.changed).toBe(true)
    expect(fixedWf.fixed).toContain('timeout-minutes: 15')
    expect(fixedWf.fixed).toContain('persist-credentials: false')

    const df = 'FROM node:22-alpine\nWORKDIR /app\nCOPY . .\nCMD ["node", "index.js"]\n'
    const fixedDf = fixContent('Dockerfile', df)
    expect(fixedDf.changed).toBe(true)
    expect(fixedDf.fixed).toContain('USER node\nCMD ["node", "index.js"]')
    expect(scanContent('Dockerfile', fixedDf.fixed).findings.some(f => f.ruleId === 'KG012')).toBe(false)
  })

  test('borea mcp exposes 9 tools including HTTPS-only borea_mcp_probe', async () => {
    const input = new PassThrough()
    const output = new PassThrough()
    const chunks: string[] = []
    output.on('data', chunk => chunks.push(chunk.toString('utf8')))
    const run = runMcp(input, output)
    input.write(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'test', version: '1.0' } } }) + '\n')
    input.write(JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list' }) + '\n')
    input.write(JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'borea_mcp_probe', arguments: { url: 'http://127.0.0.1:8080/mcp' } } }) + '\n')
    input.end()
    await run
    const msgs = chunks.join('').trim().split('\n').map(line => JSON.parse(line))
    expect(msgs[0].result.serverInfo.version).toBe(VERSION)
    const names = msgs[1].result.tools.map((t: { name: string }) => t.name)
    expect(names.length).toBe(9)
    expect(names).toContain('borea_mcp_probe')
    expect(msgs[2].error.code).toBe(-32602)
  })

  test('borea init --ci creates policy, clean GitHub workflow, and agent hooks', () => {
    const dir = mkdtempSync(join(tmpdir(), 'borea-v23-init-'))
    try {
      const cli = join(import.meta.dir, '../dist/cli.js')
      const res = spawnSync('node', [cli, 'init', '--ci'], { cwd: dir, encoding: 'utf8' })
      expect(res.status).toBe(0)
      const wf = readFileSync(join(dir, '.github/workflows/borea.yml'), 'utf8')
      expect(wf).toMatch(/uses: borean-dev\/borea@[a-f0-9]{40}\s/)
      expect(wf).not.toContain('borea-ignore')
      expect(wf).toContain('persist-credentials: false')
      expect(wf).toContain('timeout-minutes: 15')
      // Generated workflow itself passes GHALint with zero active findings
      expect(scanContent('.github/workflows/borea.yml', wf, { only: ['GHALint'] }).findings.filter(f => !f.suppressed)).toEqual([])
      expect(readFileSync(join(dir, '.borea.toml'), 'utf8')).toContain('fail_on = "high"')
      expect(readFileSync(join(dir, '.claude/settings.json'), 'utf8')).toContain('borea hook check')
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})
