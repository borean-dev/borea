import { describe, expect, test } from 'bun:test'
import { classifyFile, engineNames, explainRule, formatReport, listRules, scanContent } from '../src/core/index.ts'

const now = new Date('2027-03-01T18:00:00Z')
const migration = 'CREATE INDEX people_email ON people(email);\n'
const options = { only: ['DDLWatch'] as const, now }

test('the catalog describes real rules from every engine and qualifies overlapping IDs', () => {
  const catalog = listRules()
  expect(catalog.length).toBeGreaterThan(200)
  expect(new Set(catalog.map(r => r.engine))).toEqual(new Set(engineNames))
  expect(engineNames).toContain('SkillGuard')
  expect(explainRule('ghalint/ga001')?.title).toBeTruthy()
  expect(explainRule('CronLint/CL001')?.engine).toBe('CronLint')
  expect(explainRule('CertLint/CL001')?.engine).toBe('CertLint')
  expect(explainRule('missing')).toBeUndefined()
})

const active = () => scanContent('db/index.sql', migration, options).findings.find(f => f.ruleId === 'DW001')!

describe('waivers', () => {
  for (const comment of ['-- WAIVER', '# WAIVER', '// WAIVER', '/* WAIVER */', '<!-- WAIVER -->']) {
    test(`recognizes ${comment} on the finding line or immediately preceding it`, () => {
      const ng = 'server_tokens on;\n'
      const raw = scanContent('nginx.conf', ng, { only: ['NginxSec'] }).findings.find(f => f.line === 1)!
      const waiver = comment.replace('WAIVER', `borea-ignore: ${raw.ruleId},DW001 -- approved [expires=2027-03-01]`)
      // Comment syntax must not confuse the underlying language parser. Use SQL
      // block comments for its accepted syntax and nginx comments for #.
      if (comment.startsWith('#')) {
        const result = scanContent('nginx.conf', `${waiver}\n${ng}`, { only: ['NginxSec'], now })
        expect(result.findings.find(f => f.ruleId === raw.ruleId)?.suppressed?.reason).toBe('approved')
      } else if (comment.startsWith('--') || comment.startsWith('/*')) {
        const result = scanContent('db/index.sql', `${waiver}\n${migration}`, options)
        expect(result.findings.find(f => f.ruleId === 'DW001')?.suppressed?.reason).toBe('approved')
      } else {
        // HTML accepts a comment immediately before a resource tag; JSON-like
        // security settings can also be written in source with a // comment.
        const input = `<script src="https://cdn.example.test/app.js"></script>`
        const first = scanContent('index.html', input, { only: ['SRIHash'], now }).findings[0]
        expect(first).toBeDefined()
        const decorated = comment.replace('WAIVER', `borea-ignore: ${first.ruleId} -- approved`)
        const result = scanContent('index.html', `${decorated}\n${input}`, { only: ['SRIHash'], now })
        expect(result.findings.find(f => f.ruleId === first.ruleId)?.suppressed?.reason).toBe('approved')
      }
    })
  }

  test('expired waivers keep the original finding active, even if it is in the baseline', () => {
    const content = `-- borea-ignore: DW001 -- expired exception [expires=2027-02-28]\n${migration}`
    const result = scanContent('db/index.sql', content, { ...options, baseline: new Set([active().fingerprint]) })
    expect(result.suppressedCount).toBe(0)
    expect(result.findings.find(f => f.ruleId === 'DW001')?.suppressed?.expired).toBe(true)
    expect(result.findings).toContainEqual(expect.objectContaining({ ruleId: 'BOREA_EXPIRED_WAIVER', severity: 'medium', line: 1 }))
    expect(formatReport(result, 'github')).toContain('DDLWatch/DW001')
    const sarif = JSON.parse(formatReport(result, 'sarif'))
    expect(sarif.runs[0].results.find((r: { ruleId: string }) => r.ruleId === 'DDLWatch/DW001').suppressions).toBeUndefined()
  })

  test('an inline SQL comment applies on its line and the next, without crossing blank lines', () => {
    const input = 'CREATE INDEX people_name ON people(name); -- borea-ignore: DW001 -- approved\n' + migration
    const matches = scanContent('db/index.sql', input, options).findings.filter(f => f.ruleId === 'DW001')
    expect(matches.map(f => [f.line, f.suppressed?.reason])).toEqual([[1, 'approved'], [2, 'approved']])
    // The preceding line is in scope, but not when another line intervenes.
    const separated = scanContent('db/index.sql', input.replace('\nCREATE', '\n\nCREATE'), options).findings.filter(f => f.ruleId === 'DW001')
    expect(separated.map(f => [f.line, f.suppressed?.reason])).toEqual([[1, 'approved'], [3, undefined]])
  })

  test('a quoted waiver-looking string does not suppress a SQL finding', () => {
    const content = "SELECT '-- borea-ignore: DW001 -- not a comment';\n" + migration
    expect(scanContent('db/index.sql', content, options).findings.find(f => f.ruleId === 'DW001')?.suppressed).toBeUndefined()
  })
})

test('path normalization, line shifts and indentation do not invalidate a baseline', () => {
  const original = active()
  expect(original.fingerprint).toMatch(/^[a-f0-9]{16}$/)
  const result = scanContent('.\\db\\index.sql', `\n    ${migration}`, { ...options, baseline: new Set([original.fingerprint]) })
  expect(result.findings).toContainEqual(expect.objectContaining({ fingerprint: original.fingerprint, file: 'db/index.sql', line: 2 }))
  expect(result.suppressedCount).toBe(1)
})

test('classifies by both path and content, skips webhook test code only during discovery', () => {
  expect(classifyFile('main.tf', 'resource "random_id" "demo" {}')).toEqual([])
  expect(classifyFile('unrelated.yaml', 'apiVersion: v1\nkind: PersistentVolume\n')).toEqual([])
  expect(classifyFile('test/fixtures/handler.js', 'export function webhook(req) {}')).toEqual([])
  expect(classifyFile('test/fixtures/handler.js', 'export function webhook(req) {}', { direct: true })).toContainEqual({ engine: 'WebhookSec', kind: 'webhook' })
  expect(classifyFile('workflow.yml', 'on: push\njobs: {}\n')).toContainEqual({ engine: 'GHALint', kind: 'workflow' })
  expect(classifyFile('llms.txt', '# Tool index\n\n> Reference for visitors.\n\n- [CSP guide](https://example.test/): Explains Content-Security-Policy headers.\n')).toEqual([])
  expect(classifyFile('headers.txt', "Content-Security-Policy: default-src 'none'\n")).toContainEqual({ engine: 'CSPForge', kind: 'csp' })
})

test('a malformed workflow reports no source values in its direct parse error', () => {
  const file = '.github/workflows/invalid.yml'
  const input = 'on: push\njobs:\n  build: first\n  build: source-value\n'
  expect(scanContent(file, input, { only: ['GHALint'] }).parseError).toContain(file)
  expect(scanContent(file, input, { only: ['GHALint'] }).parseError).not.toContain('source-value')
  expect(scanContent(file, input, { only: ['GHALint'], direct: false }).parseError).toBeUndefined()
})

test('malformed single JSON yields a sanitized error; discovery skips the same file', () => {
  const input = '{"mcpServers":{"private-value":invalid}}'
  expect(scanContent('mcp.json', input).parseError).toContain('Invalid JSON')
  expect(scanContent('mcp.json', input).parseError).not.toContain('private-value')
  expect(scanContent('mcp.json', input, { direct: false })).toEqual({ findings: [], suppressedCount: 0,
    coverage: { status: 'skipped', scannedFiles: 0, skippedFiles: 1, enginesRun: [], skippedEngines: ['MCPGuard', 'LLMGate'], reasons: ['Invalid JSON'] },
    summary: { total: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0 } })
})
