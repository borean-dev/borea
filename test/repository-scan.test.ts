import { expect, test } from 'bun:test'
import { execFileSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, statSync, symlinkSync, truncateSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { writeBaseline } from '../src/baseline.ts'
import { applyFix, inspectPaths, scanPaths, type RepositoryResult } from '../src/fs-scanner.ts'
import { fixContent, formatReport } from '../src/core/index.ts'

const riskyIndex = 'CREATE INDEX orders_idx ON orders (id);\n'
const boundedIndex = `SET lock_timeout = '2s';\n${riskyIndex}`
const safeMigration = 'SELECT 1;\n'

function repository(run: (root: string) => void) {
  const root = mkdtempSync(join(realpathSync(tmpdir()), 'borea-repository-'))
  try { run(root) } finally { rmSync(root, { recursive: true, force: true }) }
}

function put(root: string, name: string, content: string): string {
  const path = join(root, name)
  mkdirSync(dirname(path), { recursive: true })
  writeFileSync(path, content)
  return path
}

function scanFiles(result: RepositoryResult): string[] {
  return [...new Set(result.findings.map(finding => finding.file))]
}

function git(root: string, ...args: string[]) {
  execFileSync('git', ['-c', 'user.name=Borea Test', '-c', 'user.email=test@example.invalid', '-c', 'commit.gpgsign=false',
    '-c', 'core.hooksPath=.git/borea-no-hooks', ...args], { cwd: root, stdio: 'pipe' })
}

function initGit(root: string) {
  git(root, 'init', '--quiet')
  git(root, 'config', 'core.excludesFile', join(root, '.git/borea-no-excludes'))
}

test('TOML policy selects and disables engines, disables rules, ignores paths, and overrides severity', () => {
  repository(root => {
    put(root, '.borea.toml', `
fail_on = "critical"
only = [
  'ddlwatch', # comments and trailing commas in arrays
  "NginxSec",
]
exclude_engines = ["nginxsec"]
disable_rules = ["DW009"]
ignore_paths = ["**/generated/**", "migrations/archive?.sql", "name#literal.sql"]
[severity_overrides]
"DDLWatch/DW001" = "critical"
`)
    put(root, '.borea.json', '{"fail_on":"none"}')
    put(root, 'migrations/current.sql', riskyIndex)
    put(root, 'migrations/archive1.sql', riskyIndex)
    put(root, 'migrations/archive10.sql', riskyIndex)
    put(root, 'packages/a/generated/script.sql', riskyIndex)
    put(root, 'name#literal.sql', riskyIndex)
    put(root, 'nginx.conf', 'http { server_tokens on; }')

    const result = scanPaths([], { root })
    expect(result.failOn).toBe('critical')
    expect(result.findings.map(({ ruleId, severity, file }) => [ruleId, severity, file])).toEqual([
      ['DW001', 'critical', 'migrations/archive10.sql'],
      ['DW001', 'critical', 'migrations/current.sql'],
    ])
    expect(scanPaths(['packages/a/generated/script.sql'], { root }).summary.total).toBe(0)
    expect(scanPaths(['migrations/current.sql'], { root, severityOverrides: { 'DDLWatch/DW001': 'low' } }).findings[0]?.severity).toBe('low')
    expect(scanPaths([], { root, only: ['NginxSec'], exclude: [] }).findings.some(f => f.ruleId === 'NG007')).toBe(true)
    rmSync(join(root, '.borea.toml'))
    expect(scanPaths([], { root }).failOn).toBe('none')
  })
})

test('JSON policy supports an explicit config and a baseline relative to that config', () => {
  repository(root => {
    put(root, 'database.sql', boundedIndex)
    put(root, '.borea.toml', 'fail_on = "critical"')
    put(root, 'policy/project.json', JSON.stringify({
      fail_on: 'info', only: ['DDLWatch'], baseline: 'accepted.json', severity_overrides: { DW001: 'low' },
    }))
    const configuration = { root, configPath: 'policy/project.json' }
    const active = scanPaths([], { ...configuration, noBaseline: true })
    expect(active.failOn).toBe('info')
    expect(active.findings.map(f => f.severity)).toEqual(['low'])
    writeBaseline(join(root, 'policy/accepted.json'), active.findings)
    expect(scanPaths([], configuration).suppressedCount).toBe(1)
    put(root, 'empty-baseline.json', '{"version":1,"fingerprints":[]}')
    expect(scanPaths([], { ...configuration, baselinePath: 'empty-baseline.json' }).summary.total).toBe(1)
    expect(() => scanPaths([], { ...configuration, baselinePath: 'missing.json' })).toThrow('Cannot read Borea baseline')
  })
})

test('baseline persists only active fingerprints and matches the same path at a moved line', () => {
  repository(root => {
    const waivedTimeout = `-- borea-ignore: DW009 -- approved for this migration\n${riskyIndex}`
    put(root, 'db/migration.sql', waivedTimeout)
    const original = scanPaths(['db'], { root })
    expect(original.findings.find(f => f.ruleId === 'DW009')?.suppressed?.reason).toBe('approved for this migration')
    expect(original.summary.total).toBe(1)
    const output = join(root, '.borea-baseline.json')
    writeBaseline(output, original.findings)
    const saved = readFileSync(output, 'utf8')
    expect(JSON.parse(saved)).toEqual({ version: 1, fingerprints: [original.findings.find(f => f.ruleId === 'DW001')?.fingerprint] })
    expect(saved).not.toMatch(/migration|CREATE INDEX|approved/)

    put(root, 'db/migration.sql', `\n\n${waivedTimeout}`)
    put(root, 'new.sql', boundedIndex)
    const scan = scanPaths(['db/migration.sql', 'db', './db/../new.sql'], { root })
    expect(scan.findings.map(({ ruleId, file, line, suppressed }) => [ruleId, file, line, !!suppressed])).toEqual([
      ['DW001', 'db/migration.sql', 4, true], ['DW009', 'db/migration.sql', 4, true], ['DW001', 'new.sql', 2, false],
    ])
    expect(scan.suppressedCount).toBe(2)
    expect(scanPaths(['db/migration.sql'], { root, noBaseline: true }).summary.total).toBe(1)
  })
})

test('a baseline snapshot includes findings covered by an expired waiver', () => {
  repository(root => {
    put(root, 'db/expired.sql', "SET lock_timeout = '2s';\n-- borea-ignore: DW001 -- past approval [expires=2020-01-01]\n" + riskyIndex)
    const report = scanPaths([], { root, now: new Date('2021-01-01T00:00:00Z') })
    const expired = report.findings.find(finding => finding.ruleId === 'DW001')!
    expect(expired.suppressed?.expired).toBe(true)
    const output = join(root, '.borea-baseline.json')
    writeBaseline(output, report.findings)
    expect(JSON.parse(readFileSync(output, 'utf8')).fingerprints).toContain(expired.fingerprint)
  })
})

test('invalid policy, baselines and direct malformed JSON do not print file contents', () => {
  repository(root => {
    put(root, 'database.sql', boundedIndex)
    put(root, 'data.json', '{"password": PRIVATE_CANARY}')
    expect(scanPaths(['data.json'], { root }).parseError).toBe('Invalid JSON: "data.json"')
    const directory = scanPaths([], { root })
    expect(directory.parseError).toBeUndefined()
    expect(scanFiles(directory)).toEqual(['database.sql'])
    expect(scanPaths(['data.json', 'database.sql'], { root }).parseError).toBeUndefined()
    expect(() => scanPaths(['not-here/database.sql'], { root })).toThrow('Cannot scan path')

    put(root, '.borea-baseline.json', '{"fingerprints":["PRIVATE_CANARY"]}')
    expect(() => scanPaths([], { root })).toThrow(/^Invalid Borea baseline; expected 16-digit hexadecimal fingerprints\.$/)
    expect(scanPaths([], { root, noBaseline: true }).summary.total).toBe(1)
    put(root, '.borea.toml', 'only = ["PRIVATE_CANARY"]')
    expect(() => scanPaths([], { root, noBaseline: true })).toThrow(/^Invalid Borea config\.$/)
    put(root, 'invalid.json', '{"fail_on" = "PRIVATE_CANARY"}')
    expect(() => scanPaths([], { root, configPath: 'invalid.json' })).toThrow(/^Invalid Borea config\.$/)
  })
})

test('directory walks skip build outputs, symlinks, binary files and confined metadata', () => {
  repository(root => {
    put(root, 'active/migration.sql', boundedIndex)
    put(root, 'dist/skipped.sql', boundedIndex)
    put(root, '.aws/private.sql', boundedIndex)
    put(root, 'control.sql', `\0${riskyIndex}`)
    put(root, 'Dockerfile', 'FROM scratch\nUSER 10001\n')
    const target = put(root, 'dist/real.sql', boundedIndex)
    symlinkSync(target, join(root, 'linked.sql'), 'file')
    symlinkSync(join(root, 'dist'), join(root, 'alias'), 'junction')
    const options = { root, confined: true } as const
    put(root, '.borea.toml', 'baseline = ')
    put(root, '.borea-baseline.json', '{')
    expect(scanFiles(scanPaths([], options))).toEqual(['active/migration.sql'])
    expect(scanPaths(['linked.sql', 'alias/real.sql'], options).summary.total).toBe(0)
    expect(() => scanPaths(['../outside'], options)).toThrow('outside the root directory')
    expect(inspectPaths(['Dockerfile'], options)).toEqual(['KubeGate'])

    symlinkSync(target, join(root, 'baseline-link.json'), 'file')
    const findings = scanPaths([], options).findings
    expect(() => writeBaseline(join(root, 'baseline-link.json'), findings)).toThrow('Cannot write Borea baseline')
    expect(() => writeBaseline(join(root, 'alias/real.sql'), findings)).toThrow('Cannot write Borea baseline')
    expect(readFileSync(target, 'utf8')).toBe(boundedIndex)
  })
})

test('confined scans fail closed when a repository file exceeds the byte budget', () => {
  repository(root => {
    put(root, 'normal.sql', boundedIndex)
    const oversized = put(root, 'large.sql', '')
    truncateSync(oversized, 4 * 1024 * 1024 + 1)
    expect(() => scanPaths([], { root, confined: true })).toThrow('Confined scan exceeds its file or total byte limit')
    expect(scanFiles(scanPaths(['normal.sql'], { root, confined: true }))).toEqual(['normal.sql'])
  })
})

test('changed-only respects scope and Git ignores while including staged, unstaged, renamed, and untracked files', () => {
  repository(root => {
    initGit(root)
    put(root, '.gitignore', '/git-ignored.sql\n')
    put(root, 'unchanged.sql', boundedIndex)
    expect(scanFiles(scanPaths([], { root, changedOnly: true }))).toEqual(['unchanged.sql'])
    put(root, 'deleted.sql', boundedIndex)
    put(root, 'before-rename.sql', boundedIndex)
    put(root, 'staged.sql', safeMigration)
    put(root, 'unstaged.sql', safeMigration)
    git(root, 'add', '.')
    git(root, 'commit', '--quiet', '-m', 'Base')
    git(root, 'tag', 'scan-base')

    put(root, 'staged.sql', boundedIndex)
    git(root, 'add', 'staged.sql')
    put(root, 'unstaged.sql', boundedIndex)
    git(root, 'mv', 'before-rename.sql', 'after-rename.sql')
    rmSync(join(root, 'deleted.sql'))
    put(root, 'literal[scope]/new file.sql', boundedIndex)
    put(root, 'git-ignored.sql', boundedIndex)
    put(root, 'node_modules/tool/fake.sql', boundedIndex)
    const changed = ['after-rename.sql', 'literal[scope]/new file.sql', 'staged.sql', 'unstaged.sql']
    expect(scanFiles(scanPaths([], { root, changedOnly: true }))).toEqual(changed)
    expect(scanFiles(scanPaths(['literal[scope]', 'staged.sql', 'deleted.sql'], { root, changedOnly: true }))).toEqual([
      'literal[scope]/new file.sql', 'staged.sql',
    ])
    expect(scanFiles(scanPaths([], { root }))).toEqual([...changed, 'unchanged.sql'].sort())
    expect(scanFiles(scanPaths(['git-ignored.sql'], { root }))).toEqual(['git-ignored.sql'])
    expect(() => scanPaths([], { root, changedOnly: '--not-a-ref' })).toThrow('Cannot resolve the changed-only Git ref')

    git(root, 'add', '-u')
    git(root, 'commit', '--quiet', '-m', 'Follow-up')
    expect(scanFiles(scanPaths([], { root, changedOnly: true }))).toEqual(['literal[scope]/new file.sql'])
    expect(scanFiles(scanPaths([], { root, changedOnly: 'scan-base' }))).toEqual(changed)
  })
})

test('multiple Git worktrees use distinct paths and baselines under one scan root', () => {
  repository(root => {
    put(root, 'first/migration.sql', boundedIndex)
    put(root, 'second/migration.sql', boundedIndex)
    initGit(join(root, 'first'))
    initGit(join(root, 'second'))

    const one = scanPaths(['first'], { root })
    writeBaseline(join(root, '.borea-baseline.json'), one.findings)
    const both = scanPaths(['second', 'first', 'first/migration.sql'], { root, changedOnly: true })
    expect(both.findings.filter(finding => !finding.suppressed).map(finding => finding.file)).toEqual(['second/migration.sql'])
    expect(both.suppressedCount).toBe(1)
  })
})

test('atomic write rejects a stale fix even with matching file metadata', () => {
  repository(root => {
    const source = 'server {\n  server_tokens on;\n}\n'
    const file = put(root, 'nginx.conf', source)
    const preview = fixContent('nginx.conf', source)
    expect(preview.status).toBe('verified')
    const edited = source.replace('  server_tokens', '\t server_tokens')
    writeFileSync(file, edited)
    expect(() => applyFix(file, statSync(file), preview.fixed, preview.sourceSha256)).toThrow('file changed')
    expect(readFileSync(file, 'utf8')).toBe(edited)
  })
})

test('coverage tracks successful, filtered, unreadable, malformed and absent inputs separately from findings', () => {
  repository(root => {
    expect(scanPaths([], { root }).coverage).toMatchObject({ status: 'skipped', scannedFiles: 0, skippedFiles: 0 })
    put(root, 'AGENTS.md', 'Review changes locally.')
    const clean = scanPaths([], { root })
    expect(clean.coverage).toEqual({ status: 'complete', scannedFiles: 1, skippedFiles: 0,
      enginesRun: ['LLMGate', 'SkillGuard'], skippedEngines: [], reasons: [] })
    const excluded = scanPaths([], { root, exclude: ['LLMGate', 'SkillGuard'] })
    expect(excluded.coverage).toMatchObject({ status: 'skipped', scannedFiles: 0, skippedFiles: 1, skippedEngines: ['LLMGate', 'SkillGuard'] })
    put(root, 'mcp.json', '{')
    put(root, 'binary', '\\0')
    const partial = scanPaths([], { root, exclude: ['LLMGate'] })
    expect(partial.coverage).toMatchObject({ status: 'partial', scannedFiles: 1, skippedFiles: 2,
      enginesRun: ['SkillGuard'], skippedEngines: ['LLMGate', 'MCPGuard'] })
    for (const format of ['json', 'agent'] as const) expect(JSON.parse(formatReport(partial, format)).coverage).toEqual(partial.coverage)
    const markdown = formatReport(partial, 'markdown')
    expect(markdown).toContain('Coverage: partial')
    expect(markdown).toContain('Invalid JSON')
    expect(formatReport(excluded, 'markdown')).toContain('Coverage: skipped')
  })
})

test('dry-run leaves sources unchanged and real fixes rescan the same paths without changing permissions', () => {
  repository(root => {
    const ineffective = `SET LOCAL lock_timeout = '2s';\n${riskyIndex}RESET lock_timeout;\n`
    const corrected = ineffective.replace('SET LOCAL', 'SET SESSION')
    const file = put(root, 'migrations/orders.sql', ineffective)
    chmodSync(file, 0o750)
    const options = { root, fix: true, captureSources: true }
    const preview = scanPaths(['migrations/orders.sql'], { ...options, dryRun: true })
    expect(preview.fixes[0]).toMatchObject({ ruleId: 'DW009', status: 'verified', applied: false })
    expect(preview.findings.some(f => f.ruleId === 'DW009')).toBe(true)
    expect(preview.sources?.get('migrations/orders.sql')).toBe(ineffective)
    expect(readFileSync(file, 'utf8')).toBe(ineffective)

    const applied = scanPaths(['migrations'], options)
    expect(applied.findings.map(f => f.ruleId)).toEqual(['DW001'])
    expect(applied.sources?.get('migrations/orders.sql')).toBe(corrected)
    expect(readFileSync(file, 'utf8')).toBe(corrected)
    if (process.platform !== 'win32') expect(statSync(file).mode & 0o777).toBe(0o750)
  })
})
