import { expect, test } from 'bun:test'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

const cli = fileURLToPath(new URL('../src/cli.ts', import.meta.url))
const migration = 'CREATE INDEX users_email ON users(email);\n'
const safeMigration = migration.replace('INDEX', 'INDEX CONCURRENTLY')

function workspace(run: (root: string) => void) {
  const root = mkdtempSync(join(tmpdir(), 'borea-hook-test-'))
  try { run(root) } finally { rmSync(root, { recursive: true, force: true }) }
}

interface HookRun { code: number; out: string; err: string }
function hook(root: string, args: string[], stdin = ''): HookRun {
  const result = Bun.spawnSync([process.execPath, cli, 'hook', ...args], {
    cwd: root, stdin: Buffer.from(stdin), stdout: 'pipe', stderr: 'pipe',
  })
  return { code: result.exitCode, out: result.stdout.toString(), err: result.stderr.toString() }
}

function check(root: string, tool_name: string, tool_input: unknown, ...args: string[]) {
  return hook(root, ['check', ...args], JSON.stringify({ tool_name, tool_input }))
}

function blocked(result: HookRun, ruleId: string, file?: string) {
  expect(result.code).toBe(2)
  expect(result.out).toBe('')
  expect(JSON.parse(result.err)).toMatchObject({ status: 'fail', actions: expect.arrayContaining([
    expect.objectContaining({ ruleId, ...(file && { file }) }),
  ]) })
}

const pass = { code: 0, out: '', err: '' }

test('hook check audits proposed Write content under its real filename without writing or printing source', () => workspace(root => {
  const path = join(root, 'migration.sql')
  const sourceOnly = 'source-only-sentinel-94175'
  const rejected = check(root, 'Write', { file_path: path, content: `-- ${sourceOnly}\n${migration}` })
  blocked(rejected, 'DW001')
  expect(rejected.err).not.toContain(sourceOnly)
  expect(rejected.err).toContain('migration.sql')
  expect(existsSync(path)).toBe(false)
  expect(check(root, 'Write', { file_path: path, content: safeMigration })).toEqual(pass)
  expect(check(root, 'Write', { file_path: path, content: migration }, '--fail-on', 'critical')).toEqual(pass)
  expect(check(root, 'Write', { file_path: path, content: migration }, '--fail-on', 'none')).toEqual(pass)
  expect(hook(root, ['check'])).toEqual(pass)
  expect(hook(root, ['check'], '{invalid')).toEqual(pass)
}))

test('hook check previews exact sequential Edit and MultiEdit replacements without modifying disk', () => workspace(root => {
  const name = 'migration.sql', path = join(root, name)
  writeFileSync(path, safeMigration)
  blocked(check(root, 'Edit', { file_path: name, old_string: 'INDEX CONCURRENTLY', new_string: 'INDEX' }), 'DW001', name)
  expect(check(root, 'Edit', { file_path: name, old_string: 'INDEX concurrently', new_string: 'INDEX' })).toEqual(pass)
  blocked(check(root, 'MultiEdit', { file_path: name, edits: [
    { old_string: 'users_email', new_string: 'users_contact' },
    { old_string: 'CONCURRENTLY users_contact', new_string: 'users_contact' },
  ] }), 'DW001', name)
  expect(check(root, 'MultiEdit', { file_path: name, edits: [
    { old_string: 'INDEX CONCURRENTLY', new_string: 'INDEX' },
    { old_string: 'CREATE INDEX users_email', new_string: 'CREATE INDEX CONCURRENTLY users_email' },
  ] })).toEqual(pass)
  expect(readFileSync(path, 'utf8')).toBe(safeMigration)
  writeFileSync(path, safeMigration + safeMigration.replace('users_email', 'users_contact'))
  const edit = { file_path: name, old_string: 'INDEX CONCURRENTLY', new_string: 'INDEX' }
  expect(check(root, 'Edit', edit)).toEqual(pass)
  const all = check(root, 'Edit', { ...edit, replace_all: true })
  blocked(all, 'DW001', name)
  expect(JSON.parse(all.err).actions.filter((entry: { ruleId: string }) => entry.ruleId === 'DW001')).toHaveLength(2)
}))

test('hook check inspects Bash literals without execution or reading outside the hook workspace', () => workspace(root => {
  const name = 'local migration.sql'
  writeFileSync(join(root, name), migration)
  writeFileSync(join(root, 'safe.sql'), safeMigration)
  blocked(check(root, 'Bash', { command: `touch marker && psql --file="${name}"` }), 'DW001', name)
  expect(existsSync(join(root, 'marker'))).toBe(false)
  expect(check(root, 'Bash', { command: 'psql < safe.sql' })).toEqual(pass)
  expect(check(root, 'Bash', { command: `echo 'psql -f "${name}"'` })).toEqual(pass)
  expect(check(root, 'Bash', { command: `cat <<'EOF'\npsql -f "${name}"\nEOF\n` })).toEqual(pass)
  expect(check(root, 'Bash', { command: `echo done # psql -f "${name}"` })).toEqual(pass)
  workspace(other => {
    const outside = join(other, 'outside.sql')
    writeFileSync(outside, migration)
    symlinkSync(outside, join(root, 'linked.sql'), 'file')
    expect(check(root, 'Bash', { command: `psql -f "${outside}"` })).toEqual(pass)
    expect(check(root, 'Bash', { command: 'psql -f linked.sql' })).toEqual(pass)
  })
  for (const command of ['npx --yes @example/mcp-reader', 'uvx --from mcp-reader@latest mcp-reader']) {
    blocked(check(root, 'Bash', { command }), 'MG006')
  }
  for (const command of ['npx --yes @example/mcp-reader@1.2.3', 'npx --package=@example/mcp-reader@1.2.3 mcp-reader',
    'uvx --from mcp-reader==1.2.3 mcp-reader', 'npx --version']) {
    expect(check(root, 'Bash', { command })).toEqual(pass)
  }
  blocked(check(root, 'Bash', { command: `npx --yes @example/mcp-reader@1.2.3 --file="${name}"` }), 'DW001', name)
}))

test('hook check requires exact verified package specs without echoing arguments or executing commands', () => workspace(root => {
  for (const command of [
    'npm install example-fixture', 'npm install example-fixture@latest', 'npm install example-fixture@^1.2.3',
    'npm i example-reviewed@1.2.3 example-fixture', 'npx example-fixture --version', 'pip install example-fixture',
    "pip install 'example-fixture==1.2.*'", 'uvx example-fixture', 'uvx --from example-fixture@latest fixture-tool',
    'npx --package example-fixture --package example-reviewed@1.2.3 fixture-tool',
    'npm install example-fixture--reader@1.2.3', 'pip install exаmple-fixture==1.2.3',
    'npm install example-fixture-officia1@1.2.3',
    'touch marker && npm install example-fixture',
  ]) {
    const result = check(root, 'Bash', { command })
    blocked(result, 'MG006')
    const actions = JSON.parse(result.err).actions
    expect(actions).toHaveLength(1)
    expect(actions[0].fix).toContain('pin an exact version')
    expect(result.err).not.toMatch(/example-fixture|exаmple-fixture|example-reviewed|fixture-tool|marker/)
  }
  expect(existsSync(join(root, 'marker'))).toBe(false)
  expect(check(root, 'Bash', { command: [
    'npm ci',
    'bun install --frozen-lockfile',
    'npm install example-fixture@1.2.3',
    'npm --prefix ./project install @example/fixture@1.2.3-beta.2+build.4 example-reader@2.1.0',
    'npm install example-alias@npm:@example/fixture@1.2.3',
    'npm install ./fixtures',
    'npx --package @example/fixture@1.2.3 fixture-tool --version',
    'pip install example-fixture==1.2.3',
    `pip install --index-url https://example.invalid/simple 'example-fixture[extras]==1.2.3.post1'`,
    'uvx --python 3.12 --from example-fixture==1.2.3 fixture-tool',
    'uvx example-fixture@1.2.3',
    `printf '%s\\n' 'npm install example-fixture'`,
  ].join('\n') })).toEqual(pass)
}))

test('hook check applies the agent profile to files and package commands without duplicating MCP findings', () => workspace(root => {
  const write = { file_path: 'migration.sql', content: migration }
  expect(check(root, 'Write', write, '--profile', 'agent')).toEqual(pass)
  blocked(check(root, 'Write', write, '--profile', 'fast'), 'DW001', write.file_path)
  const install = { command: 'npm install example-fixture' }
  blocked(check(root, 'Bash', install, '--profile', 'agent'), 'MG006')
  expect(check(root, 'Bash', install, '--profile', 'agent', '--fail-on', 'critical')).toEqual(pass)
  expect(check(root, 'Bash', install, '--profile', 'fast')).toEqual(pass)
  const launch = { command: 'npx --yes @example/mcp-reader; npx --yes @example/mcp-reader' }
  for (const profile of ['agent', 'fast']) {
    const result = check(root, 'Bash', launch, '--profile', profile)
    blocked(result, 'MG006', 'mcp-hook.json')
    expect(JSON.parse(result.err).actions).toHaveLength(1)
    expect(result.err).not.toContain('@example/mcp-reader')
  }
}))

test('hook check uses the matching scanner for literal deployment, migration and push files', () => workspace(root => {
  mkdirSync(join(root, 'cloud'))
  writeFileSync(join(root, 'cloud', 'bucket.tf'), 'resource "aws_s3_bucket" "reports" {\n  bucket = "example-company-reports"\n}\n')
  writeFileSync(join(root, 'pod.yaml'), [
    'apiVersion: v1', 'kind: Pod', 'metadata:', '  name: report-reader', 'spec:', '  containers:',
    '    - name: reader', '      image: example.invalid/report-reader:1.0.0', '      securityContext:',
    '        runAsNonRoot: false', '        runAsUser: 0', '',
  ].join('\n'))
  writeFileSync(join(root, 'migration.sql'), migration)
  for (const command of ['terraform apply cloud/bucket.tf', 'tofu -chdir=cloud apply bucket.tf']) {
    blocked(check(root, 'Bash', { command }), 'S3006', 'cloud/bucket.tf')
  }
  blocked(check(root, 'Bash', { command: 'kubectl --context development apply -f pod.yaml' }), 'KG002', 'pod.yaml')
  blocked(check(root, 'Bash', { command: 'git push ./migration.sql' }), 'DW001', 'migration.sql')
  expect(check(root, 'Bash', { command: 'terraform plan cloud/bucket.tf; kubectl get -f pod.yaml; git status migration.sql' })).toEqual(pass)
}))

test('hook install preserves existing integrations and is idempotent across all targets', () => workspace(root => {
  const files = ['.claude/settings.json', '.cursor/rules/borea.mdc', 'AGENTS.md', 'CLAUDE.md', '.git/hooks/pre-commit']
  mkdirSync(join(root, '.claude'))
  mkdirSync(join(root, '.cursor/rules'), { recursive: true })
  mkdirSync(join(root, '.git/hooks'), { recursive: true })
  const matcher = 'Write|Edit|MultiEdit|Bash'
  const existingHook = { type: 'command', command: 'existing-check' }
  writeFileSync(join(root, files[0]), JSON.stringify({ permissions: { allow: ['Read'] }, hooks: { PreToolUse: [
    { matcher, hooks: [existingHook] }, { matcher: 'Read', hooks: [existingHook] },
  ] } }))
  const cursor = '---\ndescription: Local policy\nalwaysApply: true\n---\nKeep local Cursor guidance.\n'
  writeFileSync(join(root, files[1]), cursor)
  writeFileSync(join(root, files[2]), '# Existing project guide\n')
  writeFileSync(join(root, files[3]), '# Existing assistant instructions\n')
  const precommit = '#!/bin/sh\nprintf "%s\\n" local-hook\nexit 0\n'
  writeFileSync(join(root, files[4]), precommit)
  const install = (...args: string[]) => hook(root, ['install', ...args])
  expect(install().code).toBe(0)
  const contents = files.map(file => readFileSync(join(root, file), 'utf8'))
  expect(JSON.parse(contents[0])).toEqual({ permissions: { allow: ['Read'] }, hooks: { PreToolUse: [
    { matcher, hooks: [existingHook, { type: 'command', command: 'borea hook check --fail-on high' }] },
    { matcher: 'Read', hooks: [existingHook] },
  ] } })
  expect(contents[1].startsWith(cursor)).toBe(true)
  expect(contents[1]).toContain('borea mcp')
  expect(contents[2]).toContain('# Existing project guide\n')
  expect(contents[3]).toContain('# Existing assistant instructions\n')
  for (const content of contents.slice(2, 4)) expect(content).toContain('<!-- borea-guardrails:start -->')
  expect(contents[4].startsWith('#!/bin/sh\n')).toBe(true)
  expect(contents[4]).toContain(precommit.slice('#!/bin/sh\n'.length))
  expect(contents[4].indexOf('borea scan --changed-only --fail-on high')).toBeLessThan(contents[4].indexOf('exit 0'))
  if (process.platform !== 'win32') expect(statSync(join(root, files[4])).mode & 0o777).toBe(0o755)
  expect(install().code).toBe(0)
  expect(files.map(file => readFileSync(join(root, file), 'utf8'))).toEqual(contents)
  expect(install('--fail-on', 'critical').code).toBe(0)
  const settings = readFileSync(join(root, files[0]), 'utf8'), git = readFileSync(join(root, files[4]), 'utf8')
  expect(settings).toContain('borea hook check --fail-on critical')
  expect(settings).not.toContain('borea hook check --fail-on high')
  expect(git).toContain('borea scan --changed-only --fail-on critical')
  expect(git).not.toContain('borea scan --changed-only --fail-on high')

  expect(install('--profile', 'strict').code).toBe(0)
  expect(readFileSync(join(root, files[0]), 'utf8')).toContain('borea hook check --fail-on low --profile strict')
  expect(readFileSync(join(root, files[4]), 'utf8')).toContain('borea scan --changed-only --fail-on low --profile strict')
  expect(install('--profile', 'agent').code).toBe(0)
  const profiled = files.map(file => readFileSync(join(root, file), 'utf8'))
  expect(JSON.parse(profiled[0]).hooks.PreToolUse).toEqual([
    { matcher, hooks: [existingHook, { type: 'command', command: 'borea hook check --fail-on high --profile agent' }] },
    { matcher: 'Read', hooks: [existingHook] },
  ])
  for (const content of profiled.slice(1, 4)) {
    expect(content.match(/<!-- borea-guardrails:start -->/g)).toHaveLength(1)
    expect(content).toContain('borea scan <changed paths> --format agent --profile agent')
  }
  expect(profiled[4].match(/# borea-guardrails:start/g)).toHaveLength(1)
  expect(profiled[4]).toContain('borea scan --changed-only --fail-on high --profile agent')
  expect(install('--profile', 'agent').code).toBe(0)
  expect(files.map(file => readFileSync(join(root, file), 'utf8'))).toEqual(profiled)
  expect(install().code).toBe(0)
  expect(files.map(file => readFileSync(join(root, file), 'utf8'))).toEqual(contents)
}))

test('hook install supports an explicit target directory without creating unrequested guides', () => workspace(root => {
  const project = join(root, 'nested'); mkdirSync(project)
  const result = hook(root, ['install', '--target', 'cursor', '--dir', project])
  expect(result.code).toBe(0)
  expect(readFileSync(join(project, '.cursor/rules/borea.mdc'), 'utf8')).toMatch(/^---\n[\s\S]*?\nalwaysApply: true\n---\n/)
  for (const file of ['.claude', 'AGENTS.md', 'CLAUDE.md', '.git']) expect(existsSync(join(project, file))).toBe(false)
}))

test('hook install resolves a linked worktree to the shared Git hooks directory', () => workspace(root => {
  const worktree = join(root, 'checkout'), common = join(root, 'common.git')
  const entry = join(common, 'worktrees', 'checkout')
  mkdirSync(worktree); mkdirSync(entry, { recursive: true })
  writeFileSync(join(worktree, '.git'), 'gitdir: ../common.git/worktrees/checkout\n')
  writeFileSync(join(entry, 'commondir'), '../..\n')
  writeFileSync(join(entry, 'gitdir'), `${join(worktree, '.git')}\n`)
  writeFileSync(join(entry, 'HEAD'), 'ref: refs/heads/feature\n')
  writeFileSync(join(common, 'config'), '[core]\n\trepositoryformatversion = 0\n')
  expect(hook(worktree, ['install', '--target', 'git']).code).toBe(0)
  expect(readFileSync(join(common, 'hooks', 'pre-commit'), 'utf8')).toContain('borea scan --changed-only --fail-on high')
  expect(existsSync(join(entry, 'hooks'))).toBe(false)
  expect(existsSync(join(worktree, 'AGENTS.md'))).toBe(false)
}))
