import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { closeSync, constants, fstatSync, lstatSync, openSync, opendirSync, readFileSync, readSync, realpathSync, type Stats } from 'node:fs'
import { basename, dirname, extname, isAbsolute, relative, resolve, sep } from 'node:path'
import { defaultBaseline, loadBaseline, writeFileAtomically } from './baseline.ts'
import { ignoreMatcher, loadConfig, type RepositoryPolicy } from './config.ts'
import { classifyFile, fixContent, redactSecrets, scanContent, summarize } from './core/index.ts'
import { isAiSource } from './core/aibom.ts'
import { CoverageTracker } from './core/coverage.ts'
import type { EngineName, FileFix, Finding, ScanOptions, ScanResult, Threshold } from './core/types.ts'
import { reviewBase, type PriorScan } from './review.ts'

export interface RepositoryOptions extends ScanOptions {
  root?: string
  configPath?: string
  noConfig?: boolean
  baselinePath?: string
  noBaseline?: boolean
  changedOnly?: true | string
  fix?: boolean
  dryRun?: boolean
  includeTests?: boolean
  captureSources?: boolean
  /** Imported reports are evidence, not repository source files. */
  importedPaths?: ReadonlySet<string>
  inventory?: boolean
  reviewBase?: string
  /** Restrict scans of untrusted trees to root without consulting Git or repository policy. */
  confined?: true
}

export interface RepositoryResult extends ScanResult {
  sources?: Map<string, string>
  fixes: FileFix[]
  patches: string[]
  before?: Map<string, PriorScan>
  failOn?: Threshold
}

interface Project {
  requestedRoot: string
  root: string
  policy: RepositoryPolicy
  baselineFile?: string
}

interface Input { file: string; path: string; direct: boolean }
type DirectoryState = 'safe' | 'missing' | 'blocked'
interface ReadBudget { bytes: number }
class ConfinedLimitError extends Error {}

const ignoredDirectories = ['.git', 'node_modules', 'dist', 'build', '.next']
const defaultTestDirectories = ['__tests__', 'fixtures', '__fixtures__', 'testdata', 'e2e', 'i18n', 'locales', 'translations']
const ignoredFiles = ['.git', '.borea.toml', '.borea.json', defaultBaseline]
const privatePaths = ['.hg', '.svn', '.ssh', '.aws', '.gnupg', '.npmrc']
const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true })
const gitPrefix = ['-c', 'core.fsmonitor=false', '--no-optional-locks']
const confinedPaths = 10_000
const confinedFileBytes = 4 * 1024 * 1024
const confinedScanBytes = 64 * 1024 * 1024

function project(options: RepositoryOptions): Project {
  const requestedRoot = resolve(options.root ?? '.')
  let root: string
  try {
    root = realpathSync(requestedRoot)
    if (!lstatSync(root).isDirectory()) throw new Error()
  } catch { throw new Error('Cannot scan repository; expected a root directory.') }
  const policy = options.noConfig || options.confined ? {} : loadConfig(root, options.configPath)
  const baselineFile = !options.confined && options.baselinePath !== undefined ? resolve(root, options.baselinePath) : policy.baselinePath
  return { requestedRoot, root, policy, baselineFile }
}

function git(cwd: string, ...args: string[]) {
  // check-ignore accepts literal paths already and rejects pathspec magic.
  const argv = args[0] === 'check-ignore' ? [...gitPrefix, ...args] : [...gitPrefix, '--literal-pathspecs', ...args]
  return spawnSync('git', argv, { cwd, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, windowsHide: true })
}

// Do not attribute uncommitted source, ignored direct inputs or another
// worktree's files to the commit that happened to be checked out here.
export function scanCommit(paths: readonly string[]): string | undefined {
  const head = git('.', 'rev-parse', '--verify', 'HEAD^{commit}')
  const sha = head.stdout?.trim()
  if (head.status !== 0 || !sha || !/^[a-f0-9]{40}(?:[a-f0-9]{24})?$/.test(sha)) return
  const scope = paths.length ? paths : ['.']
  if (paths.length && git('.', 'check-ignore', '--', ...paths.map(path => resolve(path))).status !== 1) return
  const status = git('.', 'status', '--porcelain', '--untracked-files=normal', '--', ...scope)
  if (status.status === 0 && !status.stdout) return sha
}

function gitFiles(repo: string, scopes: string[], changedOnly?: true | string): string[] {
  const pathspecs = scopes.includes('') ? [] : scopes
  function files(command: string, ...args: string[]): string[] {
    const result = git(repo, command, '-z', ...args, '--', ...pathspecs)
    if (result.status !== 0) throw new Error('Cannot list repository files with Git.')
    const paths = result.stdout.split('\0')
    paths.pop() // Git terminates every path with NUL.
    return paths
  }
  if (changedOnly === undefined) return files('ls-files', '--cached', '--others', '--exclude-standard')
  const ref = changedOnly === true ? 'HEAD' : changedOnly
  const commit = git(repo, 'rev-parse', '--verify', '--end-of-options', `${ref}^{commit}`)
  const oid = commit.stdout?.trim()
  if (commit.status !== 0 || !oid || !/^(?:[\da-f]{40}|[\da-f]{64})$/.test(oid)) {
    if (changedOnly !== true) throw new Error('Cannot resolve the changed-only Git ref to a commit.')
    const head = git(repo, 'symbolic-ref', '--quiet', 'HEAD')
    const branch = head.stdout?.trimEnd()
    if (head.status !== 0 || !branch?.startsWith('refs/heads/') ||
        git(repo, 'show-ref', '--verify', '--quiet', branch).status !== 1) {
      throw new Error('Cannot resolve Git HEAD for changed-only scan.')
    }
    return files('ls-files', '--cached', '--others', '--exclude-standard')
  }
  const tracked = files('diff', '--name-only', '--no-renames', '--no-ext-diff', '--no-textconv', '--diff-filter=ACMTU', oid)
  for (const file of files('ls-files', '--others', '--exclude-standard')) tracked.push(file)
  return tracked
}

function select(paths: readonly string[], options: RepositoryOptions, { root, requestedRoot, policy, baselineFile }: Project, coverage?: CoverageTracker): Input[] {
  if (options.confined && options.changedOnly !== undefined) throw new Error('Changed-only is unavailable in a confined scan.')
  const operands = paths.length ? paths : ['.']
  const selected = new Map<string, Input>()
  const directories = new Map<string, DirectoryState>([[root, 'safe']])
  const worktrees = new Map<string, string | undefined>()
  const gitScopes = new Map<string, string[]>()
  const ignoredByPolicy = ignoreMatcher(policy.ignorePaths)
  let traversed = operands.length

  function directoryState(path: string): DirectoryState {
    const cached = directories.get(path)
    if (cached !== undefined) return cached
    const parent = dirname(path)
    let state: DirectoryState = path === parent ? 'safe' : directoryState(parent)
    if (state === 'safe') {
      try {
        const stat = lstatSync(path, { throwIfNoEntry: false })
        state = !stat ? 'missing' : stat.isDirectory() ? 'safe' : 'blocked'
      } catch { state = 'blocked' }
    }
    directories.set(path, state)
    return state
  }

  function ignored(path: string, directory = false): boolean {
    if (path === root) return false
    if (path === policy.file || path === baselineFile || ignoredFiles.includes(basename(path))) return true
    const local = relative(root, path).split(sep)
    if (options.confined && local.some(part => privatePaths.includes(part))) return true
    const parents = directory ? local : local.slice(0, -1)
    return parents.some(part => ignoredDirectories.includes(part) || (!options.includeTests && defaultTestDirectories.includes(part)) || part.startsWith('.borea-write-')) ||
      ignoredByPolicy(local.join('/'))
  }

  function add(path: string, direct = false) {
    if (selected.has(path) || options.importedPaths?.has(path)) return
    if (ignored(path) || directoryState(dirname(path)) !== 'safe') {
      if (!ignoredFiles.includes(basename(path))) coverage?.skip('File excluded by path policy or unsafe parent')
      return
    }
    // The adjacent lock is a workflow input, not a separately scannable manifest.
    if (!direct && path.endsWith(`${sep}.github${sep}workflows${sep}actions.lock`)) return
    selected.set(path, { file: relative(root, path).split(sep).join('/'), path, direct })
  }

  function worktree(dir: string): string | undefined {
    if (options.confined) return undefined
    if (!worktrees.has(dir)) {
      const discovered = git(dir, 'rev-parse', '--show-toplevel')
      const repo = discovered.stdout?.replace(/\n$/, '')
      worktrees.set(dir, discovered.status === 0 && repo && isAbsolute(repo) ? resolve(repo) : undefined)
    }
    return worktrees.get(dir)
  }

  function enlist(repo: string, path: string) {
    const scope = relative(repo, path).split(sep).join('/')
    if (scope === '..' || scope.startsWith('../') || isAbsolute(scope)) throw new Error('Scan path is outside its Git worktree.')
    const scopes = gitScopes.get(repo)
    if (scopes) scopes.push(scope)
    else gitScopes.set(repo, [scope])
  }

  function walk(start: string) {
    const pending = [start]
    while (pending.length) {
      const directory = pending.pop()!
      let handle
      try {
        if (options.confined && realpathSync(directory) !== directory) {
          coverage?.skip('Unsafe directory', 0)
          continue
        }
        if (!options.confined && directory !== start && lstatSync(resolve(directory, '.git'), { throwIfNoEntry: false })) {
          const repo = worktree(directory)
          if (repo === directory) { enlist(repo, directory); continue }
        }
        handle = opendirSync(directory)
      } catch {
        if (directory === start) throw new Error('Cannot read scan directory.')
        coverage?.skip('Unreadable directory', 0)
        continue
      }
      try {
        for (let entry = handle.readSync(); entry; entry = handle.readSync()) {
          if (options.confined && ++traversed > confinedPaths) throw new ConfinedLimitError('Confined scan exceeds the repository path limit; scan fewer paths.')
          const fullPath = resolve(directory, entry.name)
          if (entry.isDirectory()) {
            if (!ignored(fullPath, true)) pending.push(fullPath)
            else if (entry.name !== '.git') coverage?.skip('Directory excluded by path policy', 0)
          } else if (entry.isFile()) add(fullPath)
          else coverage?.skip('Symlink or non-regular file')
        }
      } finally { handle.closeSync() }
    }
  }

  if (options.confined && traversed > confinedPaths) throw new ConfinedLimitError('Confined scan exceeds the repository path limit; scan fewer paths.')
  let directPath: string | undefined
  for (const operand of operands) {
    const requested = resolve(requestedRoot, operand)
    const local = relative(requestedRoot, requested)
    const isLocal = local !== '..' && !local.startsWith(`..${sep}`) && !isAbsolute(local)
    if (options.confined && !isLocal) throw new Error('Scan path is outside the root directory.')
    const path = isLocal ? resolve(root, local) : requested
    if (ignored(path) || directoryState(dirname(path)) === 'blocked') {
      coverage?.skip('Path excluded by policy or unsafe parent')
      continue
    }
    let stat: Stats | undefined
    try { stat = lstatSync(path, { throwIfNoEntry: false }) } catch {
      throw new Error('Cannot read scan path.')
    }
    if (stat?.isSymbolicLink() || (stat?.isDirectory() && ignored(path, true))) {
      coverage?.skip('Symlink or excluded directory', stat.isDirectory() ? 0 : 1)
      continue
    }
    if (operands.length === 1 && stat?.isFile() && options.direct !== false) directPath = path
    if (options.changedOnly !== undefined) {
      let directory = stat?.isDirectory() ? path : dirname(path)
      while (directoryState(directory) !== 'safe' && dirname(directory) !== directory) directory = dirname(directory)
      const repo = worktree(directory)
      if (!repo) throw new Error('Changed-only scan requires a Git worktree.')
      enlist(repo, path)
    } else if (stat?.isFile()) add(path, directPath === path)
    else if (stat?.isDirectory()) {
      const repo = worktree(path)
      if (repo) enlist(repo, path)
      else walk(path)
    } else throw new Error('Cannot scan path; expected a regular file or directory.')
  }

  for (const [repo, scopes] of gitScopes) {
    for (const candidate of gitFiles(repo, scopes, options.changedOnly)) {
      const path = resolve(repo, candidate)
      add(path, directPath === path)
    }
  }
  return [...selected.values()].sort((a, b) => a.file < b.file ? -1 : a.file > b.file ? 1 : 0)
}

function readSource(input: Input, budget?: ReadBudget): { content: string; stat: Stats } | undefined {
  let fd: number | undefined
  try {
    // Git can list deleted files, symlinks and submodules. Check without following links.
    if (!lstatSync(input.path, { throwIfNoEntry: false })?.isFile()) return undefined
    if (budget) {
      // Directory checks from discovery may be stale by the time a file is read.
      const parent = dirname(input.path)
      if (realpathSync(parent) !== parent) return undefined
    }
    fd = openSync(input.path, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | constants.O_NONBLOCK)
    const stat = fstatSync(fd)
    if (!stat.isFile()) return undefined
    let bytes: Buffer
    if (budget) {
      if (stat.size > Math.min(confinedFileBytes, budget.bytes)) throw new ConfinedLimitError('Confined scan exceeds its file or total byte limit; scan fewer or smaller files.')
      // Bound reads even if a file grows after opening; the extra byte detects growth.
      const buffer = Buffer.allocUnsafe(stat.size + 1)
      let count = 0
      while (count < buffer.length) {
        const read = readSync(fd, buffer, count, buffer.length - count, null)
        if (read === 0) break
        count += read
      }
      if (count > stat.size) throw new ConfinedLimitError('A file grew during the confined scan; retry after it stops changing.')
      budget.bytes -= count
      bytes = buffer.subarray(0, count)
    } else bytes = readFileSync(fd)
    if (bytes.includes(0)) return undefined
    try { return { content: decoder.decode(bytes), stat } } catch { return undefined }
  } catch (error) {
    if (error instanceof ConfinedLimitError) throw error
    if (input.direct) throw new Error('Cannot read scan file.')
    return undefined
  } finally {
    if (fd !== undefined) closeSync(fd)
  }
}

export function applyFix(path: string, before: Stats, fixed: string, sourceSha256: string) {
  try {
    writeFileAtomically(path, fixed, before.mode & 0o777, () => {
      const current = readSource({ path, file: path, direct: true })
      if (!current || createHash('sha256').update(current.content).digest('hex') !== sourceSha256) throw new Error()
      const stat = lstatSync(path)
      if (!stat.isFile() || stat.ino !== before.ino || stat.dev !== before.dev ||
        stat.mtimeMs !== before.mtimeMs || stat.ctimeMs !== before.ctimeMs || stat.size !== before.size) throw new Error()
    })
  } catch { throw new Error('Cannot apply Borea fix; the file changed or is not writable.') }
}

export function inspectPaths(paths: readonly string[] = [], options: RepositoryOptions = {}): EngineName[] {
  const found = new Set<EngineName>()
  const budget = options.confined ? { bytes: confinedScanBytes } : undefined
  for (const input of select(paths, options, project(options))) {
    const source = readSource(input, budget)
    if (!source) continue
    for (const { engine } of classifyFile(input.file, source.content, { direct: input.direct })) found.add(engine)
  }
  return [...found].sort()
}

export function scanPaths(paths: readonly string[] = [], options: RepositoryOptions = {}): RepositoryResult {
  const projectInfo = project(options)
  const { root, policy, baselineFile } = projectInfo
  const baseline = options.noBaseline || options.confined
    ? undefined : options.baseline ?? loadBaseline(baselineFile ?? resolve(root, defaultBaseline), baselineFile === undefined)
  const rules: ScanOptions = {
    only: options.only ?? policy.only,
    exclude: options.exclude ?? policy.exclude,
    disableRules: options.disableRules ?? policy.disableRules,
    severityOverrides: options.severityOverrides && policy.severityOverrides
      ? { ...policy.severityOverrides, ...options.severityOverrides } : options.severityOverrides ?? policy.severityOverrides,
    baseline,
    now: options.now,
    sriAssets: options.sriAssets,
    sriAllowedHosts: options.sriAllowedHosts,
    envContract: options.envContract,
    licenseMetadata: options.licenseMetadata,
  }
  const findings: Finding[] = []
  const coverage = new CoverageTracker()
  const fixes: FileFix[] = []
  const patches: string[] = []
  const sources = options.captureSources || options.inventory ? new Map<string, string>() : undefined
  const locks = new Map<string, string | undefined>()
  const base = options.reviewBase && !options.confined ? reviewBase(root, options.reviewBase) : undefined
  const before = base ? new Map<string, PriorScan>() : undefined
  let parseError: string | undefined
  const budget = options.confined ? { bytes: confinedScanBytes } : undefined
  for (const input of select(paths, options, projectInfo, coverage)) {
    const source = readSource(input, budget)
    if (!source) { coverage.skip('Unreadable, binary or non-regular file'); continue }
    let actionsLock = options.actionsLock
    if (actionsLock === undefined && /(?:^|\/)\.github\/workflows\/[^/]+\.ya?ml$/.test(input.file)) {
      const path = resolve(dirname(input.path), 'actions.lock')
      if (!locks.has(path)) locks.set(path, readSource({ path, file: 'actions.lock', direct: false }, budget)?.content)
      actionsLock = locks.get(path)
    }
    const scanOptions = { ...rules, direct: input.direct, actionsLock }
    let { content } = source
    let result = scanContent(input.file, content, scanOptions)
    if (input.direct && result.parseError) {
      const format = extname(input.file).toLowerCase() === '.json' ? 'JSON' : 'YAML'
      parseError = `Invalid ${format}: ${JSON.stringify(redactSecrets(input.file))}`
    }
    if (base && before && result.coverage.scannedFiles) {
      const prior = base(input.file, scanOptions)
      if (prior) before.set(input.file, prior)
    }
    if (!result.parseError && result.summary.total && (options.fix || options.dryRun)) {
      const fixed = fixContent(input.file, content, scanOptions)
      const applied = fixed.changed && !options.dryRun && fixed.status === 'verified'
      if (applied) {
        applyFix(input.path, source.stat, fixed.fixed, fixed.sourceSha256)
        content = fixed.fixed
        result = scanContent(input.file, content, scanOptions)
      } else if (options.dryRun && fixed.changed) patches.push(fixed.diff)
      for (const record of fixed.fixes) fixes.push({ ...record, file: input.file, applied })
    }
    for (const finding of result.findings) findings.push(finding)
    coverage.add(result.coverage)
    if (sources && (options.inventory ? isAiSource(input.file, content) : result.findings.length)) sources.set(input.file, content)
  }
  const scope = coverage.result()
  return { ...summarize(findings, scope), fixes, patches, failOn: policy.failOn, ...(sources && { sources }), ...(before && { before }), ...(parseError && { parseError }),
    ...(scope.enginesRun.length && { checkedEngines: scope.enginesRun }),
    ...(rules.disableRules?.length && { disabledRules: rules.disableRules }) }
}
