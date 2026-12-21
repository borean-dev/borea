import { spawnSync } from 'node:child_process'
import { existsSync, lstatSync, mkdirSync, writeFileSync } from 'node:fs'
import { defaultBaseline, writeBaseline } from './baseline.ts'
import { engineNames, type Threshold } from './core/index.ts'
import { inspectPaths, scanPaths } from './fs-scanner.ts'
import { installHooks } from './hooks.ts'

const branch = 'borea/setup-devsecops'
const workflowFile = '.github/workflows/borea.yml'
const publish = `git push -u origin ${branch}\ngh pr create --head ${branch} --title "Set up Borea DevSecOps" --body "Review the Borea policy, baseline, workflow and agent guardrails."`
// Source builds use the last published release. Tagged builds embed their own immutable Action revision.
declare const BOREA_ACTION_SHA: string
const actionSha = typeof BOREA_ACTION_SHA === 'string' ? BOREA_ACTION_SHA : 'f2725a541d41b6461ac687415f732d632cab1036'

function workflow(threshold: Threshold) {
  return `name: Borea DevSecOps
on: [pull_request]
permissions:
  contents: read
  pull-requests: write
  security-events: write
jobs:
  borea:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
        with:
          fetch-depth: 0
          persist-credentials: false
      - uses: borean-dev/borea@${actionSha}
        with:
          path: .
          profile: fast
          fail-on: ${threshold}
          changed-only: 'true'
          comment-pr: 'true'
          upload-sarif: 'true'
`
}

function git(...args: string[]) {
  const result = spawnSync('git', ['-c', 'core.fsmonitor=false', '--literal-pathspecs', ...args], { encoding: 'utf8', windowsHide: true })
  if (result.status !== 0) throw Error(`Git ${args[0]} failed. Check the worktree, branch and Git identity.`)
  return result.stdout
}

export function init({ ci, pr, dryRun, threshold = 'high' }: { ci?: boolean; pr?: boolean; dryRun?: boolean; threshold?: Threshold }) {
  if (dryRun) {
    if (!pr) throw Error('Use init --dry-run with --pr.')
    console.log(`Dry run: create branch ${branch}, run borea init --ci (fail-on: ${threshold}), and commit .borea.toml, ${defaultBaseline}, ${workflowFile} and agent guardrails.\n${publish}`)
    return
  }
  const worktree = pr && existsSync('.git')
  if (worktree && git('status', '--porcelain', '--untracked-files=normal')) throw Error('Start borea init --pr from a clean Git worktree.')
  if (pr && !worktree && spawnSync('git', ['rev-parse', '--is-inside-work-tree'], { encoding: 'utf8' }).stdout?.trim() === 'true') {
    throw Error('Run borea init --pr at the Git worktree root.')
  }
  const found = inspectPaths([], { noConfig: true, noBaseline: true })
  const text = ['# Borea DevSecOps repository policy', `fail_on = "${threshold}"`, '',
    `# ${found.length ? 'Detected engines' : 'Available engines'}. Uncomment to restrict coverage.`,
    `# only = ${JSON.stringify(found.length ? found : engineNames)}`, '# exclude_engines = []', '# disable_rules = []',
    '# ignore_paths = ["vendor/**"]', '# baseline = ".borea-baseline.json"', '',
    '# [severity_overrides]', '# "GHALint/GA001" = "medium"', ''].join('\n')
  if (!ci && !pr) {
    writeFileSync('.borea.toml', text, { flag: 'wx' })
    console.log('Created .borea.toml.')
    return
  }
  for (const path of ['.github', '.github/workflows', workflowFile, '.borea.toml', defaultBaseline]) {
    if (lstatSync(path, { throwIfNoEntry: false })?.isSymbolicLink()) throw Error('Cannot initialize through symlinks.')
  }
  const snapshot = existsSync(defaultBaseline) ? undefined : scanPaths([], { noBaseline: true })
  if (worktree) git('switch', '-c', branch)
  const created: string[] = []
  if (!existsSync('.borea.toml') && !existsSync('.borea.json')) {
    writeFileSync('.borea.toml', text, { flag: 'wx' })
    created.push('.borea.toml')
  }
  if (snapshot) {
    writeBaseline(defaultBaseline, snapshot.findings)
    created.push(defaultBaseline)
  }
  if (!existsSync(workflowFile)) {
    mkdirSync('.github/workflows', { recursive: true })
    writeFileSync(workflowFile, workflow(threshold), { flag: 'wx' })
    created.push(workflowFile)
  }
  // Install the local pre-commit guard only after committing the setup. Existing hooks still run.
  const hooks = installHooks({ profile: 'agent', threshold, includeGit: !worktree })
  if (worktree) {
    const paths = [...created, ...hooks].filter(path => spawnSync('git', ['check-ignore', '-q', '--', path]).status === 1)
    if (paths.length) {
      git('add', '--', ...paths)
      if (git('diff', '--cached', '--name-only', '--', ...paths)) git('commit', '--only', '-m', 'Set up Borea DevSecOps', '--', ...paths)
      else throw Error('Borea is already configured; there are no setup changes to commit.')
    } else throw Error('Git ignores all Borea setup files. Review the repository ignore rules.')
    installHooks({ targets: 'git', profile: 'agent', threshold })
  }
  console.log(`Initialized Borea CI & guardrails: ${[...created, ...hooks].join(', ')}.`)
  if (pr) console.log(`${worktree ? 'Committed locally.' : 'No Git worktree. Commit these files on ' + branch + ' first.'}\n${publish}`)
}
