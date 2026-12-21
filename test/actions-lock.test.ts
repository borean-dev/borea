import { expect, test } from 'bun:test'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fixContent, formatReport, scanContent } from '../src/core/index.ts'
import { scanPaths } from '../src/fs-scanner.ts'

const ci = '.github/workflows/ci.yml'
const other = '.github/workflows/other.yml'
const commit = '11bd71901bbe5b1630ceea73d27597364c9af683'
const checkout = 'actions/checkout@v4'
const reusable = 'example/shared/.github/workflows/test.yml@main'
const workflow = `on: push
permissions: read-all
jobs:
  build:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: ${checkout}
      - uses: actions/checkout@v3
      - uses: example/build@main
  remote:
    uses: ${reusable}
  reviewed:
    uses: example/shared/.github/workflows/test.yml@${commit}
  local:
    uses: ./.github/workflows/local.yml
`
const lock = `# Machine-generated workflow lock
version: 'v0.0.3'
workflows:
    '${ci}':
        - '${checkout}'
        - '${reusable}'
    '.github/workflows/release.yml':
        - 'example/build@main'
dependencies:
    '${checkout}':
        ref: 'v4'
        commit: 'sha1-${commit}'
        owner_id: 44036562
        repo_id: 197814629
    'example/build@main':
        ref: 'main'
        commit: 'sha1-${commit}'
    '${reusable}':
        ref: 'main'
        commit: 'sha1-${commit}'
`
const only = ['GHALint'] as const

function mutable(file: string, actionsLock?: string) {
  const result = scanContent(file, workflow, { only, actionsLock })
  expect(result.parseError).toBeUndefined()
  return result.findings.filter(f => f.ruleId === 'GA003')
}

test('actions.lock covers only the exact action refs listed for this workflow, never reusable jobs', () => {
  const findings = mutable(ci, lock)
  expect(findings.map(f => f.line)).toEqual([9, 10, 12])
  expect(findings[2].message).toContain('lockfiles do not lock reusable workflows')
  expect(mutable(other, lock).map(f => f.line)).toEqual([8, 9, 10, 12])
  expect(mutable(ci).find(f => f.line === 12)?.message).toContain('lockfiles do not lock reusable workflows')
})

test('JSON enrollment leaves unrelated risks and fixes active on a locked checkout', () => {
  const actionsLock = JSON.stringify({ workflows: { [ci]: [checkout] }, dependencies: { [checkout]: { ref: 'v4', commit } } })
  const options = { only, actionsLock }
  const result = scanContent(ci, workflow, options)
  expect(result.findings.filter(f => f.line === 8).map(f => f.ruleId)).toEqual(['GA010'])
  const { fixed } = fixContent(ci, workflow, options)
  expect(fixed).toContain(`uses: ${checkout}\n        with:\n          persist-credentials: false`)
  expect(scanContent(ci, fixed, options).findings.filter(f => f.line === 8)).toEqual([])
})

test('compact lock entries still require enrollment, an exact ref and a full commit', () => {
  const inline = JSON.stringify({ workflows: { [ci]: { actions: { [checkout]: commit, 'example/build@main': { sha: commit } } } } })
  expect(mutable(ci, inline).map(f => f.line)).toEqual([9, 12])
  const shared = JSON.stringify({ workflows: [ci], actions: { [checkout]: commit } })
  expect(mutable(ci, shared).map(f => f.line)).toEqual([9, 10, 12])
  expect(mutable(other, shared).map(f => f.line)).toEqual([8, 9, 10, 12])
})

test('malformed, missing and inconsistent lock entries cannot silence workflow findings', () => {
  for (const source of [lock + 'broken: [', lock.split('dependencies:')[0], lock.replace(`sha1-${commit}`, 'abc123'),
    lock.replace("ref: 'v4'", "ref: 'v3'"), lock + `workflows: {}\n`]) {
    expect(mutable(ci, source).map(f => f.line)).toEqual([8, 9, 10, 12])
  }
})

test('PR verification badges apply only to the repaired refs, not every GA003 in that workflow', () => {
  const report = scanContent(ci, workflow, { only })
  const preview = fixContent(ci, workflow, { only })
  const fixes = preview.fixes.map(f => ({ ...f, file: ci, applied: false }))
  const review = formatReport({ ...report, fixes }, 'markdown', { pr: true })
  const refs = review.split('\n').filter(row => row.includes('GHALint/GA003'))
  expect(refs).toHaveLength(4)
  expect(refs[0]).toContain('[verified, preview]')
  for (const ref of refs.slice(1)) expect(ref).toContain('[needs-review]')
  expect(refs[3]).toContain('lockfiles do not lock reusable workflows')
})

test('scanPaths discovers the adjacent lock for both a directory scan and a single selected workflow', () => {
  const root = mkdtempSync(join(tmpdir(), 'borea-actions-lock-'))
  try {
    mkdirSync(join(root, '.github/workflows'), { recursive: true })
    for (const file of [ci, other]) writeFileSync(join(root, file), workflow)
    writeFileSync(join(root, '.github/workflows/actions.lock'), lock)
    const { findings } = scanPaths([], { root, only })
    expect(findings.filter(f => f.ruleId === 'GA003').map(f => [f.file, f.line])).toEqual([
      [ci, 9], [ci, 10], [ci, 12],
      [other, 8], [other, 9], [other, 10], [other, 12],
    ])
    const selected = scanPaths([ci], { root, only })
    expect(selected.findings.filter(f => f.ruleId === 'GA003').map(f => f.line)).toEqual([9, 10, 12])
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})
