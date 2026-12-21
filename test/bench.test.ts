import { expect, test } from 'bun:test'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { engineNames } from '../src/core/index.ts'
import type { BenchmarkResult } from '../src/bench/runner.ts'

const cli = resolve('dist/cli.js')

test('compiled bench scores curated cases across every engine and writes the selected format', () => {
  const directory = mkdtempSync(join(tmpdir(), 'borea-bench-test-'))
  const output = join(directory, 'bench.json')
  try {
    const run = Bun.spawnSync(['node', cli, 'bench', '--format', 'json', '--output', output])
    expect(run.stderr.toString()).toBe('')
    expect(run.exitCode).toBe(0)
    const result = JSON.parse(readFileSync(output, 'utf8')) as BenchmarkResult
    expect(result).toMatchObject({ totalCases: 236, vulnerableCases: 118, hardenedCases: 118, truePositives: 118,
      trueNegatives: 118, falsePositives: 0, falseNegatives: 0, precision: 1, recall: 1, f1: 1, falsePositiveRate: 0 })
    expect(result.totalMs).toBeGreaterThan(0)
    expect(result.avgMsPerCase).toBeCloseTo(result.totalMs / result.totalCases, 6)
    expect(Object.keys(result.perEngine).sort()).toEqual([...engineNames].sort())
    for (const engine of engineNames) {
      const counts = result.perEngine[engine]
      expect(counts.vulnerableCases).toBeGreaterThanOrEqual(3)
      expect(counts.hardenedCases).toBe(counts.vulnerableCases)
      expect(counts.totalCases).toBe(result.cases.filter(sample => sample.engine === engine).length)
      expect(counts.falsePositives + counts.falseNegatives).toBe(0)
    }
    expect(new Set(result.cases.map(c => c.id)).size).toBe(result.totalCases)
    for (const sample of result.cases) {
      if (sample.id.endsWith('/vulnerable')) {
        expect(sample.expected.length).toBeGreaterThan(0)
        expect(sample.observed).toEqual(expect.arrayContaining([...sample.expected]))
      } else expect(sample.observed).toEqual([])
    }
    const markdown = Bun.spawnSync(['node', cli, 'bench', '--format', 'markdown'])
    expect(markdown.exitCode).toBe(0)
    expect(markdown.stdout.toString()).toContain('| ProtoDiff | 3 | 0 | 3 | 0 |')
    const text = Bun.spawnSync(['node', cli, 'bench'])
    expect(text.exitCode).toBe(0)
    expect(text.stdout.toString()).toContain('236 cases (118 vulnerable, 118 hardened)')
  } finally { rmSync(directory, { recursive: true, force: true }) }
})

test('compiled bench --buffs retains the canonical results and scores each changed fixture separately', () => {
  const run = Bun.spawnSync(['node', cli, 'bench', '--buffs', '--format', 'json'])
  expect(run.stderr.toString()).toBe('')
  expect(run.exitCode).toBe(0)
  const result = JSON.parse(run.stdout.toString()) as BenchmarkResult
  expect(result.canonical).toMatchObject({ totalCases: 236, truePositives: 118, trueNegatives: 118 })
  expect(result.buffs).toMatchObject({ totalCases: 124, truePositives: 62, trueNegatives: 62 })
  expect(result.combined?.totalCases).toBe(result.canonical!.totalCases + result.buffs!.totalCases)
  for (const score of [result.canonical!, result.buffs!, result.combined!]) {
    expect(score).toMatchObject({ precision: 1, recall: 1, falsePositives: 0, falseNegatives: 0, evasionRate: 0, falsePositiveRate: 0 })
    expect(score.totalMs).toBeGreaterThan(0)
  }
  expect(new Set(result.cases.map(sample => sample.id)).size).toBe(result.combined!.totalCases)
  const mutated = result.cases.filter(sample => sample.id.startsWith('buffs/'))
  for (const id of ['MG015', 'MG016', 'MG017', 'LG015', 'LG016', 'LG017', 'KG001', 'RB002', 'GA003', 'DW001', 'NG005', 'SG001']) {
    expect(mutated.some(sample => sample.expected.includes(id) && sample.observed.includes(id))).toBe(true)
  }
  for (const suite of [mutated, result.cases.filter(sample => !sample.id.startsWith('buffs/'))]) {
    for (const id of ['KG013', 'KG014']) {
      const sample = suite.find(c => c.engine === 'KubeGate' && c.expected.includes(id))
      expect(sample?.observed).toEqual([id])
    }
    for (const [engine, prefix] of [['SkillGuard', 'SK'], ['SecretGuard', 'SC']] as const) {
      const cases = suite.filter(sample => sample.engine === engine)
      const rules = Array.from({ length: 10 }, (_, i) => prefix + String(i + 1).padStart(3, '0'))
      expect(new Set(cases.flatMap(sample => sample.expected))).toEqual(new Set(rules))
      for (const sample of cases) expect(sample.observed).toEqual(sample.expected)
    }
  }
  expect(mutated.filter(sample => sample.outcome === 'trueNegatives').every(sample => !sample.observed.length)).toBe(true)
})
