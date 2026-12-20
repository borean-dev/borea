import { expect, test } from 'bun:test'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { engineNames } from '../src/core/index.ts'
import type { BenchmarkResult } from '../src/bench/runner.ts'

const cli = resolve('dist/cli.js')

test('compiled bench scores 200 curated cases across every engine and writes the selected format', () => {
  const directory = mkdtempSync(join(tmpdir(), 'borea-bench-test-'))
  const output = join(directory, 'bench.json')
  try {
    const run = Bun.spawnSync(['node', cli, 'bench', '--format', 'json', '--output', output])
    expect(run.stderr.toString()).toBe('')
    expect(run.exitCode).toBe(0)
    const result = JSON.parse(readFileSync(output, 'utf8')) as BenchmarkResult
    expect(result).toMatchObject({ totalCases: 200, vulnerableCases: 100, hardenedCases: 100, truePositives: 100,
      trueNegatives: 100, falsePositives: 0, falseNegatives: 0, precision: 1, recall: 1, f1: 1, falsePositiveRate: 0 })
    expect(result.totalMs).toBeGreaterThan(0)
    expect(result.avgMsPerCase).toBeCloseTo(result.totalMs / 200, 6)
    expect(Object.keys(result.perEngine).sort()).toEqual([...engineNames].sort())
    for (const engine of engineNames) {
      const counts = result.perEngine[engine]
      expect(counts.vulnerableCases).toBeWithin(3, 6)
      expect(counts.hardenedCases).toBeWithin(3, 6)
      expect(counts.falsePositives + counts.falseNegatives).toBe(0)
    }
    expect(new Set(result.cases.map(c => c.id)).size).toBe(200)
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
    expect(text.stdout.toString()).toContain('200 cases (100 vulnerable, 100 hardened)')
  } finally { rmSync(directory, { recursive: true, force: true }) }
})

test('compiled bench --buffs retains the canonical results and scores each changed fixture separately', () => {
  const run = Bun.spawnSync(['node', cli, 'bench', '--buffs', '--format', 'json'])
  expect(run.stderr.toString()).toBe('')
  expect(run.exitCode).toBe(0)
  const result = JSON.parse(run.stdout.toString()) as BenchmarkResult
  expect(result.canonical).toMatchObject({ totalCases: 200, truePositives: 100, trueNegatives: 100 })
  expect(result.buffs?.vulnerableCases).toBeGreaterThanOrEqual(30)
  expect(result.buffs?.hardenedCases).toBeGreaterThanOrEqual(30)
  expect(result.combined?.totalCases).toBe(200 + result.buffs!.totalCases)
  for (const score of [result.canonical!, result.buffs!, result.combined!]) {
    expect(score).toMatchObject({ precision: 1, recall: 1, falsePositives: 0, falseNegatives: 0, evasionRate: 0, falsePositiveRate: 0 })
    expect(score.totalMs).toBeGreaterThan(0)
  }
  expect(new Set(result.cases.map(sample => sample.id)).size).toBe(result.combined!.totalCases)
  const mutated = result.cases.filter(sample => sample.id.startsWith('buffs/'))
  for (const id of ['MG015', 'MG016', 'MG017', 'LG015', 'LG016', 'LG017', 'KG001', 'RB002', 'GA003', 'DW001', 'NG005', 'SG001']) {
    expect(mutated.some(sample => sample.expected.includes(id) && sample.observed.includes(id))).toBe(true)
  }
  expect(mutated.filter(sample => sample.outcome === 'trueNegatives').every(sample => !sample.observed.length)).toBe(true)
})
