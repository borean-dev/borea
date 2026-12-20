import { diffSpecs, engineNames, isSuppressed, scanContent, VERSION } from '../core/index.ts'
import type { EngineName } from '../core/index.ts'
import { auditDate, corpus } from './corpus.ts'
import { buffs } from './buffs.ts'
import { expandPairs, type BenchCase } from './model.ts'

export const benchFormats = ['text', 'json', 'markdown'] as const
export type BenchFormat = typeof benchFormats[number]

type Outcome = 'truePositives' | 'falseNegatives' | 'trueNegatives' | 'falsePositives'
type Score = Record<Outcome, number> & { totalCases: number; vulnerableCases: number; hardenedCases: number; totalMs: number }
type Metrics = Score & { precision: number; recall: number; f1: number; evasionRate: number; falsePositiveRate: number; avgMsPerCase: number }
interface CaseResult { id: string; engine: EngineName; expected: readonly string[]; observed: string[]; outcome: Outcome; ms: number }
export interface BenchmarkResult extends Metrics {
  version: string
  auditDate: string
  perEngine: Record<EngineName, Metrics>
  cases: CaseResult[]
  canonical?: Metrics
  buffs?: Metrics
  combined?: Metrics
}

const emptyScore = (): Score => ({ totalCases: 0, vulnerableCases: 0, hardenedCases: 0, truePositives: 0, falseNegatives: 0, trueNegatives: 0, falsePositives: 0, totalMs: 0 })
const ratio = (numerator: number, denominator: number) => denominator ? numerator / denominator : 0

function metrics(score: Score): Metrics {
  const { truePositives: tp, falseNegatives: fn, trueNegatives: tn, falsePositives: fp } = score
  return { ...score, precision: ratio(tp, tp + fp), recall: ratio(tp, tp + fn), f1: ratio(2 * tp, 2 * tp + fp + fn),
    evasionRate: ratio(fn, tp + fn), falsePositiveRate: ratio(fp, fp + tn), avgMsPerCase: ratio(score.totalMs, score.totalCases) }
}

function tally(score: Score, outcome: Outcome, vulnerable: boolean, ms: number) {
  score.totalCases++
  score[vulnerable ? 'vulnerableCases' : 'hardenedCases']++
  score[outcome]++
  score.totalMs += ms
}

export function runBenchmark(withBuffs = false): BenchmarkResult {
  const now = new Date(auditDate)
  const engines = new Map(engineNames.map(engine => [engine, emptyScore()]))
  const cases: CaseResult[] = []
  const overall = emptyScore()
  const start = performance.now()
  function run(samples: readonly BenchCase[], prefix = ''): Score {
    const suite = emptyScore()
    const startSuite = performance.now()
    for (const sample of samples) {
      const options = { only: [sample.engine], now }
      const startCase = performance.now()
      const report = sample.previous === undefined ? scanContent(sample.file, sample.content, options) :
        diffSpecs(sample.file, sample.previous, sample.file, sample.content, options)
      const ms = performance.now() - startCase
      const id = prefix + sample.id
      if (report.parseError || !report.checkedEngines?.includes(sample.engine)) throw Error(`Benchmark case ${id} did not run ${sample.engine} successfully.`)
      const observed = [...new Set(report.findings.filter(f => !isSuppressed(f)).map(f => f.ruleId))].sort()
      const matched = sample.expected.every(rule => observed.includes(rule))
      const outcome = sample.vulnerable ? (matched ? 'truePositives' : 'falseNegatives') : (observed.length ? 'falsePositives' : 'trueNegatives')
      tally(suite, outcome, sample.vulnerable, ms)
      tally(overall, outcome, sample.vulnerable, ms)
      tally(engines.get(sample.engine)!, outcome, sample.vulnerable, ms)
      cases.push({ id, engine: sample.engine, expected: sample.expected, observed, outcome, ms })
    }
    suite.totalMs = performance.now() - startSuite
    return suite
  }
  const canonical = run(corpus)
  const mutated = withBuffs ? run(expandPairs(buffs), 'buffs/') : undefined
  overall.totalMs = performance.now() - start
  const combined = metrics(overall)
  return { version: VERSION, auditDate, ...combined,
    ...(mutated && { canonical: metrics(canonical), buffs: metrics(mutated), combined }),
    perEngine: Object.fromEntries([...engines].map(([name, score]) => [name, metrics(score)])) as Record<EngineName, Metrics>,
    cases }
}

export function formatBenchmark(result: BenchmarkResult, format: BenchFormat): string {
  if (format === 'json') return JSON.stringify(result, null, 2)
  const { version, totalMs, avgMsPerCase, perEngine } = result
  const percent = (value: number) => `${(100 * value).toFixed(2)}%`
  function summary({ totalCases, vulnerableCases, hardenedCases, precision, recall, f1, evasionRate, falsePositiveRate, totalMs }: Metrics) {
    return `${totalCases} cases (${vulnerableCases} vulnerable, ${hardenedCases} hardened) · Precision ${percent(precision)} · Recall ${percent(recall)} · F1 ${percent(f1)} · Evasion rate ${percent(evasionRate)} · False positive rate ${percent(falsePositiveRate)} · ${totalMs.toFixed(2)} ms`
  }
  const summaries = result.canonical && result.buffs ? [
    `Canonical: ${summary(result.canonical)}`, `Buffs: ${summary(result.buffs)}`, `Combined: ${summary(result)}`,
  ] : [summary(result)]
  const headings = ['Engine', 'TP', 'FN', 'TN', 'FP', 'Scan ms']
  const rows = Object.entries(perEngine).map(([engine, score]) => [engine, score.truePositives, score.falseNegatives, score.trueNegatives, score.falsePositives, score.totalMs.toFixed(2)])
  const title = `Borea v${version} benchmark`
  const timing = `Wall clock: ${totalMs.toFixed(2)} ms total, ${avgMsPerCase.toFixed(3)} ms per case`
  const errors = result.cases.filter(c => c.outcome === 'falseNegatives' || c.outcome === 'falsePositives')
    .map(c => `${c.id}: expected ${c.expected.join(', ') || 'no findings'}; observed ${c.observed.join(', ') || 'no findings'}`)
  if (format === 'markdown') {
    const table = (cells: readonly (string | number)[]) => `| ${cells.join(' | ')} |`
    return [`## ${title}`, '', summaries.join('\n\n'), '', timing, '', table(headings), table(['---', '---:', '---:', '---:', '---:', '---:']),
      ...rows.map(table), ...(errors.length ? ['', ...errors.map(error => `- ${error}`)] : [])].join('\n')
  }
  return [title, '', ...summaries, timing, '', ...[headings, ...rows].map(row => row.join('\t')), ...errors].join('\n')
}
