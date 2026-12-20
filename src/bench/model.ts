import type { EngineName } from '../core/index.ts'

/** One misconfigured example and one production configuration for the same scenario. */
export interface BenchPair {
  id: string
  engine: EngineName
  file: string
  vulnerable: string
  hardened: string
  expected: readonly string[]
  /** The previous contract, when both variants are evaluated as contract changes. */
  previous?: string
}

export interface BenchCase {
  id: string
  engine: EngineName
  file: string
  content: string
  previous?: string
  vulnerable: boolean
  expected: readonly string[]
}

export function expandPairs(pairs: readonly BenchPair[]): BenchCase[] {
  return pairs.flatMap(({ id, engine, file, vulnerable, hardened, expected, previous }) => [
    { id: `${id}/vulnerable`, engine, file, content: vulnerable, previous, vulnerable: true, expected },
    { id: `${id}/hardened`, engine, file, content: hardened, previous, vulnerable: false, expected: [] },
  ])
}
