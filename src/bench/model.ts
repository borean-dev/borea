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
