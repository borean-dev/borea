import type { Coverage, EngineName } from './types.ts'

export function coverageOf(scannedFiles: number, skippedFiles: number, enginesRun: readonly EngineName[],
  skippedEngines: readonly EngineName[], reasons: readonly string[]): Coverage {
  return {
    status: !scannedFiles ? 'skipped' : skippedFiles || reasons.length || skippedEngines.length ? 'partial' : 'complete',
    scannedFiles, skippedFiles, enginesRun, skippedEngines,
    reasons: !scannedFiles && !reasons.length ? ['No files selected'] : reasons.length > 1 ? [...new Set(reasons)] : reasons,
  }
}

/** An engine can run on one file and be skipped on another. Keep both observations. */
export class CoverageTracker {
  private scanned = 0
  private skipped = 0
  private run = new Set<EngineName>()
  private omitted = new Set<EngineName>()
  private reasons = new Set<string>()

  skip(reason: string, files = 1) {
    this.skipped += files
    this.reasons.add(reason)
  }

  add(coverage: Coverage) {
    this.scanned += coverage.scannedFiles
    this.skipped += coverage.skippedFiles
    for (const engine of coverage.enginesRun) this.run.add(engine)
    for (const engine of coverage.skippedEngines) this.omitted.add(engine)
    for (const reason of coverage.reasons) this.reasons.add(reason)
  }

  result(): Coverage {
    return coverageOf(this.scanned, this.skipped, [...this.run].sort(), [...this.omitted].sort(), [...this.reasons].sort())
  }
}
