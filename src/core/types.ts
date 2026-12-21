import type { ComplianceControls } from './compliance.ts'
import type { EngineName } from './engines.ts'
export type { EngineName }

export const severities = ['critical', 'high', 'medium', 'low', 'info'] as const
export type Severity = typeof severities[number]
export type Threshold = Severity | 'none'
export type Category = 'cloud' | 'kubernetes' | 'ci-cd' | 'database' | 'ai-mcp' | 'appsec' | 'supply-chain' | 'crypto-dns' | 'contracts'

export interface RuleInfo {
  id: string
  engine: EngineName
  title: string
  severity: Severity
  category: Category
  summary: string
  fix: string
  url: string
  compliance: ComplianceControls
  cwe?: string
}

export interface ImportedSubject {
  target: string
  name?: string
  purl?: string
  version?: string
}

export interface Provenance {
  reportedBy: string[]
  computedBy: string[]
}

export interface VexDisposition {
  state: string
  issuer?: string
  justification?: string
  applied: boolean
}

export interface Finding {
  engine: EngineName | 'External'
  tool: string
  provenance?: Provenance
  /** Original diagnostics behind a merged result, without source or scanner prose. */
  observations?: Array<Provenance & { ruleId: string; severity: Severity; file: string; line: number; column?: number }>
  subject?: ImportedSubject
  aliases?: string[]
  dispositions?: VexDisposition[]
  ruleId: string
  title: string
  file: string
  line: number
  column?: number
  severity: Severity
  message: string
  fix: string
  url: string
  category: Category
  compliance: ComplianceControls
  cwe?: string
  fingerprint: string
  /** SHA-256 of the credential, independent of its source location. */
  secretFingerprint?: string
  suppressed?: { reason: string; expires?: string; expired?: boolean }
}

export function isSuppressed(finding: Finding): boolean {
  return !!finding.suppressed && !finding.suppressed.expired
}

export interface ScanOptions {
  /** Repository-provided .github/workflows/actions.lock; never fetched by the core. */
  actionsLock?: string
  direct?: boolean
  only?: readonly EngineName[]
  exclude?: readonly EngineName[]
  disableRules?: readonly string[]
  severityOverrides?: Readonly<Record<string, Severity>>
  baseline?: ReadonlySet<string>
  now?: Date
  /** Trusted exact resource bytes keyed by URL. The core never downloads them. */
  sriAssets?: Readonly<Record<string, string | Uint8Array>>
  sriAllowedHosts?: readonly string[]
  envContract?: string
  licenseMetadata?: Readonly<Record<string, string>>
}

export interface Coverage {
  status: 'complete' | 'partial' | 'skipped'
  scannedFiles: number
  skippedFiles: number
  enginesRun: readonly EngineName[]
  skippedEngines: readonly EngineName[]
  reasons: readonly string[]
}

export interface ScanResult {
  coverage: Coverage
  inventory?: Array<ImportedSubject & { reportedBy: string[] }>
  fixes?: readonly FileFix[]
  findings: Finding[]
  summary: Record<Severity | 'total', number>
  suppressedCount: number
  checkedEngines?: readonly EngineName[]
  disabledRules?: readonly string[]
  parseError?: string
}

export type FixStatus = 'verified' | 'needs-review' | 'failed'
/** Half-open UTF-16 offsets and inclusive one-based line numbers in the original source. */
export interface FixSpan { start: number; end: number; startLine: number; endLine: number }
export interface FixRecord {
  engine: EngineName
  ruleId: string
  fixId: string
  sourceSha256: string
  spans: FixSpan[]
  /** Only original diagnostics actually resolved by the verified candidate. */
  resolvedLines: number[]
  status: FixStatus
}

export interface FileFix extends FixRecord {
  file: string
  applied: boolean
}

export interface FixResult {
  sourceSha256: string
  fixes: FixRecord[]
  status: FixStatus
  changed: boolean
  fixed: string
  appliedRules: string[]
  diff: string
}

export interface AdapterContext {
  file: string
  content: string
  kind: string
  now?: Date
  options: ScanOptions
}

export interface RawFinding {
  ruleId: string
  title?: string
  line?: number
  column?: number
  severity?: string
  message?: string
  fix?: string
  evidence?: string
  secretFingerprint?: string
  cwe?: string
}

export interface Adapter {
  rules: readonly RuleInfo[]
  scan(context: AdapterContext): readonly RawFinding[]
  fix?(context: AdapterContext, active: readonly Finding[]): string | undefined
  /** Rules with a built-in fix, subject to source and policy checks. */
  fixRules?: readonly string[]
}
