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

export interface Finding {
  engine: EngineName
  tool: EngineName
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
  suppressed?: { reason: string; expires?: string; expired?: boolean }
}

export function isSuppressed(finding: Finding): boolean {
  return !!finding.suppressed && !finding.suppressed.expired
}

export interface ScanOptions {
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

export interface ScanResult {
  findings: Finding[]
  summary: Record<Severity | 'total', number>
  suppressedCount: number
  checkedEngines?: readonly EngineName[]
  disabledRules?: readonly string[]
  parseError?: string
}

export interface FixResult {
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
  cwe?: string
}

export interface Adapter {
  rules: readonly RuleInfo[]
  scan(context: AdapterContext): readonly RawFinding[]
  fix?(context: AdapterContext, active: readonly Finding[]): string | undefined
  /** Rules with a built-in fix, subject to source and policy checks. */
  fixRules?: readonly string[]
}
