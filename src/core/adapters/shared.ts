import { complianceForRule } from '../compliance.ts'
import { engineInfo, engineUrl } from '../engines.ts'
import type { EngineName, RuleInfo, Severity } from '../types.ts'

export function severityOf(value?: string): Severity | undefined {
  switch (value?.toLowerCase()) {
    case 'critical': return 'critical'
    case 'error': case 'breaking': case 'high': return 'high'
    case 'warn': case 'warning': case 'risky': case 'moderate': case 'medium': return 'medium'
    case 'notice': case 'low': return 'low'
    case 'compatible': case 'informational': case 'info': return 'info'
  }
}

export type RuleEntry = { id: string; title: string; severity: string; summary: string; fix: string; cwe?: string; url?: string }

export function rulesFor(engine: EngineName, entries: readonly RuleEntry[]): RuleInfo[] {
  return entries.map(({ severity, url, ...rule }) => ({
    ...rule, engine, severity: severityOf(severity) ?? 'info', category: engineInfo[engine][1], url: url ?? engineUrl(engine),
    compliance: complianceForRule(engine, rule.id),
  }))
}
