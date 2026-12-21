import { listRules } from './catalog.ts'
import { complianceFrameworks, complianceIds, controlNames, frameworkNames } from './compliance.ts'
import type { ComplianceFramework } from './compliance.ts'
import { isSuppressed } from './types.ts'
import type { EngineName, ScanResult } from './types.ts'

export interface ComplianceControlSummary {
  id: string
  name: string
  checkedEngines: EngineName[]
  status: 'PASS' | 'FAIL'
  activeFindings: number
  suppressedFindings: number
}

export interface ComplianceFrameworkSummary {
  framework: ComplianceFramework
  name: string
  controls: ComplianceControlSummary[]
}

/** Evidence for the checked scope only, including checks that returned no findings. */
export function summarizeCompliance(result: ScanResult, frameworks: readonly ComplianceFramework[] = complianceFrameworks): ComplianceFrameworkSummary[] {
  const checked = new Set(result.checkedEngines)
  const disabled = new Set(result.disabledRules?.map(rule => rule.toUpperCase()))
  const rules = listRules().filter(rule => checked.has(rule.engine) &&
    !disabled.has(rule.id.toUpperCase()) && !disabled.has(`${rule.engine}/${rule.id}`.toUpperCase()))
  return frameworks.map(framework => {
    const controls = new Map<string, ComplianceControlSummary>()
    const names: Readonly<Record<string, string>> = controlNames[framework]
    function row(id: string): ComplianceControlSummary {
      let control = controls.get(id)
      if (!control) {
        control = { id, name: names[id] ?? id, checkedEngines: [], status: 'PASS', activeFindings: 0, suppressedFindings: 0 }
        controls.set(id, control)
      }
      return control
    }
    for (const rule of rules) for (const id of complianceIds(rule.compliance, framework)) {
      const engines = row(id).checkedEngines
      if (!engines.includes(rule.engine)) engines.push(rule.engine)
    }
    for (const finding of result.findings) for (const id of complianceIds(finding.compliance, framework)) {
      const control = row(id)
      if (finding.engine !== 'External' && !control.checkedEngines.includes(finding.engine)) control.checkedEngines.push(finding.engine)
      if (isSuppressed(finding)) control.suppressedFindings++
      else { control.activeFindings++; control.status = 'FAIL' }
    }
    for (const row of controls.values()) row.checkedEngines.sort()
    return { framework, name: frameworkNames[framework], controls: [...controls.values()].sort((a, b) => a.id.localeCompare(b.id, 'en', { numeric: true })) }
  })
}
