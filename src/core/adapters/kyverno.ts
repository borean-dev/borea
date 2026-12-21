import { asString, mapEntry, mapGet, pathGet, seqItems, type YMap, type YNode } from '../../vendor/kubegate/yaml.ts'
import type { RawFinding } from '../types.ts'

export const kyvernoRules = [
  {
    id: 'KG013', severity: 'high', title: 'Legacy Kyverno policy removed in 1.20',
    summary: 'Kyverno 1.20 removed the deprecated kyverno.io/v1 ClusterPolicy and Policy APIs. Legacy rules can no longer enforce admission controls.',
    fix: 'Migrate each rule to a CEL-based ValidatingPolicy, MutatingPolicy or GeneratingPolicy (policies.kyverno.io/v1 or v1alpha1). Verify admission behavior before upgrading to Kyverno 1.20.',
  },
  {
    id: 'KG014', severity: 'medium', title: 'Kyverno CEL policy enforcement gap',
    summary: 'The CEL policy lacks an explicit failurePolicy, has broad matchConstraints or only audits a critical privilege control.',
    fix: 'Set failurePolicy: Fail, narrow matchConstraints.resourceRules to the intended resources and operations, and enforce privilege checks instead of using Audit alone.',
  },
]

function broadMatch(constraints: YNode | undefined): boolean {
  const rules = seqItems(mapGet(constraints, 'resourceRules'))
  return !rules.length || rules.some(rule => {
    const resources = seqItems(mapGet(rule, 'resources'))
    if (!resources.length || resources.some(resource => !asString(resource)?.trim())) return true
    return ['resources', 'apiGroups', 'apiVersions', 'operations'].some(key =>
      seqItems(mapGet(rule, key)).some(value => asString(value)?.includes('*')))
  })
}

const privilegeControl = /privileged|privilege[-_]?escalation|host[-_]?(?:network|pid|ipc|path|process)|run[-_]?as[-_]?(?:non[-_]?root|user|group)|capabilities|cluster[-_]?admin/i

function controlsPrivilege(doc: YMap, spec: YNode | undefined): boolean {
  if (privilegeControl.test(asString(pathGet(doc, 'metadata', 'name')) ?? '')) return true
  // Inspect the parsed CEL, not comments, annotations or neighboring policies.
  return ['validations', 'variables', 'matchConditions', 'mutations', 'generate'].some(key =>
    seqItems(mapGet(spec, key)).some(item => privilegeControl.test(asString(mapGet(item, 'expression')) ?? '')))
}

/** Consume Kyverno policies separately: the workload audit assumes unknown kinds need a namespace. */
export function auditKyverno(doc: YMap, findings: RawFinding[]): boolean {
  const api = asString(mapGet(doc, 'apiVersion'))
  const kind = asString(mapGet(doc, 'kind'))
  if (api === 'kyverno.io/v1' && (kind === 'ClusterPolicy' || kind === 'Policy')) {
    findings.push({ ruleId: 'KG013', line: mapEntry(doc, 'apiVersion')!.line })
    return true
  }
  if ((api !== 'policies.kyverno.io/v1alpha1' && api !== 'policies.kyverno.io/v1') ||
      (kind !== 'ValidatingPolicy' && kind !== 'MutatingPolicy' && kind !== 'GeneratingPolicy')) return false

  const spec = mapGet(doc, 'spec')
  const missingFailure = !asString(mapGet(spec, 'failurePolicy'))?.trim()
  const constraints = mapEntry(spec, 'matchConstraints')
  const broad = broadMatch(constraints?.value)
  const action = mapEntry(spec, 'validationFailureAction')
  const actions = seqItems(mapGet(spec, 'validationActions'))
  const auditOnly = (asString(action?.value) === 'Audit' || actions.some(item => asString(item) === 'Audit')) &&
    !actions.some(item => asString(item) === 'Deny') && controlsPrivilege(doc, spec)
  if (missingFailure || broad || auditOnly) {
    const gaps: string[] = []
    if (missingFailure) gaps.push('missing failurePolicy')
    if (broad) gaps.push('missing or overly broad matchConstraints')
    if (auditOnly) gaps.push('Audit does not enforce the critical privilege control')
    const issue = missingFailure ? undefined : broad ? constraints : action ?? mapEntry(spec, 'validationActions')
    findings.push({
      ruleId: 'KG014', line: issue?.line ?? mapEntry(doc, 'spec')?.line ?? doc.line,
      message: `Kyverno CEL ${kind}: ${gaps.join('; ')}.`,
    })
  }
  return true
}
