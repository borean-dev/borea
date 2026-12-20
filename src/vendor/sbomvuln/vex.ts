import { known, list, object, rows, text, type Inventory } from './parse'
import type { Rule, Severity } from './rules'

export type Report = (rule: Rule, target: string, severity?: Severity, detail?: string) => void
const statuses = ['affected','exploitable','in_triage','under_investigation','not_affected','false_positive','resolved','resolved_with_pedigree','fixed']
const reasons = ['component_not_present','vulnerable_code_not_present','vulnerable_code_not_in_execute_path','vulnerable_code_cannot_be_controlled_by_adversary','inline_mitigations_already_exist',
  'code_not_present','code_not_reachable','requires_configuration','requires_dependency','requires_environment','protected_by_compiler','protected_at_runtime','protected_at_perimeter','protected_by_mitigating_control']
export const vexTemplate = {
  status: 'not_affected', justification: 'vulnerable_code_not_in_execute_path',
  impact_statement: 'Document the unreachable call path, reviewed build, evidence and review date before publishing.'
}
function severity(v: Record<string,unknown>) {
  let high = false
  for (const r of [v,...rows(v.ratings)]) {
    const rating = text(r.severity).toLowerCase()
    const score = Number(r.score)
    if (rating === 'critical' || score >= 9) return 'critical'
    if (rating === 'high' || score >= 7) high = true
  }
  return high ? 'high' : undefined
}
function check(status: string, justification: string, plan: boolean, level: Severity | undefined, target: string, report: Report) {
  if (!statuses.includes(status) && level) report('SB010', target, level)
  if (status === 'not_affected' && !reasons.includes(justification)) report('SB011', target)
  if ((status === 'affected' || status === 'exploitable') && !plan) report('SB012', target)
}
export function triage(inventory: Inventory | undefined, input: unknown, report: Report) {
  const decisions = new Map<string, Set<string>>()
  if (input !== undefined) {
    const doc = object(typeof input === 'string' ? JSON.parse(input) : input)
    if (!Array.isArray(doc.statements)) throw new Error('Expected OpenVEX statements')
    for (const s of rows(doc.statements)) {
      const vuln = typeof s.vulnerability === 'string' ? {name:s.vulnerability} : object(s.vulnerability)
      const id = text(vuln.name ?? vuln['@id'])
      const products = rows(s.products).map(p => text(p['@id'])).filter(known)
      if (!id || !products.length) throw new Error('OpenVEX requires a vulnerability and product IDs')
      const status = text(s.status)
      if (!['affected','not_affected','fixed','under_investigation'].includes(status)) throw new Error('Invalid OpenVEX status')
      check(status,text(s.justification),known(s.action_statement),severity(vuln),id + ' · ' + products.join(', '),report)
      for (const alias of [id,...list(vuln.aliases).map(text)]) {
        let targets = decisions.get(alias)
        if (!targets) decisions.set(alias, targets = new Set())
        for (const product of products) targets.add(product)
      }
    }
  }
  if (!inventory) return
  const refs = new Map(inventory.components.map(c => [c.ref,c.purls]))
  if (inventory.primary) refs.set(inventory.primary.ref, inventory.primary.purls)
  for (const v of inventory.vulnerabilities) {
    const id = text(v.id) || 'Unnamed vulnerability'
    const analysis = object(v.analysis ?? {})
    const targets = rows(v.affects).map(a => text(a.ref))
    const covered = decisions.get(id)
    if (covered && targets.length && targets.every(t => t && (covered.has(t) || refs.get(t)?.some(p => covered.has(p))))) continue
    const plan = list(analysis.response).some(known) || known(v.recommendation) || known(analysis.action_statement)
    check(text(analysis.state),text(analysis.justification),plan,severity(v),id,report)
  }
}
