import { sha256Hex } from '../vendor/planbrake/sha256.ts'
import { evidenceLabel } from './adapters/secret.ts'
import { explainRule } from './catalog.ts'
import { complianceFrameworks, complianceTags, type ComplianceFramework } from './compliance.ts'
import { summarizeCompliance } from './compliance-summary.ts'
import { isSuppressed, type Finding, type ScanResult } from './types.ts'
import { VERSION } from './version.ts'

export interface OscalOptions {
  systemName?: string
  commit?: string
  compliance?: readonly ComplianceFramework[]
  generatedAt?: Date
}

const ns = 'https://borean.dev/ns/oscal'
const prop = (name: string, value: string) => ({ ns, name, value })
const dueDays = { critical: 7, high: 30, medium: 60, low: 90, info: 120 }

// Deterministic pseudorandom UUIDs. Use separate domains for each OSCAL entity;
// changing a deadline or regenerating the export must not break risk tracking.
function uuid(kind: string, ...identity: (string | number)[]): string {
  const hex = sha256Hex(JSON.stringify([ns, kind, ...identity]))
  const variant = (8 | (parseInt(hex[16], 16) & 3)).toString(16)
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-4${hex.slice(13, 16)}-${variant}${hex.slice(17, 20)}-${hex.slice(20, 32)}`
}

function label(value: string): string {
  return evidenceLabel(value).trim() || '[unknown]'
}

function remediation(finding: Finding, observation: string, title: string, guidance: string, generatedAt: Date) {
  const deadline = new Date(generatedAt.getTime() + dueDays[finding.severity] * 86400000).toISOString()
  const props = [prop('severity', finding.severity), prop('due-date', deadline)]
  const related = [{ 'observation-uuid': observation }]
  const risk = {
    uuid: uuid('risk', observation), title, description: `Open ${finding.severity} finding: ${title}.`,
    statement: 'The identified condition remains unresolved pending remediation and reassessment.',
    props, status: 'open', deadline, 'related-observations': related,
    remediations: [{ uuid: uuid('remediation', observation), lifecycle: 'recommendation', title: `Remediate ${title}`,
      description: guidance, tasks: [{ uuid: uuid('milestone', observation), type: 'milestone',
        title: 'Verify remediation with a new assessment', timing: { 'on-date': { date: deadline } } }] }],
  }
  const item = { uuid: uuid('item', observation), title, description: guidance, props,
    'related-observations': related, 'related-risks': [{ 'risk-uuid': risk.uuid }] }
  return { risk, item }
}

interface Control {
  name: string
  rules: Set<string>
  observations: { 'observation-uuid': string }[]
  risks: { 'risk-uuid': string }[]
  failed: boolean
}

/** Each top-level member is a separate OSCAL 1.1.2 document when selected by key. */
export function buildOscal(report: ScanResult, options: OscalOptions = {}) {
  const system = label(options.systemName ?? 'Borea')
  const generatedAt = options.generatedAt ?? new Date()
  const start = generatedAt.toISOString()
  const metadata = (title: string) => ({ title: `${system} — ${title}`, 'last-modified': start, version: VERSION, 'oscal-version': '1.1.2' })
  const commit = options.commit && /^[a-f0-9]{40}(?:[a-f0-9]{24})?$/i.test(options.commit) ? options.commit : 'unknown'
  const scope = report.coverage
  const frameworks = options.compliance ?? complianceFrameworks
  const controls = new Map<string, Control>()
  function control(tag: string, name = tag) {
    let row = controls.get(tag)
    if (!row) {
      row = { name, rules: new Set(), observations: [], risks: [], failed: false }
      controls.set(tag, row)
    }
    return row
  }
  // Never infer a pass from an omitted engine, an import, or a parse failure.
  const complete = scope.status === 'complete' && !report.parseError
  if (complete) for (const group of summarizeCompliance(report, frameworks)) {
    for (const row of group.controls) control(`${group.framework}:${row.id}`, row.name)
  }

  const inventory = new Map<string, { uuid: string; description: string }>()
  const occurrences = new Map<string, number>()
  const observations = [], risks = [], openRisks = [], items = []
  for (const finding of report.findings) {
    const { engine, severity, fingerprint } = finding
    const rule = engine === 'External' ? undefined : explainRule(finding.ruleId, engine)
    // Never copy scanner prose, snippets, waiver reasons or interpolated fixes.
    const ruleId = label(finding.ruleId)
    const title = `${engine}/${ruleId}${rule ? `: ${rule.title}` : ''}`
    const file = label(finding.file)
    let subject = inventory.get(file)
    if (!subject) {
      subject = { uuid: uuid('subject', system, file), description: file }
      inventory.set(file, subject)
    }
    const occurrence = occurrences.get(fingerprint) ?? 0
    occurrences.set(fingerprint, occurrence + 1)
    const id = uuid('observation', system, fingerprint, occurrence)
    const waived = isSuppressed(finding)
    const tags = complianceTags(finding.compliance, frameworks)
    observations.push({ uuid: id, title, description: `${title} at ${file}:${finding.line}.`, collected: start,
      methods: ['EXAMINE'], subjects: [{ 'subject-uuid': subject.uuid, type: 'inventory-item', title: file }],
      props: [prop('engine', engine), prop('rule-id', ruleId), prop('severity', severity), prop('line', String(finding.line)),
        prop('disposition', waived ? 'waived' : 'open'), ...tags.map(tag => prop('control', tag))] })
    let riskId: string | undefined
    if (!waived) {
      const guidance = rule?.fix || 'Review the original diagnostic, remediate the condition and repeat the scan.'
      const { risk, item } = remediation(finding, id, title, guidance, generatedAt)
      items.push(item)
      risks.push(risk)
      if (severity === 'critical' || severity === 'high') {
        openRisks.push(risk)
        riskId = risk.uuid
      }
    }
    // Unmapped external checks are local objectives, not invented framework mappings.
    if (!tags.length) tags.push(`borea:${engine}/${ruleId}`)
    for (const tag of tags) {
      const row = control(tag)
      row.rules.add(`${engine}/${ruleId}`)
      row.observations.push({ 'observation-uuid': id })
      if (riskId) row.risks.push({ 'risk-uuid': riskId })
      if (!waived) row.failed = true
    }
  }

  const findings = [], objectives = [], selected = []
  for (const [tag, row] of controls) {
    if (!row.failed && !complete) continue
    // OSCAL token identifiers cannot contain colons, slashes or parentheses.
    const controlId = tag.startsWith('borea:') ? `borea-${uuid('local-control', tag)}` : tag.replace(/[^\w.-]/g, '-')
    const objectiveId = `${controlId}.check`
    selected.push({ 'control-id': controlId })
    objectives.push({ 'control-id': controlId, parts: [{ id: objectiveId, name: 'objective', prose: row.name }] })
    findings.push({ uuid: uuid('finding', system, tag), title: tag,
      description: `${row.name}: ${row.failed ? 'active findings' : 'no active findings'} in the checked scope.`,
      props: [prop('control', tag), ...Array.from(row.rules, rule => prop('rule', rule))],
      target: { type: 'objective-id', 'target-id': objectiveId, status: { state: row.failed ? 'not-satisfied' : 'satisfied' } },
      ...(row.observations.length && { 'related-observations': row.observations }),
      ...(row.risks.length && { 'related-risks': row.risks }) })
  }
  const evidence = {
    ...(inventory.size && { 'local-definitions': { 'inventory-items': [...inventory.values()] } }),
    ...(observations.length && { observations }),
  }
  const selection = selected.length ? { 'include-controls': selected } : { description: 'No assessable controls in scope.' }
  const result = {
    uuid: uuid('result', system, commit, start), title: `${system} security assessment`, start,
    description: `Borea examined ${scope.scannedFiles} files; ${scope.skippedFiles} skipped. Results apply only to the checked scope.`,
    props: [prop('borea-coverage', scope.status), prop('borea-version', VERSION), prop('borea-commit', commit)],
    'reviewed-controls': { 'control-selections': [selection] }, ...evidence,
    ...(findings.length && { findings }), ...(openRisks.length && { risks: openRisks }),
  }
  // OSCAL requires at least one POA&M item, even without an open risk. Record
  // the disposition explicitly rather than fabricating a finding or a deadline.
  if (!items.length) items.push({ uuid: uuid('review', system), title: 'Scope review',
    description: 'No active findings in the examined scope. Review coverage before accepting the assessment.',
    props: [prop('disposition', 'no-open-findings')] })
  return {
    'assessment-results': {
      uuid: uuid('assessment', result.uuid), metadata: metadata('Assessment Results'),
      'import-ap': { href: 'assessment-plan.json', remarks: 'Reference to the system owner’s assessment plan.' },
      ...(objectives.length && { 'local-definitions': { 'objectives-and-methods': objectives } }), results: [result],
    },
    'plan-of-action-and-milestones': {
      uuid: uuid('plan', system), metadata: metadata('Plan of Action and Milestones'),
      'system-id': { id: system }, ...evidence, ...(risks.length && { risks }), 'poam-items': items,
    },
  }
}
