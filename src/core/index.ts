import { compareContracts } from './adapters/contracts.ts'
import { redactSecrets, secretRedactor } from './adapters/secret.ts'
import { severityOf } from './adapters/shared.ts'
import { adapters, explainRule } from './catalog.ts'
import { complianceForRule } from './compliance.ts'
import { classifyFile, portablePath } from './classify.ts'
import { engineInfo, engineUrl } from './engines.ts'
import { isSuppressed, severities } from './types.ts'
import type { Coverage, EngineName, Finding, RawFinding, ScanOptions, ScanResult, Severity, Threshold } from './types.ts'
import { coverageOf } from './coverage.ts'
import { findWaiver } from './waivers.ts'

export { redactSecrets }
export { ingestReports, mergeReports } from './ingest.ts'
export type { ImportedSubject, Provenance, VexDisposition } from './types.ts'
export { explainRule, listRules } from './catalog.ts'
export { classifyFile } from './classify.ts'
export { fixContent } from './autofix.ts'
export { buildAiBom, formatAiBomText } from './aibom.ts'
export { buildOscal, type OscalOptions } from './oscal.ts'
export { complianceFrameworks, complianceForRule, parseComplianceFrameworks } from './compliance.ts'
export type { ComplianceFramework, ComplianceControls } from './compliance.ts'
export { summarizeCompliance } from './compliance-summary.ts'
export type { ComplianceControlSummary, ComplianceFrameworkSummary } from './compliance-summary.ts'
export { engineNames, parseEngineList } from './engines.ts'
export { profiles, profileNames, parseProfile } from './profiles.ts'
export { formatReport, reportFormats } from './formatters.ts'
export type { FormatOptions, ReportFormat } from './formatters.ts'
export { isSuppressed, severities } from './types.ts'
export type { Category, Coverage, EngineName, Finding, FileFix, FixRecord, FixResult, FixSpan, FixStatus, RuleInfo, ScanOptions, ScanResult, Severity, Threshold } from './types.ts'
export { VERSION } from './version.ts'

const encoder = new TextEncoder()
export function fingerprint(engine: EngineName, ruleId: string, file: string, sourceLine: string): string {
  let value = 0xcbf29ce484222325n
  for (const byte of encoder.encode(`${engine}\0${ruleId}\0${portablePath(file)}\0${sourceLine.trim()}`)) {
    value = BigInt.asUintN(64, (value ^ BigInt(byte)) * 0x100000001b3n)
  }
  return value.toString(16).padStart(16, '0')
}

function position(raw: RawFinding, lines: readonly string[]): number {
  if (raw.line && Number.isFinite(raw.line) && raw.line >= 1) return Math.min(Math.floor(raw.line), lines.length)
  const evidence = raw.evidence?.trim()
  if (evidence) {
    const snippet = evidence.split(/\r?\n/, 1)[0]
    const exact = lines.findIndex(line => line.includes(snippet))
    if (exact >= 0) return exact + 1
  }
  return 1
}

type NativeFinding = Finding & { engine: EngineName }

function normalize(engine: EngineName, file: string, raw: RawFinding, lines: readonly string[]): NativeFinding {
  const ruleId = raw.ruleId
  const rule = explainRule(ruleId, engine)
  const line = position(raw, lines)
  const column = raw.column && Number.isFinite(raw.column) && raw.column >= 1 ? Math.floor(raw.column) : undefined
  const cwe = raw.cwe ?? rule?.cwe
  return {
    engine, tool: engine, ruleId, file, line, ...(column && { column }),
    title: raw.title ?? rule?.title ?? ruleId,
    severity: severityOf(raw.severity) ?? rule?.severity ?? 'info',
    message: raw.message ?? rule?.summary ?? raw.title ?? ruleId,
    fix: raw.fix ?? rule?.fix ?? 'Review this finding and the engine documentation.',
    url: rule?.url ?? engineUrl(engine), category: engineInfo[engine][1], ...(cwe && { cwe }),
    compliance: rule?.compliance ?? complianceForRule(engine, ruleId),
    fingerprint: fingerprint(engine, ruleId, file, raw.secretFingerprint ?? lines[line - 1]),
    ...(raw.secretFingerprint && { secretFingerprint: raw.secretFingerprint }),
  }
}

export function summarize(findings: readonly Finding[], coverage: Coverage = coverageOf(0, 0, [], [], ['Scan scope not recorded'])): ScanResult {
  const summary = { total: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0 }
  let suppressedCount = 0
  for (const finding of findings) {
    if (isSuppressed(finding)) suppressedCount++
    else {
      summary.total++
      summary[finding.severity]++
    }
  }
  return { summary, findings: [...findings], suppressedCount, coverage }
}

export function parseThreshold(value: string): Threshold {
  if (value === 'none' || severities.includes(value as Severity)) return value as Threshold
  throw Error(`Expected a severity (${severities.join(', ')}) or none.`)
}

export function fails(report: ScanResult, threshold: Threshold): boolean {
  return threshold !== 'none' && severities.slice(0, severities.indexOf(threshold) + 1).some(level => report.summary[level] > 0)
}

function selection(options: ScanOptions) {
  return {
    disabled: new Set(options.disableRules?.map(id => id.toUpperCase())),
    overrides: new Map(Object.entries(options.severityOverrides ?? {}).map(([id, level]) => [id.toUpperCase(), level])),
  }
}

function applyPolicy(findings: readonly NativeFinding[], lines: readonly string[], options: ScanOptions): Finding[] {
  const { disabled, overrides } = selection(options)
  const now = options.now ?? new Date()
  const waivers = lines.some(line => /borea-ignore:/i.test(line))
  const expired = new Map<number, Finding>()
  const output: Finding[] = []
  for (const finding of findings) {
    const id = finding.ruleId.toUpperCase(), qualified = `${finding.engine.toUpperCase()}/${id}`
    if (disabled.has(id) || disabled.has(qualified)) continue
    finding.severity = overrides.get(qualified) ?? overrides.get(id) ?? finding.severity
    const waiver = waivers ? findWaiver(lines, finding.engine, finding.ruleId, finding.line, now) : undefined
    if (waiver?.suppression.expired) {
      finding.suppressed = waiver.suppression
      if (!expired.has(waiver.line)) {
        const ruleId = 'BOREA_EXPIRED_WAIVER'
        expired.set(waiver.line, {
          engine: finding.engine, tool: finding.engine, ruleId, file: finding.file, line: waiver.line,
          title: 'Expired inline waiver', severity: 'medium', category: finding.category, url: finding.url,
          message: `The inline waiver expired on ${waiver.suppression.expires}. Findings it covered are active again.`,
          fix: 'Resolve the findings or replace the waiver after review.',
          compliance: complianceForRule(finding.engine, ruleId),
          fingerprint: fingerprint(finding.engine, ruleId, finding.file, lines[waiver.line - 1]),
        })
      }
    } else if (waiver) finding.suppressed = waiver.suppression
    else if (options.baseline?.has(finding.fingerprint)) finding.suppressed = { reason: 'baseline' }
    output.push(finding)
  }
  output.push(...expired.values())
  return output.sort((a, b) => a.line - b.line || (a.column ?? 1) - (b.column ?? 1) || a.ruleId.localeCompare(b.ruleId))
}

// Apply this independently of the selected engines, disabled rules and baseline.
// Even a suppressed finding from a different engine may quote a credential.
function redactFindings(findings: Finding[], redact: (text: string) => string) {
  if (!findings.length) return
  const file = redact(findings[0].file)
  for (const finding of findings) {
    finding.file = file
    if (finding.engine !== 'SecretGuard') {
      finding.title = redact(finding.title)
      finding.message = redact(finding.message)
      finding.fix = redact(finding.fix)
    }
    if (finding.suppressed) finding.suppressed.reason = redact(finding.suppressed.reason)
  }
}

export function scanContent(filePath: string, content: string, options: ScanOptions = {}): ScanResult {
  const file = portablePath(filePath)
  const direct = options.direct ?? true
  const routes = classifyFile(file, content, { direct })
  const safeFile = redactSecrets(file)
  const checkedEngines: EngineName[] = []
  const skipped: EngineName[] = []
  const reasons: string[] = []
  function coverage() {
    if (options.disableRules?.length) reasons.push('Rules disabled by policy')
    return coverageOf(checkedEngines.length ? 1 : 0, checkedEngines.length ? 0 : 1, checkedEngines, skipped, reasons)
  }
  const json = file.toLowerCase().endsWith('.json')
  const yaml = /\.ya?ml$/i.test(file)
  let parseError: string | undefined
  let invalidJson = false
  // The native parser is a syntax check only. Its diagnostics may contain credentials.
  if (json && (direct || routes.length)) {
    try { JSON.parse(content.replace(/^\uFEFF/, '')) }
    catch {
      reasons.push('Invalid JSON')
      invalidJson = true
      if (direct) parseError = `Invalid JSON: ${safeFile}`
    }
  }
  if (!routes.length && !invalidJson) reasons.push('No applicable engine')
  const raw: NativeFinding[] = []
  let lines: string[] | undefined
  for (const { engine, kind } of routes) {
    // Text inspection still applies when a structured input is malformed.
    if (invalidJson && engine !== 'SecretGuard') {
      skipped.push(engine)
      continue
    }
    if ((options.only && !options.only.includes(engine)) || options.exclude?.includes(engine)) {
      skipped.push(engine)
      reasons.push('Engine excluded by profile or policy')
      continue
    }
    if (engine === 'SpecDiff' || engine === 'ProtoDiff') {
      skipped.push(engine)
      reasons.push('Contract comparison requires two versions')
      continue
    }
    try {
      const findings = adapters[engine].scan({ file, content, kind, options, now: options.now })
      if (engine === 'PlanBrake' && findings.some(f => f.ruleId === 'PB_UNKNOWN_ATTR')) {
        reasons.push('Terraform security attributes unknown until apply')
      }
      if (findings.length) {
        lines ??= content.split(/\r?\n/)
        for (const finding of findings) raw.push(normalize(engine, safeFile, finding, lines))
      }
      checkedEngines.push(engine)
    } catch {
      skipped.push(engine)
      reasons.push(`Could not scan input with ${engine}`)
      if (direct && (json || yaml)) parseError = `Could not parse ${json ? 'JSON' : 'YAML'} for ${engine}: ${safeFile}`
    }
  }
  const findings = lines ? applyPolicy(raw, lines, options) : []
  if (findings.length && routes.some(route => route.engine === 'SecretGuard')) {
    redactFindings(findings, secretRedactor(content, file))
  }
  return { ...summarize(findings, coverage()),
    ...(checkedEngines.length && { checkedEngines }), ...(options.disableRules?.length && { disabledRules: options.disableRules }),
    ...(parseError && { parseError }) }
}

export interface DiffResult extends ScanResult {
  engine: 'SpecDiff' | 'ProtoDiff'
  changes: readonly unknown[]
}

export function diffSpecs(oldPath: string, oldContent: string, newPath: string, newContent: string, options: ScanOptions = {}): DiffResult {
  const file = portablePath(newPath)
  const result = compareContracts(portablePath(oldPath), oldContent, file, newContent)
  const lines = newContent.split(/\r?\n/)
  const checked = !options.exclude?.includes(result.engine) && (!options.only || options.only.includes(result.engine))
  const safeFile = redactSecrets(file)
  const findings = checked ? result.findings.map(raw => normalize(result.engine, safeFile, raw, lines)) : []
  const coverage = checked
    ? coverageOf(2, 0, [result.engine], [], options.disableRules?.length ? ['Rules disabled by policy'] : [])
    : coverageOf(0, 2, [], [result.engine], ['Engine excluded by profile or policy'])
  const filtered = applyPolicy(findings, lines, options)
  const before = secretRedactor(oldContent, oldPath)
  const after = secretRedactor(newContent, file)
  const redact = (text: string) => after(before(text))
  redactFindings(filtered, redact)
  // Both compatibility adapters produce flat records. Compatible changes can
  // also quote paths and identifiers, even when there is no active finding.
  for (const change of result.changes) {
    const fields = change as Record<string, unknown>
    for (const key of Object.keys(fields)) {
      const value = fields[key]
      if (typeof value === 'string') fields[key] = redact(value)
    }
  }
  return { ...summarize(filtered, coverage), engine: result.engine, changes: result.changes,
    ...(checked && { checkedEngines: [result.engine] }), ...(options.disableRules?.length && { disabledRules: options.disableRules }) }
}
