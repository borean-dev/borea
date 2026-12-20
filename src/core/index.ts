import { compareContracts } from './adapters/contracts.ts'
import { severityOf } from './adapters/shared.ts'
import { adapters, explainRule } from './catalog.ts'
import { complianceForRule } from './compliance.ts'
import { classifyFile, portablePath } from './classify.ts'
import { engineInfo, engineUrl } from './engines.ts'
import { isSuppressed, severities } from './types.ts'
import type { AdapterContext, EngineName, Finding, FixResult, RawFinding, ScanOptions, ScanResult, Severity, Threshold } from './types.ts'
import { unifiedDiff } from './unified-diff.ts'
import { findWaiver } from './waivers.ts'

export { explainRule, listRules } from './catalog.ts'
export { classifyFile } from './classify.ts'
export { complianceFrameworks, complianceForRule, parseComplianceFrameworks } from './compliance.ts'
export type { ComplianceFramework, ComplianceControls } from './compliance.ts'
export { summarizeCompliance } from './compliance-summary.ts'
export type { ComplianceControlSummary, ComplianceFrameworkSummary } from './compliance-summary.ts'
export { engineNames, parseEngineList } from './engines.ts'
export { profiles, profileNames, parseProfile } from './profiles.ts'
export { formatReport, reportFormats } from './formatters.ts'
export type { FormatOptions, ReportFormat } from './formatters.ts'
export { isSuppressed, severities } from './types.ts'
export type { Category, EngineName, Finding, FixResult, RuleInfo, ScanOptions, ScanResult, Severity, Threshold } from './types.ts'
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

function normalize(engine: EngineName, file: string, raw: RawFinding, lines: readonly string[]): Finding {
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
    fingerprint: fingerprint(engine, ruleId, file, lines[line - 1]),
  }
}

export function summarize(findings: readonly Finding[]): ScanResult {
  const summary = { total: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0 }
  let suppressedCount = 0
  for (const finding of findings) {
    if (isSuppressed(finding)) suppressedCount++
    else {
      summary.total++
      summary[finding.severity]++
    }
  }
  return { summary, findings: [...findings], suppressedCount }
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

function applyPolicy(findings: readonly Finding[], lines: readonly string[], options: ScanOptions): Finding[] {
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

export function scanContent(filePath: string, content: string, options: ScanOptions = {}): ScanResult {
  const file = portablePath(filePath)
  const direct = options.direct ?? true
  const routes = classifyFile(file, content, { direct }).filter(({ engine }) =>
    (!options.only || options.only.includes(engine)) && !options.exclude?.includes(engine))
  const json = file.toLowerCase().endsWith('.json')
  const yaml = /\.ya?ml$/i.test(file)
  // The native parser is a syntax check only. Its diagnostics may contain credentials.
  if (json && (direct || routes.length)) {
    try { JSON.parse(content.replace(/^\uFEFF/, '')) }
    catch { return { ...summarize([]), ...(direct && { parseError: `Invalid JSON: ${file}` }) } }
  }
  if (!routes.length) return summarize([])
  const raw: Finding[] = []
  const checkedEngines: EngineName[] = []
  let parseError: string | undefined
  let lines: string[] | undefined
  for (const { engine, kind } of routes) {
    try {
      const findings = adapters[engine].scan({ file, content, kind, options, now: options.now })
      // A lone contract cannot be checked for compatibility.
      if (engine !== 'SpecDiff' && engine !== 'ProtoDiff') checkedEngines.push(engine)
      if (findings.length) {
        lines ??= content.split(/\r?\n/)
        for (const finding of findings) raw.push(normalize(engine, file, finding, lines))
      }
    } catch {
      if (direct && (json || yaml)) parseError = `Could not parse ${json ? 'JSON' : 'YAML'} for ${engine}: ${file}`
    }
  }
  return { ...summarize(lines ? applyPolicy(raw, lines, options) : []),
    ...(checkedEngines.length && { checkedEngines }), ...(options.disableRules?.length && { disabledRules: options.disableRules }),
    ...(parseError && { parseError }) }
}

function counts(findings: readonly Finding[], keyOf: (finding: Finding) => string | undefined): Map<string, number> {
  const result = new Map<string, number>()
  for (const finding of findings) {
    const key = keyOf(finding)
    if (key !== undefined) result.set(key, (result.get(key) ?? 0) + 1)
  }
  return result
}

const ruleKey = (f: Finding) => `${f.engine}/${f.ruleId}`
const suppressionKey = (f: Finding) => f.suppressed && JSON.stringify([f.fingerprint, f.suppressed])

export function fixContent(filePath: string, content: string, options: ScanOptions = {}): FixResult {
  const file = portablePath(filePath)
  let fixed = content
  const applied = new Set<string>()
  const direct = options.direct ?? true
  const full: ScanOptions = { direct: true, now: options.now ?? new Date(), sriAssets: options.sriAssets, sriAllowedHosts: options.sriAllowedHosts,
    envContract: options.envContract, licenseMetadata: options.licenseMetadata, baseline: options.baseline }
  const policy = { ...options, now: full.now }
  const { disabled } = selection(options)
  for (const { engine, kind } of classifyFile(file, content, { direct })) {
    const adapter = adapters[engine]
    if (!adapter.fix || (options.only && !options.only.includes(engine)) || options.exclude?.includes(engine)) continue
    const before = scanContent(file, fixed, policy)
    const active = before.findings.filter(f => f.engine === engine && !f.suppressed && f.ruleId !== 'BOREA_EXPIRED_WAIVER')
    if (before.parseError || !active.length) continue
    const context: AdapterContext = { file, content: fixed, kind, options: policy, now: full.now }
    let next: string | undefined
    try { next = adapter.fix(context, active) } catch { continue }
    if (!next?.trim() || next === fixed) continue
    const oldReport = scanContent(file, fixed, full), newReport = scanContent(file, next, full)
    if (oldReport.parseError || newReport.parseError) continue
    const oldCounts = counts(oldReport.findings, ruleKey), newCounts = counts(newReport.findings, ruleKey)
    if ([...newCounts].some(([key, count]) => count > (oldCounts.get(key) ?? 0))) continue
    // One edit may clear the same concern in two engines (for example an
    // invisible character in an MCP prompt). Policy decisions themselves
    // must survive, including any new waiver that would otherwise be created.
    const protectedKey = (f: Finding) => suppressionKey(f) ??
      (disabled.has(f.ruleId.toUpperCase()) || disabled.has(ruleKey(f).toUpperCase()) ? f.fingerprint : undefined)
    const oldProtected = counts(oldReport.findings, protectedKey)
    const newProtected = counts(newReport.findings, protectedKey)
    if (oldProtected.size !== newProtected.size ||
        [...oldProtected].some(([key, count]) => count !== newProtected.get(key))) continue
    const improved = new Set(active.filter(f => {
      const key = ruleKey(f)
      return (newCounts.get(key) ?? 0) < (oldCounts.get(key) ?? 0)
    }).map(f => f.ruleId))
    if (!improved.size) continue
    fixed = next
    for (const id of improved) applied.add(id)
  }
  return { changed: fixed !== content, fixed, appliedRules: [...applied], diff: unifiedDiff(file, content, fixed) }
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
  const findings = checked ? result.findings.map(raw => normalize(result.engine, file, raw, lines)) : []
  return { ...summarize(applyPolicy(findings, lines, options)), engine: result.engine, changes: result.changes,
    ...(checked && { checkedEngines: [result.engine] }), ...(options.disableRules?.length && { disabledRules: options.disableRules }) }
}
