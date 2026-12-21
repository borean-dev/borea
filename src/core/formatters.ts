import { buildAiBom } from './aibom.ts'
import { redactSecrets } from './adapters/secret.ts'
import { adapters, explainRule, listRules } from './catalog.ts'
import { complianceFrameworks, complianceTags, controlNames, selectCompliance } from './compliance.ts'
import type { ComplianceFramework } from './compliance.ts'
import { summarizeCompliance } from './compliance-summary.ts'
import { buildOscal, type OscalOptions } from './oscal.ts'
import { isSuppressed, severities } from './types.ts'
import type { Finding, RuleInfo, ScanResult, Severity, Threshold } from './types.ts'
import { VERSION } from './version.ts'

export const reportFormats = ['text', 'json', 'sarif', 'markdown', 'html', 'junit', 'github', 'agent', 'avid', 'aibom', 'oscal'] as const
export type ReportFormat = typeof reportFormats[number]

export interface FormatOptions extends OscalOptions {
  failOn?: Threshold
  sources?: ReadonlyMap<string, string>
  before?: ReadonlyMap<string, ScanResult | 'added' | 'unknown'>
  pr?: boolean
  color?: boolean
  baseUrl?: string
  context?: string
}

const toolName = 'Borea DevSecOps'
const defaultDocs = 'https://github.com/borean-dev/borea'
const colors: Record<Severity, number> = { critical: 31, high: 31, medium: 33, low: 36, info: 34 }
const unsafeControl = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069]/g
const escapeControl = (char: string) => `\\u${char.charCodeAt(0).toString(16).padStart(4, '0')}`
const safeControls = (value: string) => value.replace(unsafeControl, escapeControl)
const oneLine = (value: string) => safeControls(value).replace(/[\t\r\n\u2028\u2029]/g, escapeControl)
const markup = (value: string) => safeControls(value).replace(/[\uD800-\uDFFF\uFFFE\uFFFF&<>"']/gu, char => ({
  '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;', '\uFFFE': '\uFFFD', '\uFFFF': '\uFFFD',
}[char] ?? '\uFFFD'))
const xmlAttr = (value: string) => markup(value).replace(/[\t\r\n]/g, char => `&#${char.charCodeAt(0)};`)
const md = (value: string) => oneLine(value).replace(/[!-/:-@\[-`{-~]/g, char => `&#${char.charCodeAt(0)};`)

function docsUrl(baseUrl?: string): string {
  try {
    const url = new URL(baseUrl ?? defaultDocs)
    return (url.protocol === 'https:' || url.protocol === 'http:') && !url.username && !url.password
      ? url.href
      : defaultDocs
  } catch {
    return defaultDocs
  }
}

function location(finding: Finding): string {
  return `${finding.file}:${finding.line}${finding.column === undefined ? '' : `:${finding.column}`}`
}

function summaryText(result: ScanResult): string {
  const { summary, suppressedCount } = result
  const inventory = result.inventory ? `, ${result.inventory.length} imported components` : ''
  return `${summary.total} active (${severities.map(severity => `${summary[severity]} ${severity}`).join(', ')}), ${suppressedCount} suppressed${inventory}`
}

function externalEvidence({ provenance, dispositions, subject, aliases }: Finding): string {
  if (!provenance) return ''
  const parts = [`Reported by ${provenance.reportedBy.join(', ')}`, `computed by ${provenance.computedBy.join(', ')}`]
  if (subject) parts.push(`target: ${subject.target}`)
  if (aliases) parts.push(`aliases: ${aliases.join(', ')}`)
  for (const d of dispositions ?? []) {
    parts.push(`VEX ${d.state} (${d.issuer || 'unknown issuer'}: ${d.justification || 'no justification'}; ${d.applied ? 'applied' : 'not applied'})`)
  }
  return parts.join('; ')
}

// Show only recognizable configuration syntax. Unrecognized values, literals and
// comments may contain credentials even if their field names look harmless.
const safeSourceLines = [
  /^\s*(?:privileged|allowPrivilegeEscalation|runAsNonRoot|readOnlyRootFilesystem|BlockPublicAcls|BlockPublicPolicy|IgnorePublicAcls|RestrictPublicBuckets)\s*[:=]\s*(?:true|false)\s*[,;]?\s*$/i,
  /^\s*(?:permissions\s*:\s*(?:read-all|write-all)?|(?:contents|issues|packages|pull-requests|id-token)\s*:\s*(?:none|read|write))\s*$/,
  /^\s*(?:-\s*)?uses:\s*actions\/(?:checkout|setup-node|setup-python|upload-artifact|download-artifact)@v\d{1,3}(?:\.\d{1,3}){0,2}\s*$/,
  /^\s*(?:host(?:ssl|nossl)?\s+all\s+all\s+(?:all|0\.0\.0\.0\/0|::\/0)|local\s+all\s+all)\s+(?:trust|md5|scram-sha-256|reject)\s*$/,
  /^\s*(?:access-control-allow-origin\s*:\s*\*|(?:autoindex|server_tokens)\s+(?:on|off|build)\s*;)\s*$/i,
  /^\s*ssl_protocols(?:\s+(?:SSLv[23]|TLSv1(?:\.[0-3])?))+\s*;\s*$/i,
  /^\s*CREATE\s+(?:UNIQUE\s+)?INDEX\s+(?:CONCURRENTLY\s+)?[A-Za-z_]\w*\s+ON\s+[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)?\s*\([A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)*\)\s*;\s*$/i,
]
const sensitiveEngines: Partial<Record<Finding['engine'], true>> = { EnvGuard: true, CertLint: true, JWTLint: true, PlanBrake: true, SecretGuard: true }

/** Terminal previews must not dump unrelated credentials in diff context or serialized manifests. */
export function formatPatchPreview(diff: string): string {
  return diff.split('\n').map((row, index) => {
    if (index < 3 || !row || row.startsWith('\\')) return oneLine(redactSecrets(row))
    const source = row.slice(1)
    if (safeSourceLines.some(pattern => pattern.test(source)) ||
        /^\s*(?:[{}]|server\s*\{|(?:persist-credentials:\s*false|timeout-minutes:\s*\d+|USER (?:node|[0-9]+)))\s*$/.test(source)) return oneLine(redactSecrets(row))
    return `${row[0]}[source omitted]`
  }).join('\n')
}

function frame(finding: Finding, raw: string): string[] {
  const hidden = sensitiveEngines[finding.engine] || !safeSourceLines.some(pattern => pattern.test(raw))
  const line = hidden ? '[source omitted]' : oneLine(redactSecrets(raw).replace(/\t/g, '    '))
  const width = String(finding.line).length
  const col = hidden ? 0 : raw.slice(0, Math.max(0, (finding.column ?? 1) - 1)).replace(/\t/g, '    ').length
  return [`${' '.repeat(width)} |`, `${finding.line} | ${line}`, `${' '.repeat(width)} | ${' '.repeat(col)}^`]
}

function text(result: ScanResult, options: FormatOptions): string {
  const out: string[] = []
  const sourceLines = new Map<string, string[]>()
  if (options.context) out.push(oneLine(options.context), '')
  if (result.parseError) out.push(`error: ${oneLine(result.parseError)}`, '')
  for (const finding of result.findings) {
    if (isSuppressed(finding) && !finding.dispositions) continue
    const tag = `[${finding.severity}${isSuppressed(finding) ? ', suppressed' : ''}]`
    const display = options.color ? `\x1b[${colors[finding.severity]}m${tag}\x1b[0m` : tag
    out.push(`${display} ${oneLine(`${finding.title} (${finding.engine}/${finding.ruleId})`)}`, ` --> ${oneLine(location(finding))}`)
    if (finding.provenance) out.push(`  = ${oneLine(externalEvidence(finding))}`)
    else if (options.sources && !sensitiveEngines[finding.engine]) {
      let lines = sourceLines.get(finding.file)
      if (!lines) {
        const source = options.sources.get(finding.file)
        if (source !== undefined) {
          lines = source.split(/\r\n|[\r\n]/)
          sourceLines.set(finding.file, lines)
        }
      }
      const raw = lines?.[finding.line - 1]
      if (raw !== undefined) out.push(...frame(finding, raw))
    } else if (options.sources?.has(finding.file)) {
      out.push(...frame(finding, ''))
    }
    out.push(`  = ${oneLine(finding.message)}`, `  = fix: ${oneLine(finding.fix)}`)
    const tags = complianceTags(finding.compliance, options.compliance)
    if (tags.length) out.push(`  = controls: ${tags.join(', ')}`)
    out.push('')
  }
  if (result.coverage.status !== 'complete') out.push(`Coverage: ${result.coverage.status} (${result.coverage.reasons.join('; ')})`)
  out.push(summaryText(result))
  return out.join('\n')
}

function annotationLevel(severity: Severity): 'error' | 'warning' | 'note' {
  if (severity === 'critical' || severity === 'high') return 'error'
  return severity === 'info' ? 'note' : 'warning'
}

function artifactUri(file: string): string {
  const path = file.replace(/\\/g, '/').replace(/[\uD800-\uDFFF]/gu, '\uFFFD')
  const encode = (value: string) => value.split('/').map(encodeURIComponent).join('/')
  if (/^[A-Za-z]:\//.test(path)) return `file:///${path.slice(0, 2)}${encode(path.slice(2))}`
  if (path.startsWith('/')) return `file://${encode(path)}`
  return encode(path || '.')
}

let sarifCatalog: ReadonlyMap<string, RuleInfo> | undefined

function sarif(result: ScanResult, options: FormatOptions): string {
  const indices = new Map<string, number>()
  const rules = []
  const results = []
  for (const finding of result.findings) {
    // Qualify IDs so distinct engines can safely use the same native rule ID.
    const id = `${finding.engine}/${finding.ruleId}`
    let ruleIndex = indices.get(id)
    if (ruleIndex === undefined) {
      ruleIndex = rules.length
      indices.set(id, ruleIndex)
      sarifCatalog ??= new Map(listRules().map(rule => [`${rule.engine}/${rule.id}`, rule]))
      const info = finding.engine === 'External' ? undefined : sarifCatalog.get(id) ?? explainRule(finding.ruleId, finding.engine)
      const cwe = info?.cwe ?? finding.cwe
      rules.push({
        id,
        name: finding.ruleId,
        shortDescription: { text: info?.title ?? finding.title },
        fullDescription: { text: info?.summary || finding.title },
        helpUri: docsUrl(info?.url ?? finding.url),
        help: { text: info?.fix || finding.fix || finding.title },
        properties: { tags: [finding.engine, info?.category ?? finding.category, ...(cwe ? [cwe] : []), ...complianceTags(finding.compliance, options.compliance)] },
      })
    }
    results.push({
      ruleId: id,
      ruleIndex,
      level: annotationLevel(finding.severity),
      message: { text: finding.message },
      locations: [{ physicalLocation: {
        artifactLocation: { uri: artifactUri(finding.file) },
        region: { startLine: finding.line, startColumn: finding.column },
      } }],
      partialFingerprints: { boreaFingerprint: finding.fingerprint },
      ...((options.compliance || finding.provenance) && { properties: {
        ...(options.compliance && { tags: complianceTags(finding.compliance, options.compliance) }),
        ...(finding.provenance && { originalRuleId: finding.ruleId, severity: finding.severity, provenance: finding.provenance,
          subject: finding.subject, aliases: finding.aliases, dispositions: finding.dispositions, observations: finding.observations }),
      } }),
      ...(finding.suppressed && isSuppressed(finding) && { suppressions: [{
        kind: finding.provenance || finding.suppressed.reason === 'baseline' ? 'external' : 'inSource',
        status: 'accepted', justification: finding.suppressed.reason,
        properties: { expires: finding.suppressed.expires },
      }] }),
    })
  }
  return JSON.stringify({
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [{
      tool: { driver: { name: toolName, semanticVersion: VERSION, informationUri: docsUrl(options.baseUrl), rules } },
      invocations: [{ executionSuccessful: !result.parseError, ...(result.parseError && {
        toolExecutionNotifications: [{ level: 'error', message: { text: result.parseError } }],
      }) }],
      results,
      properties: { summary: result.summary, suppressedCount: result.suppressedCount, coverage: result.coverage, inventory: result.inventory, context: options.context },
    }],
  }, null, 2)
}

function markdown(result: ScanResult, options: FormatOptions): string {
  const { status, scannedFiles, skippedFiles, enginesRun, skippedEngines, reasons } = result.coverage
  const out = [`## ${toolName} · Trust-Change Review`, '',
    `**Coverage: ${status}** · ${enginesRun.length} engines · ${scannedFiles} files scanned · ${skippedFiles} files skipped`, '',
    `Engines run: ${enginesRun.join(', ') || 'none'}. Skipped: ${skippedEngines.join(', ') || 'none'}.`]
  if (reasons.length) out.push('', `**Coverage limits:** ${reasons.map(md).join('; ')}`)
  out.push('', summaryText(result))
  if (options.context) out.push('', md(options.context))
  if (result.parseError) out.push('', `**Scan error:** ${md(result.parseError)}`)
  const priorCounts = new Map<string, number>()
  const key = (f: Pick<Finding, 'file' | 'engine' | 'ruleId'>) => `${f.file}\0${f.engine}/${f.ruleId}`
  for (const prior of options.before?.values() ?? []) {
    if (typeof prior === 'string') continue
    for (const f of prior.findings) if (!isSuppressed(f)) priorCounts.set(key(f), (priorCounts.get(key(f)) ?? 0) + 1)
  }
  const fixes = new Map(result.fixes?.map(f => [key(f), f]))
  const bySeverity = new Map<Severity, Finding[]>()
  const engines = new Map<string, number>()
  for (const finding of result.findings) {
    if (isSuppressed(finding)) {
      if (finding.dispositions) out.push('', `**Suppressed:** ${md(finding.message)} ${md(externalEvidence(finding))}`)
      continue
    }
    const group = bySeverity.get(finding.severity)
    if (group) group.push(finding)
    else bySeverity.set(finding.severity, [finding])
    engines.set(finding.engine, (engines.get(finding.engine) ?? 0) + 1)
  }
  for (const severity of severities) {
    const findings = bySeverity.get(severity)
    if (!findings) continue
    const controls = options.compliance ? ' Compliance controls |' : ''
    out.push('', `### ${severity[0]!.toUpperCase()}${severity.slice(1)}`, '', `| Before | After | Evidence | Proposed Safe Patch |${controls}`,
      `| --- | --- | --- | --- |${controls ? ' --- |' : ''}`)
    for (const finding of findings) {
      const tags = controls ? ` ${complianceTags(finding.compliance, options.compliance).map(tag => `\`${tag}\``).join(', ')} |` : ''
      const prior = options.before?.get(finding.file)
      const id = key(finding)
      const count = priorCounts.get(id) ?? 0
      const before = prior === 'added' ? 'New file' : !prior || prior === 'unknown' ? 'Not compared'
        : count ? 'Already flagged' : finding.engine !== 'External' && prior.coverage.enginesRun.includes(finding.engine) ? 'Not flagged' : 'Not checked'
      if (count) priorCounts.set(id, count - 1)
      const fix = fixes.get(id)
      const verified = fix && (fix.status !== 'verified' || fix.resolvedLines.includes(finding.line))
        ? ` **[${fix.status}${fix.applied ? ', applied' : ', preview'}]**`
        : finding.engine !== 'External' && adapters[finding.engine].fixRules?.includes(finding.ruleId) ? ' **[needs-review]**' : ' (manual)'
      // PR comments are public: do not interpolate source values, waiver reasons or raw patches.
      const rule = options.pr && finding.engine !== 'External' ? explainRule(finding.ruleId, finding.engine) : undefined
      const change = options.pr ? rule?.title ?? 'Review required' : finding.message
      const patch = options.pr ? rule?.fix ?? 'Review the diagnostic locally.' : finding.fix
      const evidence = finding.provenance ? ` · ${md(externalEvidence(finding))}` : ''
      out.push(`| ${before} | ${md(change)} | ${md(location(finding))} · ${md(finding.engine)}/${md(finding.ruleId)}${evidence} | ${md(patch)}${verified} |${tags}`)
    }
  }
  if (!engines.size) out.push('', status === 'complete' ? 'No active findings.' : 'No active findings in checked scope. Unchecked inputs remain unverified.')
  for (const [id, count] of priorCounts) {
    if (!count) continue
    const [file, rule] = id.split('\0')
    out.push('', `**Before:** ${count} more active ${md(rule)} in ${md(file)}. **After:** not reported in this scan; confirm the change and any waivers.`)
  }
  for (const fix of fixes.values()) {
    if (fix.applied) out.push('', `**Patch [${fix.status}]** ${md(fix.file)} · ${md(fix.fixId)}`)
  }
  if (engines.size) {
    out.push('', '### By engine', '', '| Engine | Active findings |', '| --- | ---: |')
    for (const [engine, count] of [...engines].sort(([a], [b]) => a.localeCompare(b))) out.push(`| ${md(engine)} | ${count} |`)
  }
  const link = docsUrl(options.baseUrl).replace(/[<>()]/g, char => `%${char.charCodeAt(0).toString(16).toUpperCase()}`)
  out.push('', '`brew install borean-dev/tap/borea` · [Documentation](<' + link + '>)')
  return out.join('\n')
}

function evidencePacket(result: ScanResult, frameworks: readonly ComplianceFramework[], generatedAt: Date): string {
  const timestamp = generatedAt.toISOString()
  const out = ['<section aria-labelledby="compliance"><h2 id="compliance">Compliance Evidence Packet</h2>',
    `<p>Borea version ${VERSION} · Generated <time datetime="${timestamp}">${timestamp}</time></p>`,
    '<p>PASS means the enabled checks in the scanned scope had no active findings for that control. This report is not a certification or an assessment of the full framework.</p>']
  for (const { name, controls } of summarizeCompliance(result, frameworks)) {
    out.push(`<h3>${markup(name)} Framework Summary</h3>`)
    if (!controls.length) { out.push('<p>No mapped checks ran in this scope.</p>'); continue }
    out.push(`<div class="evidence-table"><table aria-label="${markup(name)} Framework Summary"><thead><tr><th scope="col">Control ID</th><th scope="col">Control Name</th><th scope="col">Checked Engines</th><th scope="col">Status</th><th scope="col">Active Findings Count</th><th scope="col">Suppressed/Waived Count</th></tr></thead><tbody>`)
    for (const { id, name, checkedEngines, status, activeFindings, suppressedFindings } of controls) {
      out.push(`<tr><th scope="row">${markup(id)}</th><td>${markup(name)}</td><td>${markup(checkedEngines.join(', '))}</td><td>${status}</td><td>${activeFindings}</td><td>${suppressedFindings}</td></tr>`)
    }
    out.push('</tbody></table></div>')
  }
  out.push('</section>')
  return out.join('\n')
}

function html(result: ScanResult, options: FormatOptions): string {
  const out = [`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>${toolName} audit report</title>
<style>
:root{color-scheme:light;--paper:#F4F3EE;--card:#FFFFFF;--ink:#141615;--accent:#C2410C}
*{box-sizing:border-box}body{margin:0;background:var(--paper);color:var(--ink);font:1rem/1.5 system-ui,sans-serif}
main{max-width:68rem;margin:auto;padding:clamp(1rem,4vw,3rem)}header{border-block-start:.35rem solid var(--accent);padding-block:1rem}
h1,h2,p{margin:.25rem 0 .75rem}h1{font-size:clamp(1.75rem,5vw,3rem)}h2{font-size:1.2rem}.counts{display:flex;flex-wrap:wrap;gap:.6rem;margin:0;padding:0;list-style:none}
.counts li,article{background:var(--card);border:1px solid #D7D5CD;padding:.75rem 1rem}article{margin-block:1rem;overflow-wrap:anywhere;white-space:pre-wrap}article>*{white-space:normal}.detail{white-space:pre-wrap}
.tag,a{color:var(--accent)}.tag{font-weight:700;text-transform:uppercase}footer{margin-top:2rem}code{overflow-wrap:anywhere}
.evidence-table{overflow:auto}table{width:100%;border-collapse:collapse;background:var(--card)}th,td{padding:.5rem;border:1px solid #D7D5CD;text-align:left}
</style></head><body><main><header>
<p class="tag">Audit report · v${VERSION}</p><h1>${toolName}</h1>`]
  if (options.context) out.push(`<p class="detail">${markup(options.context)}</p>`)
  out.push(`<p>${summaryText(result)}</p><ul class="counts" aria-label="Active finding counts">${severities.map(severity => `<li><strong>${result.summary[severity]}</strong> ${severity}</li>`).join('')}</ul></header>`)
  if (result.parseError) out.push(`<p class="detail"><strong>Scan error:</strong> ${markup(result.parseError)}</p>`)
  if (options.compliance?.length) out.push(evidencePacket(result, options.compliance, options.generatedAt ?? new Date()))
  for (const finding of result.findings) {
    const waiver = finding.suppressed
    const note = waiver ? `<p class="detail"><strong>${waiver.expired ? 'Expired waiver' : 'Suppressed'}:</strong> ${markup(waiver.reason)}${waiver.expires ? ` (${waiver.expired ? 'expired' : 'expires'} ${markup(waiver.expires)})` : ''}</p>` : ''
    const evidence = finding.provenance ? `<p>${markup(externalEvidence(finding))}</p>` : ''
    out.push(`<article><p><span class="tag">${finding.severity}</span> · ${markup(`${finding.engine}/${finding.ruleId}`)}</p><h2>${markup(finding.title)}</h2><p><code>${markup(location(finding))}</code></p><p class="detail">${markup(finding.message)}</p>${evidence}<p class="detail"><strong>Fix:</strong> ${markup(finding.fix)}</p>${note}</article>`)
  }
  out.push(`<footer><a href="${markup(docsUrl(options.baseUrl))}">Documentation</a></footer></main></body></html>`)
  return out.join('\n').replaceAll('\u2014', ' - ')
}

function junit(result: ScanResult, options: FormatOptions): string {
  const failures = result.findings.length - result.suppressedCount
  const errors = result.parseError ? 1 : 0
  const skipped = result.findings.length - failures
  const out = ['<?xml version="1.0" encoding="UTF-8"?>',
    `<testsuite name="${xmlAttr(options.context || toolName)}" tests="${result.findings.length + errors}" failures="${failures}" errors="${errors}" skipped="${skipped}">`,
    `  <properties><property name="version" value="${VERSION}"/><property name="suppressedCount" value="${result.suppressedCount}"/></properties>`]
  if (result.parseError) out.push(`  <testcase classname="Borea" name="Scan input"><error message="${xmlAttr(result.parseError)}">${markup(result.parseError)}</error></testcase>`)
  for (const finding of result.findings) {
    const outcome = finding.suppressed && isSuppressed(finding)
      ? `<skipped message="${xmlAttr(finding.suppressed.reason)}"/>`
      : `<failure type="${finding.severity}" message="${xmlAttr(finding.message)}">${markup(`${location(finding)}\n${finding.message}\nFix: ${finding.fix}`)}</failure>`
    out.push(`  <testcase classname="${xmlAttr(finding.engine)}" name="${xmlAttr(`${finding.ruleId}: ${finding.title} (${location(finding)})`)}">${outcome}</testcase>`)
  }
  out.push('</testsuite>')
  return out.join('\n')
}

function commandText(value: string): string {
  return safeControls(value).replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A').replace(/[\u2028\u2029]/g, escapeControl)
}

function commandProperty(value: string): string {
  return commandText(value).replace(/:/g, '%3A').replace(/,/g, '%2C')
}

function github(result: ScanResult): string {
  const out: string[] = []
  if (result.parseError) out.push(`::error title=Scan input::${commandText(result.parseError)}`)
  for (const finding of result.findings) {
    if (isSuppressed(finding)) continue
    const level = annotationLevel(finding.severity)
    const title = commandProperty(`${finding.engine}/${finding.ruleId}: ${finding.title}`)
    const col = finding.column === undefined ? '' : `,col=${finding.column}`
    const message = commandText(`${finding.message}${finding.fix ? `\nFix: ${finding.fix}` : ''}`)
    out.push(`::${level === 'note' ? 'notice' : level} file=${commandProperty(finding.file)},line=${finding.line}${col},title=${title}::${message}`)
  }
  return out.join('\n')
}

const liveMcpDrift = {
  title: 'Live MCP tool definition drift',
  summary: 'The live MCP tools do not match the approved lockfile.',
  fix: 'Block tool use and review the inventory and definitions against the approved lockfile. Update the lockfile only after approval.',
}

function isLiveMcpDrift({ engine, ruleId, severity, compliance }: Finding): boolean {
  // A policy override can promote a static missing-annotations finding to critical.
  return engine === 'MCPGuard' && ruleId === 'MG007' && severity === 'critical' && compliance.owaspLlm?.includes('LLM03:2025') === true
}

function collectTaxonomy(
  ids: readonly string[] | undefined, names: Readonly<Record<string, string>>, aggregate: Set<string>, tags: string[],
) {
  if (!ids) return
  for (const id of ids) if (Object.hasOwn(names, id)) {
    aggregate.add(id)
    tags.push(id)
  }
}

// AVID 0.3.3 report envelope with Borea findings and OWASP tags as extensions.
// https://avidml.org/avidtools/reference/report
function avid(result: ScanResult, options: FormatOptions): string {
  const timestamp = (options.generatedAt ?? new Date()).toISOString()
  const owasp = new Set<string>()
  const atlas = new Set<string>()
  const sep = new Set<string>()
  const cwes = new Set<string>()
  const findings = result.findings.map(finding => {
    const rule = finding.engine === 'External' ? undefined : explainRule(finding.ruleId, finding.engine)
    const drift = isLiveMcpDrift(finding)
    // Only emit known classifications and catalog titles, not paths, probe
    // identities, raw diagnostics, fingerprints or suppression reasons.
    const { owaspLlm, mitreAtlas, avid } = finding.compliance
    const expiredWaiver = finding.ruleId === 'BOREA_EXPIRED_WAIVER'
    const tags: string[] = []
    collectTaxonomy(owaspLlm, controlNames['owasp-llm'], owasp, tags)
    collectTaxonomy(mitreAtlas, controlNames['mitre-atlas'], atlas, tags)
    collectTaxonomy(avid, controlNames.avid, sep, tags)
    const cwe = finding.cwe ?? rule?.cwe
    if (cwe && /^CWE-[1-9][0-9]{0,5}$/.test(cwe)) { cwes.add(cwe); tags.push(cwe) }
    return {
      engine: finding.engine,
      ruleId: finding.provenance ? finding.ruleId : rule?.id ?? (expiredWaiver ? 'BOREA_EXPIRED_WAIVER' : undefined),
      provenance: finding.provenance, dispositions: finding.dispositions, aliases: finding.aliases,
      severity: finding.severity,
      title: drift ? liveMcpDrift.title : rule?.title ?? (expiredWaiver ? 'Expired inline waiver' : 'Scan diagnostic'),
      suppressed: isSuppressed(finding),
      tags,
    }
  })
  const owaspTags = [...owasp].sort()
  const atlasTags = [...atlas].sort()
  const sepTags = [...sep].sort()
  const cweTags = [...cwes].sort()
  const sepNames: Readonly<Record<string, string>> = controlNames.avid
  return JSON.stringify({
    data_type: 'AVID',
    data_version: '0.3.3',
    metadata: {
      report_id: `BOREA-${timestamp}`, generated_at: timestamp,
      tool: { name: toolName, version: VERSION },
      status: result.parseError ? 'error' : result.summary.total ? 'findings' : 'clean',
    },
    affects: { developer: [], deployer: [], artifacts: [] },
    problemtype: {
      classof: 'Third-party Report', type: 'Detection',
      description: { lang: 'eng', value: summaryText(result) },
    },
    impact: {
      ...(sepTags.length && { avid: {
        risk_domain: [...new Set(sepTags.map(id => id.startsWith('AVID-SEC-') ? 'Security' : 'Performance'))],
        sep_view: sepTags.map(id => `${id.slice(id.lastIndexOf('-') + 1)}: ${sepNames[id]}`),
        lifecycle_view: [],
        taxonomy_version: '0.2',
      } }),
      atlas: atlasTags.map(technique => ({ technique })),
      cwe: cweTags.map(cweId => ({ cweId })),
      owaspLlm: owaspTags,
      tags: [...owaspTags, ...atlasTags, ...sepTags, ...cweTags],
    },
    findings,
  }, null, 2).replaceAll('\u2014', ' - ')
}

function agent(result: ScanResult, options: FormatOptions): string {
  const frameworks = options.compliance ?? complianceFrameworks
  const actions = []
  const assessments = []
  for (const finding of result.findings) {
    if (isSuppressed(finding)) {
      if (finding.dispositions) assessments.push(finding)
      continue
    }
    const { file, line, engine, ruleId, severity } = finding
    const rule = engine === 'External' ? undefined : isLiveMcpDrift(finding) ? liveMcpDrift : explainRule(ruleId, engine)
    // Per-finding messages, fixes, and parse diagnostics can interpolate source values.
    // Use only catalog text and fixed fallback text, never snippets or waiver reasons.
    actions.push({ file, line, engine, ruleId, severity, compliance: selectCompliance(finding.compliance, frameworks),
      message: rule?.summary || (ruleId === 'BOREA_EXPIRED_WAIVER' ? 'A waiver has expired.' : 'Review this diagnostic.'),
      fix: rule?.fix || (ruleId === 'BOREA_EXPIRED_WAIVER' ? 'Resolve the findings or review the waiver.' : 'Consult the engine documentation.'),
      provenance: finding.provenance, subject: finding.subject, aliases: finding.aliases, dispositions: finding.dispositions,
      autofixable: engine !== 'External' && (adapters[engine].fixRules?.includes(ruleId) ?? false),
    })
  }
  return JSON.stringify({ version: VERSION, status: result.summary.total || result.parseError ? 'fail' : 'pass',
    summary: result.summary, coverage: result.coverage, fixes: result.fixes ?? [], actions, inventory: result.inventory,
    ...(assessments.length && { assessments }) })
}

export const ruleCatalogFormats: readonly ReportFormat[] = ['text', 'json', 'sarif', 'markdown', 'agent']

export function formatRuleCatalog(rules: readonly RuleInfo[], format: ReportFormat, frameworks?: readonly ComplianceFramework[]): string {
  if (format === 'json' || format === 'agent') {
    const entries = frameworks || format === 'agent' ? rules.map(rule => ({
      ...rule, compliance: selectCompliance(rule.compliance, frameworks ?? complianceFrameworks),
    })) : rules
    return JSON.stringify(entries, null, format === 'json' ? 2 : undefined)
  }
  if (format === 'sarif') {
    return JSON.stringify({
      $schema: 'https://json.schemastore.org/sarif-2.1.0.json', version: '2.1.0',
      runs: [{ tool: { driver: { name: toolName, semanticVersion: VERSION, rules: rules.map(rule => ({
        id: `${rule.engine}/${rule.id}`, shortDescription: { text: rule.title }, helpUri: docsUrl(rule.url),
        properties: { tags: [rule.engine, rule.category, ...complianceTags(rule.compliance, frameworks)] },
      })) } }, results: [] }],
    }, null, 2)
  }
  const rows = rules.map(rule => {
    const cells = [`${rule.engine}/${rule.id}`, rule.severity, rule.title]
    if (frameworks) cells.push(complianceTags(rule.compliance, frameworks).join(', '))
    return format === 'markdown' ? `| ${cells.map(md).join(' | ')} |` : cells.join('\t')
  })
  if (format === 'markdown') rows.unshift(`| Rule | Severity | Title |${frameworks ? ' Compliance controls |' : ''}`,
    `| --- | --- | --- |${frameworks ? ' --- |' : ''}`)
  return rows.join('\n')
}

export function formatReport(result: ScanResult, format: ReportFormat = 'text', options: FormatOptions = {}): string {
  switch (format) {
    case 'text': return text(result, options)
    case 'aibom': {
      if (!options.sources) throw Error('AI-BOM requires inventory sources.')
      return JSON.stringify(buildAiBom(options.sources, result.coverage), null, 2)
    }
    case 'oscal': return JSON.stringify(buildOscal(result, options), null, 2)
    case 'json': return JSON.stringify({
      version: VERSION, commit: options.commit, failOn: options.failOn,
      summary: result.summary, suppressedCount: result.suppressedCount, parseError: result.parseError,
      coverage: result.coverage, fixes: result.fixes, inventory: result.inventory,
      findings: options.compliance ? result.findings.map(finding => ({ ...finding, compliance: selectCompliance(finding.compliance, options.compliance!) })) : result.findings,
      ...(options.compliance && { compliance: summarizeCompliance(result, options.compliance) }),
      ...('changes' in result && 'engine' in result && { engine: result.engine, changes: result.changes }),
    }, null, 2)
    case 'sarif': return sarif(result, options)
    case 'markdown': return markdown(result, options)
    case 'html': return html(result, options)
    case 'junit': return junit(result, options)
    case 'github': return github(result)
    case 'agent': return agent(result, options)
    case 'avid': return avid(result, options)
  }
}
