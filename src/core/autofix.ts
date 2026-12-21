import { sha256Hex } from '../vendor/planbrake/sha256.ts'
import { adapters } from './catalog.ts'
import { classifyFile, portablePath } from './classify.ts'
import { scanContent } from './index.ts'
import type { Finding, FixRecord, FixResult, FixSpan, FixStatus, ScanOptions } from './types.ts'
import { unifiedDiff } from './unified-diff.ts'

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

function increased(before: Map<string, number>, after: Map<string, number>): boolean {
  for (const [key, count] of after) if (count > (before.get(key) ?? 0)) return true
  return false
}

interface Edit { span: FixSpan; replacement: string }

// Adapters return complete documents. Recover original coordinates before combining
// proposals: align intact lines, trim within changed lines, and reserve the entire
// changed region for a rewrite that cannot be aligned unambiguously.
function collectEdits(rows: string[], next: string, edits: Edit[]): FixSpan[] {
  const revised = next.split(/(?<=\n)/)
  const spans: FixSpan[] = []
  let i = 0, j = 0, offset = 0, oldEnd = rows.length, newEnd = revised.length
  while (oldEnd && newEnd && rows[oldEnd - 1] === revised[newEnd - 1]) {
    oldEnd--
    newEnd--
  }
  function replace(from: string, to: string, lastLine: number) {
    let prefix = 0, a = from.length, b = to.length
    while (prefix < a && prefix < b && from[prefix] === to[prefix]) prefix++
    while (a > prefix && b > prefix && from[a - 1] === to[b - 1]) { a--; b-- }
    const span = { start: offset + prefix, end: offset + a, startLine: i + 1, endLine: lastLine }
    spans.push(span)
    edits.push({ span, replacement: to.slice(prefix, b) })
  }
  while (i < oldEnd || j < newEnd) {
    if (i < oldEnd && j < newEnd && rows[i] === revised[j]) {
      offset += rows[i++].length
      j++
      continue
    }
    const extra = (newEnd - j) - (oldEnd - i)
    if (extra === 0 || (i + 1 < oldEnd && j + 1 < newEnd && rows[i + 1] === revised[j + 1])) {
      replace(rows[i], revised[j++], i + 1)
      offset += rows[i++].length
      continue
    }
    if (i === oldEnd) {
      replace('', revised.slice(j, newEnd).join(''), i + 1)
      break
    }
    if (extra > 0) {
      let end = j + 1
      while (end < j + extra && revised[end] !== rows[i]) end++
      if (revised[end] === rows[i]) {
        replace('', revised.slice(j, end).join(''), i + 1)
        j = end
        continue
      }
    }
    replace(rows.slice(i, oldEnd).join(''), revised.slice(j, newEnd).join(''), oldEnd)
    break
  }
  return spans
}

function merge(content: string, edits: Edit[]): string | undefined {
  edits.sort((a, b) => a.span.start - b.span.start)
  let cursor = 0, previousStart = -1, fixed = ''
  for (const { span: { start, end }, replacement } of edits) {
    // Competing insertions at the same offset have no safe ordering either.
    if (start < cursor || start === previousStart) return
    fixed += content.slice(cursor, start) + replacement
    previousStart = start
    cursor = end
  }
  return fixed + content.slice(cursor)
}

export function fixContent(filePath: string, content: string, options: ScanOptions = {}): FixResult {
  const file = portablePath(filePath)
  const sourceSha256 = sha256Hex(content)
  const fixes: FixRecord[] = []
  function finish(status: FixStatus, fixed = content): FixResult {
    for (const fix of fixes) fix.status = status
    const appliedRules = fixed === content ? [] : [...new Set(fixes.map(f => f.ruleId))]
    return { changed: fixed !== content, fixed, appliedRules, diff: unifiedDiff(file, content, fixed), sourceSha256, fixes, status }
  }

  const now = options.now ?? new Date()
  const policy = { ...options, now }
  // Keep all scan inputs, including lockfiles and trusted assets, but verify
  // against native rules even when the caller has narrowed or softened policy.
  const full: ScanOptions = { ...policy, direct: true, only: undefined, exclude: undefined, disableRules: undefined, severityOverrides: undefined }
  const before = scanContent(file, content, full)
  if (before.parseError) return finish('failed')
  const disabled = new Set(options.disableRules?.map(id => id.toUpperCase()))
  const protectedKey = (f: Finding) => suppressionKey(f) ??
    (disabled.has(f.ruleId.toUpperCase()) || disabled.has(ruleKey(f).toUpperCase()) ? f.fingerprint : undefined)
  const edits: Edit[] = []
  let rows: string[] | undefined
  for (const { engine, kind } of classifyFile(file, content, { direct: options.direct ?? true })) {
    const adapter = adapters[engine]
    if (!adapter.fix || (options.only && !options.only.includes(engine)) || options.exclude?.includes(engine)) continue
    // Ask each recipe about the same immutable source. A prior adapter must
    // never shift, overwrite, or silently consume another proposal's target.
    for (const ruleId of adapter.fixRules ?? []) {
      const active = before.findings.filter(f => f.engine === engine && f.ruleId === ruleId && !protectedKey(f))
      if (!active.length) continue
      let next: string | undefined
      try { next = adapter.fix({ file, content, kind, options: policy, now }, active) }
      catch { return finish('failed') }
      if (next === undefined || next === content) continue
      if (!next.trim()) return finish('failed')
      const spans = collectEdits(rows ??= content.split(/(?<=\n)/), next, edits)
      fixes.push({ engine, ruleId, fixId: `${engine}/${ruleId}@v1`, sourceSha256, spans, resolvedLines: [], status: 'needs-review' })
    }
  }
  if (!fixes.length) return finish('needs-review')
  const fixed = merge(content, edits)
  if (!fixed?.trim()) return finish('failed')
  const after = scanContent(file, fixed, full)
  if (after.parseError || fixes.some(f => !after.checkedEngines?.includes(f.engine))) return finish('failed')

  // Project severe diagnostics through the edits rather than hashing their whole
  // line. Editing one JSON field must not make an unrelated check on that line new.
  const overrides = new Map(Object.entries(options.severityOverrides ?? {}).map(([key, value]) => [key.toUpperCase(), value]))
  function severe(findings: readonly Finding[], source: string, changes: readonly Edit[]) {
    let line = 1, start = 0, index = 0, shift = 0
    // scanContent returns diagnostics in source order, merge sorted the edits.
    return counts(findings, f => {
      const level = overrides.get(ruleKey(f).toUpperCase()) ?? overrides.get(f.ruleId.toUpperCase())
      if (f.severity !== 'critical' && f.severity !== 'high' && level !== 'critical' && level !== 'high') return
      while (line < f.line) { start = source.indexOf('\n', start) + 1; line++ }
      const offset = start + (f.column ?? 1) - 1
      while (index < changes.length && changes[index].span.end <= offset) {
        const { span, replacement } = changes[index++]
        shift += replacement.length - (span.end - span.start)
      }
      if (index < changes.length && changes[index].span.start <= offset) return
      return JSON.stringify([ruleKey(f), f.severity, offset + shift, f.message])
    })
  }
  if (increased(severe(before.findings, content, edits), severe(after.findings, fixed, []))) return finish('failed')
  const oldCounts = counts(before.findings, ruleKey), newCounts = counts(after.findings, ruleKey)
  if (increased(oldCounts, newCounts)) return finish('needs-review')
  for (const { engine, ruleId } of fixes) {
    const key = `${engine}/${ruleId}`
    if ((newCounts.get(key) ?? 0) >= (oldCounts.get(key) ?? 0)) return finish('needs-review')
  }
  // Resolving a concern in a second engine is fine; changing a waiver,
  // baseline entry, or disabled finding as a side effect is not.
  const oldProtected = counts(before.findings, protectedKey), newProtected = counts(after.findings, protectedKey)
  if (increased(oldProtected, newProtected) || increased(newProtected, oldProtected)) return finish('needs-review')
  // A recipe can repair a known action pin while leaving an unknown ref for
  // review. Do not mark every occurrence of the rule as fixed in the PR.
  const remaining = counts(after.findings, f => f.fingerprint)
  for (const fix of fixes) {
    for (const f of before.findings) {
      if (f.engine !== fix.engine || f.ruleId !== fix.ruleId) continue
      const count = remaining.get(f.fingerprint) ?? 0
      if (count) remaining.set(f.fingerprint, count - 1)
      else if (!protectedKey(f)) fix.resolvedLines.push(f.line)
    }
  }
  return finish('verified', fixed)
}
