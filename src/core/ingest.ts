import { sha256Hex } from '../vendor/planbrake/sha256.ts'
import { redactSecrets } from './adapters/secret.ts'
import { severityOf } from './adapters/shared.ts'
import { portablePath } from './classify.ts'
import { coverageOf } from './coverage.ts'
import { summarize } from './index.ts'
import { severities, type Finding, type ImportedSubject, type Provenance, type ScanResult, type Severity, type VexDisposition } from './types.ts'

type Fields = Record<string, unknown>
const object = (v: unknown): v is Fields => !!v && typeof v === 'object' && !Array.isArray(v)
const fields = (v: unknown): Fields => object(v) ? v : {}
const list = (v: unknown): unknown[] => Array.isArray(v) ? v : []
const string = (v: unknown) => typeof v === 'string' ? v.trim() : ''
const name = (v: unknown) => string(v) || string(fields(v).name)
const positive = (v: unknown) => typeof v === 'number' && Number.isSafeInteger(v) && v > 0 ? v : undefined
const unique = (values: string[]) => [...new Set(values.filter(Boolean))].sort()

function records(value: unknown): Fields[] {
  if (value === undefined) return []
  if (!Array.isArray(value) || !value.every(object)) throw Error('Invalid report: expected an array of records.')
  return value
}

// Never forward free-form messages, snippets, descriptions, fixes or property bags.
// Even identifying fields can contain credentials. Keep their identity distinct
// internally; a redacted display string is never a deduplication key.
function label(value: string): string {
  if (value.length > 2048 || /[\x00-\x1f\x7f]|\bbearer\s|(?:password|secret|token|api[-_]?key)\s*[:=]|:\/\/[^/\s]+@/i.test(value)) return '[REDACTED]'
  return redactSecrets(value)
}

function names(value: unknown): string[] {
  return (Array.isArray(value) ? value : [value]).map(name).filter(Boolean).map(label)
}

function provenance(reporter: string, props: Fields): Provenance {
  const p = fields(props.provenance)
  const computed = names(p.computedBy ?? props.computedBy ?? props.computed_by ?? props.scanner ?? props.sourceTool ?? props.underlyingTool)
  return {
    reportedBy: unique([label(reporter), ...names(p.reportedBy ?? props.reportedBy ?? props.reported_by)]),
    computedBy: computed.length ? unique(computed) : [label(reporter)],
  }
}

function severity(value: unknown): Severity | undefined {
  const level = severityOf(string(value))
  if (level) return level
  if (typeof value !== 'number' && !/^\d+(?:\.\d+)?$/.test(string(value))) return
  const score = Number(value)
  if (score >= 0 && score <= 10) return score >= 9 ? 'critical' : score >= 7 ? 'high' : score >= 4 ? 'medium' : score ? 'low' : 'info'
}

function strongest(a: Severity, b: Severity) {
  return severities.indexOf(a) < severities.indexOf(b) ? a : b
}

function advisory(value: unknown) {
  const id = string(value).toUpperCase()
  if (/^GHSA-[A-Z0-9]+-[A-Z0-9]+-[A-Z0-9]+$/.test(id)) return `GHSA-${id.slice(5).toLowerCase()}`
  return /^(?:CVE-\d{4}-\d+|(?:OSV|PYSEC|RUSTSEC|GO|GSD|MAL|BIT|DSA|USN|RHSA|ALAS)-[A-Z0-9._:-]+)$/.test(id) ? id : ''
}

interface Instance {
  subject: ImportedSubject
  key: string
  exact: boolean
}

function instance(target: string, purl: string, version: string, pkg: string): Instance {
  // The version precedes qualifiers and the subpath. A namespace may itself start with @.
  const match = /^(pkg:[a-z][a-z0-9.+-]*\/[^\s?#]+?)(?:@([^\s/@?#]+))?([?#]\S*)?$/i.exec(purl)
  const embedded = match?.[2]
  version ||= embedded || ''
  const exact = !!(match && version && (!embedded || embedded === version))
  const normalized = exact ? `${match[1]}@${version}${match[3] ?? ''}` : purl
  return {
    subject: { target: label(target), ...(pkg && { name: label(pkg) }), ...(normalized && { purl: label(normalized) }), ...(version && { version: label(version) }) },
    key: JSON.stringify([target, normalized, version, exact ? '' : pkg]), exact,
  }
}

interface Observation {
  rule: string
  severity: Severity
  file: string
  line: number
  column?: number
  location: string
  instance: Instance
  provenance: Provenance
  aliases: string[]
  disposition?: VexDisposition
}

interface Group {
  first: Observation
  ids: Set<string>
  reporters: Set<string>
  computers: Set<string>
  dispositions: VexDisposition[]
  observations: NonNullable<Finding['observations']>
}

// Index advisory equivalence classes by *instance*, not by CVE. A later
// observation may bridge two earlier groups, even across document formats.
class Review {
  inventory = new Map<string, ImportedSubject & { reportedBy: string[] }>()
  private groups = new Set<Group>()
  private index = new Map<string, Group>()

  add(o: Observation) {
    const scoped = o.instance.exact && !!advisory(o.rule)
    const prefix = JSON.stringify([o.instance.key, scoped ? null : o.location])
    const ids = scoped ? unique([advisory(o.rule), ...o.aliases]) : [o.rule]
    let group: Group | undefined
    for (const id of ids) {
      const other = this.index.get(prefix + id)
      if (!other || other === group) continue
      if (!group) { group = other; continue }
      for (const alias of other.ids) {
        group.ids.add(alias)
        this.index.set(prefix + alias, group)
      }
      for (const reporter of other.reporters) group.reporters.add(reporter)
      for (const computer of other.computers) group.computers.add(computer)
      group.first.severity = strongest(group.first.severity, other.first.severity)
      group.dispositions.push(...other.dispositions)
      for (const observation of other.observations) group.observations.push(observation)
      this.groups.delete(other)
    }
    if (!group) {
      group = { first: o, ids: new Set(), reporters: new Set(), computers: new Set(), dispositions: [], observations: [] }
      this.groups.add(group)
    }
    for (const id of ids) {
      this.index.set(prefix + id, group)
      group.ids.add(id)
    }
    for (const reporter of o.provenance.reportedBy) group.reporters.add(reporter)
    for (const computer of o.provenance.computedBy) group.computers.add(computer)
    group.observations.push({ ruleId: label(o.rule), file: label(o.file), line: o.line, column: o.column, severity: o.severity, ...o.provenance })
    group.first.severity = strongest(group.first.severity, o.severity)
    if (o.disposition) group.dispositions.push(o.disposition)
  }

  findings(): Finding[] {
    return Array.from(this.groups, ({ first, ids, reporters, computers, dispositions, observations }) => {
      const { file, line, column, severity, location, instance: { key, subject, exact } } = first
      const aliases = [...ids].sort()
      const primary = aliases.find(id => id.startsWith('CVE-')) ?? aliases.find(id => id.startsWith('GHSA-')) ?? aliases[0]
      const ruleId = label(primary)
      const reportedBy = [...reporters].sort(), computedBy = [...computers].sort()
      const pkg = subject.purl || subject.name
      const scoped = exact && !!advisory(primary)
      // Conflicting or unattributed assessments must never silently clear a gate.
      const suppressed = dispositions.length > 0 && dispositions.every(d => d.applied)
      if (!suppressed) for (const d of dispositions) d.applied = false
      return {
        engine: 'External', tool: computedBy.join(', '), ruleId, severity, file: label(file), line, column,
        title: `Imported ${ruleId}`, message: `${ruleId} reported by ${reportedBy.join(', ')}${pkg ? ` for ${pkg}` : ''}.`,
        fix: 'Review the original scanner report and verify the remediation.', url: 'https://borean.dev/',
        category: pkg || advisory(primary) ? 'supply-chain' : 'appsec', compliance: { soc2: [], iso27001: [], hipaa: [], pci: [] },
        fingerprint: sha256Hex(JSON.stringify([key, scoped ? null : location, primary])),
        provenance: { reportedBy, computedBy }, subject,
        ...(observations.length > 1 && { observations }),
        ...(aliases.length > 1 && { aliases: aliases.map(label) }),
        ...(dispositions.length && { dispositions }),
        ...(suppressed && { suppressed: { reason: 'CycloneDX VEX: not_affected' } }),
      }
    })
  }
}

function sarif(review: Review, doc: Fields, source: string) {
  if (!Array.isArray(doc.runs)) throw Error('Invalid SARIF runs.')
  for (const run of records(doc.runs)) {
    const driver = fields(fields(run.tool).driver), reporter = name(driver)
    if (!reporter || run.results === null || list(run.invocations).some(i => fields(i).executionSuccessful === false)) {
      throw Error('Invalid or unsuccessful SARIF run.')
    }
    const rules = records(driver.rules), byId = new Map(rules.map(r => [r.id, r]))
    const artifacts = list(run.artifacts)
    for (const [index, result] of records(run.results).entries()) {
      if (['pass', 'notApplicable'].includes(string(result.kind)) || result.baselineState === 'absent') continue
      const descriptor = fields(result.rule)
      const id = string(result.ruleId) || string(descriptor.id)
      const rule = byId.get(id) ?? rules[Number(result.ruleIndex ?? descriptor.index)] ?? {}
      const props = { ...fields(driver.properties), ...fields(run.properties), ...fields(rule.properties), ...fields(result.properties) }
      const ruleId = string(props.originalRuleId) || id || string(rule.id) || `result-${index + 1}`
      const pkg = fields(props.package), subject = fields(props.subject)
      const loc = fields(list(result.locations)[0]), physical = fields(loc.physicalLocation)
      const artifact = fields(physical.artifactLocation), region = fields(physical.region)
      const indexed = fields(fields(artifacts[Number(artifact.index)]).location)
      const uri = string(artifact.uri) || string(indexed.uri)
      const file = portablePath(uri.split(/[?#]/, 1)[0]) || string(fields(list(loc.logicalLocations)[0]).fullyQualifiedName)
      const target = string(props.targetArtifact) || string(props.target) || string(subject.target) || string(props.subject) || string(props.artifact) || file || source
      const line = positive(region.startLine), column = positive(region.startColumn)
      const level = string(result.level) || string(fields(rule.defaultConfiguration).level) || 'warning'
      const score = props['security-severity'] ?? props.cvss ?? props.cvssScore
      const aliases = [...list(props.aliases), ...list(props.advisoryAliases), ...list(fields(props.advisory).aliases)].map(advisory)
      const purl = string(props.purl) || string(props.packageUrl) || string(pkg.purl) || string(subject.purl) || (uri.startsWith('pkg:') ? uri : '')
      const version = string(props.installedVersion) || string(props.packageVersion) || string(pkg.version) || string(subject.version) || string(props.version)
      const item = instance(target, purl, version, name(props.package) || string(props.packageName) || name(subject))
      // Some scanners put the package identity only in a multiline diagnostic.
      // Use those labels to distinguish installs, but never publish the prose.
      const message = !item.exact && advisory(ruleId) ? string(fields(result.message).text) : ''
      const install = message.match(/^(?:Package|Installed Version):[^\\r\\n]*/gim)
      const subjectId = string(props.subject) || string(subject.id) || string(subject.name)
      const location = JSON.stringify([subjectId, portablePath(uri) || file, artifact.uriBaseId ?? indexed.uriBaseId, line, column, region.endLine,
        region.endColumn, region.byteOffset, region.charOffset, install, list(result.locations).slice(1).map(other => {
          const physical = fields(fields(other).physicalLocation), region = fields(physical.region)
          return [fields(physical.artifactLocation).uri, region.startLine, region.startColumn]
        })])
      review.add({ rule: ruleId, aliases, instance: item, file: file || target, line: line ?? 1, column, location,
        severity: severity(score) ?? severity(props.severity) ?? severity(level) ?? 'info', provenance: provenance(reporter, props) })
    }
  }
}

function properties(entry: Fields): Fields {
  if (object(entry.properties)) return entry.properties
  const result: Fields = Object.create(null)
  for (const prop of records(entry.properties)) result[string(prop.name)] = prop.value
  return result
}

function cycloneDX(review: Review, doc: Fields, source: string) {
  const metadata = fields(doc.metadata), root = fields(metadata.component)
  const tools = Array.isArray(metadata.tools) ? metadata.tools : list(fields(metadata.tools).components)
  const reporter = tools.map(name).find(Boolean) || 'CycloneDX'
  const publisher = name(metadata.supplier) || name(metadata.manufacturer) || name(metadata.manufacture) || name(list(metadata.authors)[0]) || name(root.supplier) || string(root.publisher)
  const rootId = string(root.purl) || name(root) || string(root['bom-ref'])
  const version = string(root.version)
  const digest = records(root.hashes).find(h => h.alg === 'SHA-256')
  const target = string(properties(metadata).target) || (rootId
    ? rootId + (version && !rootId.endsWith(`@${version}`) ? `@${version}` : '') + (digest ? `#sha256:${string(digest.content)}` : '')
    : string(doc.serialNumber) || source)
  const refs = new Map<string, Instance>()
  const components = records(doc.components).slice()
  if (rootId) components.push(root)
  for (const component of components) {
    for (const child of records(component.components)) components.push(child)
    const ref = string(component['bom-ref']), purl = string(component.purl) || (ref.startsWith('pkg:') ? ref : '')
    const item = instance(target, purl, string(component.version), name(component))
    if (ref) {
      if (refs.has(ref)) throw Error('Duplicate CycloneDX component reference.')
      refs.set(ref, item)
    }
    if (component !== root) {
      const previous = review.inventory.get(item.key)
      if (previous) previous.reportedBy = unique([...previous.reportedBy, label(reporter)])
      else review.inventory.set(item.key, { ...item.subject, reportedBy: [label(reporter)] })
    }
  }
  for (const vulnerability of records(doc.vulnerabilities)) {
    const id = string(vulnerability.id) || string(vulnerability['bom-ref'])
    if (!id) throw Error('Missing CycloneDX vulnerability identifier.')
    const props = properties(vulnerability)
    const aliases = [...list(vulnerability.aliases), ...list(props.aliases), ...string(props.aliases).split(/[\\s,]+/),
      ...records(vulnerability.references).map(r => r.id)].map(advisory)
    const analysis = fields(vulnerability.analysis), state = string(analysis.state)
    const issuer = name(analysis.issuer) || name(vulnerability.issuer) || name(props.issuer) || name(metadata.issuer) || publisher
    const justification = string(analysis.justification)
    const ratings = records(vulnerability.ratings).map(r => severity(r.severity) ?? severity(r.score) ?? 'info')
    const level = ratings.length ? ratings.reduce(strongest) : severity(vulnerability.severity) ?? 'info'
    const affects = records(vulnerability.affects)
    if (!affects.length) affects.push({})
    for (const affected of affects) {
      const ref = string(affected.ref)
      const item = refs.get(ref) ?? instance(target, ref.startsWith('pkg:') ? ref : '', '', ref)
      const versions = records(affected.versions)
      const matches = !versions.length || versions.some(v => v.version === item.subject.version && v.status !== 'unaffected')
      const applied = !!(ref && item.exact && matches && state === 'not_affected' && issuer && justification)
      review.add({ rule: id, aliases, instance: item, file: target, line: 1, severity: level,
        location: JSON.stringify([source, ref]), provenance: provenance(reporter, props),
        ...(state && { disposition: { state: label(state), issuer: label(issuer) || undefined, justification: label(justification) || undefined, applied } }),
      })
    }
  }
}

/** Parse and reconcile a batch in one pass. No filesystem or network access. */
export function ingestReports(documents: Iterable<unknown>): ScanResult {
  const review = new Review()
  let count = 0
  for (let doc of documents) {
    const source = `report-${++count}`
    if (typeof doc === 'string') {
      try { doc = JSON.parse(doc.replace(/^\uFEFF/, '')) }
      catch { throw Error(`Invalid JSON in imported report ${count}.`) }
    }
    if (!object(doc)) throw Error('Expected a JSON report object.')
    if (doc.version === '2.1.0') sarif(review, doc, source)
    else if (doc.bomFormat === 'CycloneDX' && ['1.4', '1.5', '1.6'].includes(string(doc.specVersion))) cycloneDX(review, doc, source)
    else throw Error('Expected SARIF 2.1.0 or CycloneDX 1.4, 1.5 or 1.6 JSON.')
  }
  if (!count) throw Error('Provide at least one report to import.')
  const result = summarize(review.findings(), coverageOf(count, 0, [], [], ['Imported reports do not establish source coverage']))
  if (review.inventory.size) result.inventory = [...review.inventory.values()]
  return result
}

/** External evidence cannot waive a native check or claim its coverage. */
export function mergeReports<T extends ScanResult>(native: T, imported: ScanResult): T {
  return { ...native, ...summarize(native.findings.concat(imported.findings), native.coverage), inventory: imported.inventory }
}
