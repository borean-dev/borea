type Row = Record<string, unknown>
interface Component {
  ref: string; name: string; version: string; supplier: string; purls: string[]
  cpe: string; license: string; hashes: { algorithm: string; digest: string }[]
}
export interface Inventory {
  spdx: boolean; format: string; version: string; current: boolean; author: string; tools: string
  supplier: string; primary?: Component; created: string; identity: string; components: Component[]
  connected: boolean; vulnerabilities: Row[]
}
export function object(value: unknown): Row {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('Expected a JSON object')
  return value as Row
}
export function list(value: unknown): unknown[] {
  if (value === undefined) return []
  if (!Array.isArray(value)) throw new Error('Expected a JSON array')
  return value
}
export const rows = (value: unknown) => list(value).map(object)
export const text = (v: unknown) => typeof v === 'string' ? v.trim() : ''
export const known = (v: unknown) => !!text(v) && !/^(NOASSERTION|NONE|UNKNOWN|N\/A)$/i.test(text(v))
const name = (v: unknown) => typeof v === 'string' ? text(v) : text(object(v ?? {}).name)
const names = (value: unknown) => rows(value).map(name).filter(known).join(', ')

function component(c: Row, spdx: boolean): Component {
  const refs = spdx ? rows(c.externalRefs) : []
  const purls = spdx ? refs.filter(r => /^purl$/i.test(text(r.referenceType))).map(r => r.referenceLocator) : [c.purl]
  const licenses = spdx ? [c.licenseConcluded, c.licenseDeclared] : rows(c.licenses).map(l => {
    const license = object(l.license ?? {})
    return l.expression ?? license.id ?? license.name
  })
  return {
    ref: text(spdx ? c.SPDXID : c['bom-ref']), name: text(c.name),
    version: text(spdx ? c.versionInfo : c.version), supplier: name(c.supplier),
    purls: purls.filter((p): p is string => known(p)),
    cpe: text(spdx ? refs.find(r => /^cpe/i.test(text(r.referenceType)))?.referenceLocator : c.cpe),
    license: text(licenses.find(known)),
    hashes: rows(spdx ? c.checksums : c.hashes).map(h => ({
      algorithm: text(h.alg ?? h.algorithm).replace(/-/g,'').toUpperCase(),
      digest: text(h.content ?? h.checksumValue).toLowerCase()
    }))
  }
}
export function parseSbom(input: unknown): Inventory {
  const doc = object(typeof input === 'string' ? JSON.parse(input) : input)
  const spdx = /^SPDX-\d+\.\d+$/.test(text(doc.spdxVersion))
  if (!spdx && doc.bomFormat !== 'CycloneDX') throw new Error('Expected CycloneDX or SPDX 2.x JSON')
  const version = spdx ? text(doc.spdxVersion).slice(5) : text(doc.specVersion)
  const current = spdx ? ['2.2','2.3'].includes(version) : ['1.4','1.5','1.6'].includes(version)
  const meta = object((spdx ? doc.creationInfo : doc.metadata) ?? {})
  const creators = spdx ? list(meta.creators).map(text) : []
  const root = object(meta.component ?? {})
  const author = spdx ? creators.filter(known).join(', ') : names(meta.authors) || name(meta.author) || name(root.author)
  const tools = spdx ? creators.filter(s => /^Tool:\s*\S/i.test(s)).join(', ') :
    Array.isArray(meta.tools) ? names(meta.tools) : names(object(meta.tools ?? {}).components) || names(object(meta.tools ?? {}).services)
  const roots = new Set<string>()
  const edges = new Map<string, string[]>()
  const link = (a: string,b: string) => {
    const targets = edges.get(a)
    if (targets) targets.push(b)
    else edges.set(a,[b])
  }
  const items = rows(spdx ? doc.packages : doc.components)
  if (spdx) {
    for (const id of list(doc.documentDescribes)) roots.add(text(id))
    const documentId = text(doc.SPDXID) || 'SPDXRef-DOCUMENT'
    for (const r of rows(doc.relationships)) {
      const a = text(r.spdxElementId), b = text(r.relatedSpdxElement)
      switch (r.relationshipType) {
        case 'DESCRIBES': if (a === documentId) roots.add(b); break
        case 'DESCRIBED_BY': if (b === documentId) roots.add(a); break
        case 'CONTAINS': case 'DEPENDS_ON': case 'DYNAMIC_LINK': case 'STATIC_LINK': link(a,b); break
        case 'CONTAINED_BY': case 'DEPENDENCY_OF': case 'RUNTIME_DEPENDENCY_OF': case 'BUILD_DEPENDENCY_OF': case 'DEV_DEPENDENCY_OF': case 'OPTIONAL_DEPENDENCY_OF': case 'TEST_DEPENDENCY_OF': link(b,a); break
      }
    }
  } else {
    roots.add(text(root['bom-ref']))
    for (const dep of rows(doc.dependencies)) for (const id of list(dep.dependsOn)) link(text(dep.ref),text(id))
    for (const c of rows(root.components)) items.push(c)
    for (const item of items) for (const child of rows(item.components)) items.push(child)
  }
  const components = items.map(c => component(c,spdx))
  const primary = spdx ? components.find(c => c.ref && roots.has(c.ref)) : component(root,false)
  const supplier = text(primary?.supplier) || (!spdx ? name(meta.supplier) || name(meta.manufacturer) : '')
  const refs = new Set(components.map(c => c.ref))
  if (!spdx) refs.add(primary!.ref)
  let connected = edges.size > 0 && !!components.length && !!roots.size && !refs.has('') && refs.size === components.length + (spdx ? 0 : 1)
  for (const [from,targets] of edges) if (!refs.has(from) || targets.some(to => !refs.has(to) || to === from)) connected = false
  const seen = new Set(roots)
  for (const ref of seen) {
    if (!refs.has(ref)) connected = false
    for (const next of edges.get(ref) ?? []) seen.add(next)
  }
  return {
    spdx, format: spdx ? 'SPDX' : 'CycloneDX', version, current, author, tools, supplier, primary,
    created: text(spdx ? meta.created : meta.timestamp), identity: text(spdx ? doc.documentNamespace : doc.serialNumber),
    components, connected: connected && seen.size === refs.size, vulnerabilities: rows(doc.vulnerabilities)
  }
}
