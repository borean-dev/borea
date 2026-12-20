import { known, object, parseSbom, type Inventory } from './parse'
import { parsePurl } from './purl'
import { levels, rules, type Finding } from './rules'
import { triage, vexTemplate, type Report } from './vex'
export * from './rules'
export * from './purl'
export { parseSbom, vexTemplate }

export interface Audit {
  format: string; version: string; components: number; score: number; elements: Record<string,boolean>
  findings: Finding[]; diff: {cyclonedx:string; spdx:string; value:string; comparison?:string}[]
}
const fields = [
  ['metadata.component.name','documentDescribes → name'], ['metadata.component.supplier','supplier'],
  ['metadata.authors','creationInfo.creators'], ['metadata.timestamp','creationInfo.created'],
  ['metadata.tools','creationInfo.creators (Tool)'], ['serialNumber','documentNamespace'],
  ['components','packages'], ['dependencies','relationships']
]
function metadata(i: Inventory) {
  return [i.primary?.name || '',i.supplier,i.author,i.created,i.tools,i.identity,String(i.components.length),i.connected ? 'connected' : 'incomplete']
}
function reporter(findings: Finding[]): Report {
  return (rule,target,severity,detail) => {
    const [, ,defaultSeverity,title,fix] = rules[Number(rule.slice(2))-1]
    findings.push({rule,target,severity:severity ?? defaultSeverity,message:detail ? `${title}: ${detail}` : title,fix})
  }
}
export function triageVex(vex: unknown, sbom?: unknown) {
  const findings: Finding[] = []
  if (sbom === undefined && vex === undefined) throw new Error('Provide VEX or an SBOM')
  if (sbom === undefined) {
    const doc = object(typeof vex === 'string' ? JSON.parse(vex) : vex)
    if (doc.bomFormat === 'CycloneDX') { sbom = doc; vex = undefined }
    else vex = doc
  }
  triage(sbom === undefined ? undefined : parseSbom(sbom),vex,reporter(findings))
  return { findings, template: vexTemplate }
}
const digestSizes: Record<string,number> = { SHA256:64,SHA384:96,SHA512:128,SHA3256:64,SHA3384:96,SHA3512:128,BLAKE2B256:64,BLAKE2B384:96,BLAKE2B512:128,BLAKE3:64 }
export function audit(sbom: unknown, vex?: unknown, comparison?: unknown): Audit {
  const i = parseSbom(sbom)
  const findings: Finding[] = []
  const report = reporter(findings)
  const populated = i.components.length > 0
  const elements = {
    supplier: populated && known(i.supplier), name: populated && known(i.primary?.name), version: populated,
    identifier: populated, relationships: i.connected, author: known(i.author),
    timestamp: /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)$/.test(i.created) && Number.isFinite(Date.parse(i.created))
  }
  if (!elements.supplier || !elements.author) report('SB001','document',undefined,[!elements.supplier && 'supplier', !elements.author && 'author'].filter(Boolean).join(', '))
  if (!elements.timestamp || !known(i.tools)) report('SB002','document',undefined,[!elements.timestamp && 'timestamp', !known(i.tools) && 'tools'].filter(Boolean).join(', '))
  if (!i.connected) report('SB007','document')
  if (!known(i.identity)) report('SB008','document')
  if (!i.current || !known(i.primary?.name) || !populated) report('SB014','document')
  const packages = new Map<string,{version:string; hashes:Map<string,string>}>()
  for (const [index,c] of i.components.entries()) {
    const target = c.ref || c.name || `component[${index}]`
    if (!known(c.name)) { elements.name = false; report('SB014',target,undefined,'missing component name') }
    if (!known(c.supplier)) { elements.supplier = false; report('SB001',target,undefined,'supplier') }
    let identified = /^cpe:(?:2\.3:|\/).+/.test(c.cpe)
    if (!identified && !c.purls.length) report('SB003',target)
    for (const url of c.purls) {
      const p = parsePurl(url)
      if (!p) { report('SB004',target); continue }
      identified = true
      const entry = packages.get(p.coordinate) ?? {version:c.version || p.version, hashes:new Map<string,string>()}
      let conflict = !!(p.version && c.version && p.version !== c.version) || !!(entry.version && (c.version || p.version) && entry.version !== (c.version || p.version))
      entry.version ||= c.version || p.version
      for (const h of c.hashes) {
        if (entry.hashes.has(h.algorithm) && entry.hashes.get(h.algorithm) !== h.digest) conflict = true
        entry.hashes.set(h.algorithm,h.digest)
      }
      packages.set(p.coordinate,entry)
      if (conflict) report('SB013',target)
    }
    if (!identified) elements.identifier = false
    if (!known(c.version) || /^(latest|main|master|dev|stable)$|[\s*^~<>=|,\[\]()]|(?:^|\.)x(?:\.|$)/i.test(c.version)) {
      elements.version = false; report('SB005',target)
    }
    if (!c.hashes.some(h => digestSizes[h.algorithm] === h.digest.length && /^[a-f0-9]+$/.test(h.digest))) report('SB006',target)
    if (!known(c.license)) report('SB009',target)
  }
  triage(i,vex,report)
  findings.sort((a,b) => levels.indexOf(b.severity)-levels.indexOf(a.severity) || Number(a.rule.slice(2))-Number(b.rule.slice(2)))
  const values = metadata(i), other = comparison === undefined ? undefined : metadata(parseSbom(comparison))
  const diff = fields.map(([cyclonedx,spdx],n) => ({cyclonedx,spdx,value:values[n],comparison:other?.[n]}))
  const checks = Object.values(elements)
  return {format:i.format,version:i.version,components:i.components.length,score:Math.round(100*checks.filter(Boolean).length/checks.length),elements,findings,diff}
}
