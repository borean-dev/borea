import type { Rule } from './rules'
const digest = 'a'.repeat(64)
const timestamp = '2026-01-10T12:00:00Z'
const lib = {type:'library','bom-ref':'codec',name:'codec',supplier:{name:'Example Labs'},version:'2.0.1',purl:'pkg:npm/codec@2.0.1',hashes:[{alg:'SHA-256',content:digest}],licenses:[{license:{id:'MIT'}}]}
const good = {
  bomFormat:'CycloneDX',specVersion:'1.5',serialNumber:'urn:uuid:ea022721-773b-4c78-acac-1f632dcfb862',version:1,
  metadata:{component:{type:'application','bom-ref':'app',name:'Beacon',version:'1.0.0',supplier:{name:'Example Labs'}},authors:[{name:'Release Engineering'}],timestamp,tools:{components:[{name:'Builder',type:'application',version:'1'}]}},
  components:[lib],dependencies:[{ref:'app',dependsOn:['codec']},{ref:'codec',dependsOn:[]}],
  vulnerabilities:[{id:'CVE-2025-12345',ratings:[{severity:'critical'}],affects:[{ref:'codec'}],analysis:{state:'in_triage'}}]
}
export const demo = {bomFormat:'CycloneDX',specVersion:'1.5',version:1,metadata:{component:{type:'application',name:'Beacon','bom-ref':'app'},authors:good.metadata.authors},
  components:[{type:'library',name:'codec','bom-ref':'codec',licenses:[{expression:'NOASSERTION'}]}, {...lib,'bom-ref':'reader',name:'reader',purl:'npm:reader',hashes:[]}],dependencies:[],vulnerabilities:[{...good.vulnerabilities[0],analysis:undefined}]}
const pkg = {SPDXID:'SPDXRef-codec',name:'codec',supplier:'Organization: Example Labs',downloadLocation:'NOASSERTION',versionInfo:'2.0.1',checksums:[{algorithm:'SHA256',checksumValue:digest}],externalRefs:[{referenceCategory:'PACKAGE-MANAGER',referenceType:'purl',referenceLocator:lib.purl}],licenseConcluded:'MIT'}
export const spdxExample = {spdxVersion:'SPDX-2.3',SPDXID:'SPDXRef-DOCUMENT',dataLicense:'CC0-1.0',name:'Beacon',documentNamespace:'https://example.org/inventory/1',creationInfo:{created:timestamp,creators:['Tool: Builder','Organization: Example Labs']},documentDescribes:['SPDXRef-app'],packages:[{...pkg,SPDXID:'SPDXRef-app',name:'Beacon',versionInfo:'1.0.0',externalRefs:[{...pkg.externalRefs[0],referenceLocator:'pkg:generic/beacon@1.0.0'}]},pkg],relationships:[{spdxElementId:'SPDXRef-app',relationshipType:'DEPENDS_ON',relatedSpdxElement:'SPDXRef-codec'}]}
export function example(rule: Rule) {
  const fixed = structuredClone(good), broken = structuredClone(good)
  const c = broken.components[0]
  const analysis = broken.vulnerabilities[0].analysis
  const spdx = structuredClone(spdxExample)
  switch (rule) {
    case 'SB001': broken.metadata.authors = []; break
    case 'SB002': spdx.creationInfo.created = ''; return {broken:spdx,fixed:spdxExample}
    case 'SB003': spdx.packages[1].externalRefs = []; return {broken:spdx,fixed:spdxExample}
    case 'SB004': c.purl = 'npm:codec'; break
    case 'SB005': c.version = ''; break
    case 'SB006': spdx.packages[1].checksums = []; return {broken:spdx,fixed:spdxExample}
    case 'SB007': broken.dependencies = []; break
    case 'SB008': spdx.documentNamespace = ''; return {broken:spdx,fixed:spdxExample}
    case 'SB009': spdx.packages[1].licenseConcluded = 'NOASSERTION'; return {broken:spdx,fixed:spdxExample}
    case 'SB010': Reflect.deleteProperty(broken.vulnerabilities[0],'analysis'); break
    case 'SB011': analysis.state = 'not_affected'; Object.assign(fixed.vulnerabilities[0].analysis,{state:'not_affected',justification:'code_not_present'}); break
    case 'SB012': analysis.state = 'exploitable'; Object.assign(fixed.vulnerabilities[0].analysis,{state:'exploitable',response:['update']}); break
    case 'SB013': broken.components.push({...lib,'bom-ref':'second',hashes:[{alg:'SHA-256',content:'b'.repeat(64)}]}); broken.dependencies[0].dependsOn.push('second'); break
    case 'SB014': broken.specVersion = '1.3'; break
  }
  return {broken,fixed}
}
