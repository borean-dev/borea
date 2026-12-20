import {parse,lineOf,type Resource,type Grant} from './yaml.ts'
import {rules,levels,rbac,certificates,admission,type Severity} from './rules.ts'
export {rules,levels,demo,type Severity} from './rules.ts'
export {parse} from './yaml.ts'
export type Finding = {id:string; severity:Severity; title:string; resource:string; line:number; evidence:string; path:string; fix:string; waiver?:string}
export type Report = {objects:number; findings:Finding[]; patch:string}
export const fails = (report:Report, threshold:Severity|'none') => threshold !== 'none' && report.findings.some(f => !f.waiver && levels.indexOf(f.severity) >= levels.indexOf(threshold))
const broad = ['system:anonymous','system:unauthenticated','system:authenticated']
const write = ['create','patch','update','delete','deletecollection']
function checkGrant(g:Grant, cluster:boolean, flag:(number:number)=>void) {
  const {resources = [], apiGroups = [''],verbs} = g
  const wildcard = resources.includes('*'), allGroups = apiGroups.includes('*'), allVerbs = verbs.includes('*')
  if (wildcard || allGroups || allVerbs) flag(2)
  const allowed = (group:string, targets:string[], actions:string[]) =>
    (allGroups || apiGroups.includes(group)) && (allVerbs || actions.some(v => verbs.includes(v))) &&
    (wildcard || targets.some(t => resources.includes(t) || t.includes('/') && resources.includes('*'+t.slice(t.indexOf('/')))))
  if (cluster && allowed('', ['secrets'],['get','list','watch'])) flag(3)
  if (allowed('', ['pods/exec','pods/attach','pods/portforward'],['create','get','connect']) || allowed('', ['pods/ephemeralcontainers'],['update','patch'])) flag(4)
  if (allowed('', ['pods'],['create','patch','update'])) flag(5)
  if (allowed(g.apiGroups ? rbac : '', ['roles','clusterroles'],['bind','escalate'])) flag(6)
  if (allowed('', ['users','groups','serviceaccounts'],['impersonate']) || allowed('authentication.k8s.io',['users','groups','serviceaccounts'],['impersonate'])) flag(7)
  if (allowed('', ['serviceaccounts/token','tokenrequests'],['create']) || allowed('authentication.k8s.io',['tokenrequests'],['create'])) flag(8)
  if (allowed('', ['nodes/proxy','nodes/status'],write) || allowed('', ['nodes/proxy'],['get'])) flag(9)
  if (allowed(g.apiGroups ? admission : '', ['mutatingwebhookconfigurations','validatingwebhookconfigurations'],write)) flag(10)
  if (allowed(g.apiGroups ? certificates : '', ['certificatesigningrequests/approval','csr/approval'],['update','patch','approve']) || allowed(g.apiGroups ? certificates : '', ['signers'],['sign','approve']) || allowed(g.apiGroups ? certificates : '', ['certificatesigningrequests','csr'],['approve'])) flag(14)
}
// Changing a binding's roleRef requires replacement, not a merge patch. Never infer
// workload intent or transfer an existing grant to a new principal automatically.
function replacement(objects:Resource[]) {
  const ns = objects.find(o => o.metadata.namespace)?.metadata.namespace ?? objects.find(o => o.kind.endsWith('Binding') && o.subjects?.some(s => s.namespace))?.subjects?.find(s => s.namespace)?.namespace ?? 'default'
  const docs = objects.filter(o => o.kind === 'ServiceAccount').map(o => `apiVersion: v1
kind: ServiceAccount
metadata:
  name: ${JSON.stringify(o.metadata.name)}
  namespace: ${JSON.stringify(o.metadata.namespace ?? 'default')}
automountServiceAccountToken: false`)
  if (objects.some(o => o.kind !== 'ServiceAccount')) {
    const metadata = `metadata:\n  name: restricted-workload\n  namespace: ${JSON.stringify(ns)}`
    if (!objects.some(o => o.kind === 'ServiceAccount' && o.metadata.name === 'restricted-workload' && (o.metadata.namespace ?? 'default') === ns)) docs.push(`apiVersion: v1
kind: ServiceAccount
${metadata}
automountServiceAccountToken: false`)
    docs.push(`apiVersion: ${rbac}/v1
kind: Role
${metadata}
# Deny by default. Replace [] only with verified requirements, e.g.:
# - apiGroups: [""]
#   resources: ["configmaps"]
#   resourceNames: ["app-config"]
#   verbs: ["get"]
rules: []`, `apiVersion: ${rbac}/v1
kind: RoleBinding
${metadata}
roleRef:
  apiGroup: ${rbac}
  kind: Role
  name: restricted-workload
subjects:
  - kind: ServiceAccount
    name: restricted-workload
    namespace: ${JSON.stringify(ns)}`)
  }
  return '# Replacement template, not a merge. Remove old bindings and excessive grants.\n# Review namespace, use unique names and set the workload serviceAccountName.\n'+docs.join('\n---\n')+'\n'
}
export function audit(yaml:string):Report {
  const objects = parse(yaml), findings:Finding[] = []
  for (const obj of objects) {
    const cluster = obj.kind.startsWith('Cluster')
    const resource = `${obj.kind}/${cluster ? '' : (obj.metadata.namespace ?? 'default')+'/'}${obj.metadata.name}`
    function flag(number:number, source:object, evidence:string) {
      if (findings.length >= 2000) throw new Error('Too many findings; split the input')
      const {id,severity,title,path,fix} = rules[number-1]
      findings.push({id,severity,title,path,fix,resource,line:lineOf(source),evidence})
    }
    if (obj.kind === 'ServiceAccount') {
      if (obj.automountServiceAccountToken !== false) flag(13,obj,'automountServiceAccountToken: '+(obj.automountServiceAccountToken ?? 'unset'))
    } else if (obj.kind.endsWith('Binding')) {
      for (const s of obj.subjects ?? []) {
        const role = obj.roleRef!
        const evidence = `${s.kind}/${s.namespace ? s.namespace+'/' : ''}${s.name} → ${role.kind}/${role.name}`
        const identity = s.kind === 'ServiceAccount' || !s.name.startsWith('system:') || broad.includes(s.name) || s.name.startsWith('system:serviceaccount')
        if (role.kind === 'ClusterRole' && role.name === 'cluster-admin' && identity) flag(1,s,evidence)
        if (cluster && broad.includes(s.name)) flag(11,s,evidence)
        if (s.kind === 'ServiceAccount' && s.name === 'default' || /^system:serviceaccount:[^:]+:default$/.test(s.name)) flag(12,s,evidence)
      }
    } else for (const g of obj.rules ?? []) {
      checkGrant(g,cluster, number => flag(number,g,`${g.verbs.join(', ')} → ${(g.resources ?? g.nonResourceURLs ?? []).join(', ')} [${g.apiGroups?.join(', ') || 'core'}]`))
    }
  }
  findings.sort((a,b) => levels.indexOf(b.severity)-levels.indexOf(a.severity) || a.line-b.line)
  return {objects:objects.length, findings, patch:replacement(objects)}
}
export const formats = ['text','json','markdown','sarif','github','patch']
export function format(report:Report, mode:string, file='rbac.yaml'):string {
  const {objects,findings,patch} = report
  const summary = `RBACLint · ${objects} objects · ${findings.length} findings`
  const text = (f:Finding) => `${f.severity.toUpperCase()} ${f.id} ${f.title}: ${f.resource}: ${f.evidence}. ${f.path} ${f.fix}${f.waiver ? ` (waived: ${f.waiver})` : ''}`
  switch(mode) {
    case 'json': return JSON.stringify(report,null,2)
    case 'patch': return patch
    case 'text': return [summary,...findings.map(f => `${file}:${f.line} ${text(f)}`)].join('\n')
    case 'markdown': return `## ${summary}\n\n`+findings.map(f => `- **L${f.line}** ${text(f).replace(/[\\`*_{}[\]()<>#+!|~@&]/g,'\\$&')}`).join('\n')+`\n\n<details><summary>Least-privilege replacement</summary>\n\n\`\`\`yaml\n${patch}\`\`\`\n</details>`
    case 'github': {
      const escape = (s:string) => s.replaceAll('%','%25').replaceAll('\r','%0D').replaceAll('\n','%0A')
      const path = escape(file).replaceAll(':','%3A').replaceAll(',','%2C')
      return findings.map(f => `::${f.waiver ? 'notice' : levels.indexOf(f.severity)>=2 ? 'error' : 'warning'} file=${path},line=${f.line},title=${f.id} ${f.title}::${escape(text(f))}`).join('\n')
    }
    case 'sarif': return JSON.stringify({version:'2.1.0',$schema:'https://json.schemastore.org/sarif-2.1.0.json',runs:[{
      tool:{driver:{name:'RBACLint',version:'1.0.0',rules:rules.map(r => ({id:r.id,shortDescription:{text:r.title},help:{text:r.fix}}))}},
      results:findings.map(f => ({ruleId:f.id,level:levels.indexOf(f.severity)>=2?'error':'warning',message:{text:text(f)},locations:[{physicalLocation:{artifactLocation:{uri:encodeURI(file)},region:{startLine:f.line}}}],...(f.waiver ? {suppressions:[{kind:'external',justification:f.waiver}]} : {})}))
    }]},null,2)
    default: throw new Error('Unknown format: '+mode)
  }
}
