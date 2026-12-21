import * as gha from '../../vendor/ghalint/index.ts'
import { entries, get, items, text } from '../../vendor/ghalint/yaml.ts'
import * as sg from '../../vendor/sgbrake/index.ts'
import { terraform as sgTerraform } from '../../vendor/sgbrake/terraform.ts'
import { cloud as sgCloud } from '../../vendor/sgbrake/cloud.ts'
import { evaluate as evaluateSG } from '../../vendor/sgbrake/rules.ts'
import type { Change, Permission } from '../../vendor/sgbrake/model.ts'
import * as s3 from '../../vendor/s3guard/index.ts'
import type { HclBlock } from '../../vendor/s3guard/parser.ts'
import * as iam from '../../vendor/iamleast/index.ts'
import { list as iamList } from '../../vendor/iamleast/parser.ts'
import { normalizePlan } from '../../vendor/planbrake/parse.ts'
import { evaluatePolicy } from '../../vendor/planbrake/policy.ts'
import type { RuleId as PlanRuleId } from '../../vendor/planbrake/types.ts'
import * as kube from '../../vendor/kubegate/index.ts'
import { asString, mapEntry, mapGet, pathGet, scalar, seqItems, type YMap } from '../../vendor/kubegate/yaml.ts'
import * as rbac from '../../vendor/rbaclint/index.ts'
import { lineOf as rbacLineOf } from '../../vendor/rbaclint/yaml.ts'
import { hasYamlAliases } from '../../vendor/yaml-references.ts'
import { RULES, ruleDocsPath } from '../../vendor/netpolsim/rule-defs.ts'
import { loadCluster } from '../../vendor/netpolsim/cluster.ts'
import { auditCluster } from '../../vendor/netpolsim/rules.ts'
import { effectivePolicyTypes } from '../../vendor/netpolsim/reachability.ts'
import { analyze as analyzeDDL } from '../../vendor/ddlwatch/index.ts'
import { statements as sqlStatements } from '../../vendor/ddlwatch/lexer.ts'
import { rules as ddlRules } from '../../vendor/ddlwatch/rules.ts'
import { lockedActions } from '../actions-lock.ts'
import type { Adapter, AdapterContext, EngineName, Finding, RawFinding } from '../types.ts'
import { auditKyverno, kyvernoRules } from './kyverno.ts'
import { unknownPlanAttributes } from './plan-coverage.ts'
import { rulesFor } from './shared.ts'

function activeAt(active: readonly Finding[]) {
  const keys = new Set(active.map(({ ruleId, line }) => `${ruleId}:${line}`))
  return (id: string, line: number) => keys.has(`${id}:${line}`)
}

// Keep unaffected lines and their exact separators, including inline waivers.
function editLines(content: string) {
  const parts = content.split(/(\r\n|\n|\r)/)
  return {
    at: (line: number) => parts[2 * (line - 1)] ?? '',
    replace(line: number, value: string) { parts[2 * (line - 1)] = value },
    after(line: number, value: string) {
      const index = 2 * (line - 1)
      // A marker on this line may govern the following line as well.
      if (parts[index]?.includes('borea-ignore:')) return
      const eol = parts[index + 1] ?? parts[1] ?? '\n'
      parts[index] += eol + value.replaceAll('\n', eol)
    },
    result: () => parts.join(''),
  }
}

function auditWorkflow({ content, file, options }: AdapterContext) {
  const locked = lockedActions(file, options.actionsLock)
  return gha.audit(content, file, locked && { lockedActions: locked })
}

function scanWorkflow(context: AdapterContext): RawFinding[] {
  return auditWorkflow(context).findings.map(({ rule, line, severity, title, scenario, fix }) => ({
    ruleId: rule, line, severity, title, message: scenario, fix,
  }))
}

function fixWorkflow(context: AdapterContext, active: readonly Finding[]) {
  const { content } = context
  const original = gha.parseWorkflow(content)
  // Rewriting an anchor's source can also affect unrelated aliases.
  if (hasYamlAliases(original)) return
  const hardened = gha.parseWorkflow(auditWorkflow(context).hardened)
  const isActive = activeAt(active)
  const lines = editLines(content)
  for (const [id, job] of entries(get(original, 'jobs'))) {
    const revisedJob = get(hardened, 'jobs', id)
    const steps = items(get(job, 'steps')), revisedSteps = items(get(revisedJob, 'steps'))
    const runsOn = get(job, 'runs-on')
    if (runsOn && !get(job, 'timeout-minutes') && isActive('GA011', job.line)) {
      const row = /^([ ]+)runs-on:\s*.+$/.exec(lines.at(runsOn.line))
      if (row) lines.after(runsOn.line, `${row[1]}timeout-minutes: 15`)
    }
    const jobText = steps.map(s => `${text(get(s, 'run'))}\n${text(get(s, 'uses'))}`).join('\n')
    const laterWritesGit = /\bgit\s+(?:push|commit|tag)\b|create-pull-request|semantic-release|\bgh\s+(?:release|pr)\b/i.test(jobText)
    for (let i = -1; i < steps.length; i++) {
      const step = i < 0 ? job : steps[i]
      const revised = i < 0 ? revisedJob : revisedSteps[i]
      const uses = get(step, 'uses')
      const from = text(uses), to = text(get(revised, 'uses'))
      if (uses && isActive('GA003', uses.line) && /@[\da-f]{40}$/i.test(to) &&
        from.slice(0, from.lastIndexOf('@')) === to.slice(0, -41)) {
        const row = lines.at(uses.line)
        const match = /^(\s*(?:-\s+)?uses:\s*)(['"]?)([^'"\s]+)\2(\s*(?:#.*)?)$/.exec(row)
        if (match && match[3] === from) lines.replace(uses.line, `${match[1]}${match[2]}${to}${match[2]}${match[4]}`)
      }
      // Later steps may depend on Git credentials; skip if any step pushes/commits/tags.
      const persist = get(step, 'with', 'persist-credentials')
      if (i < 0 || laterWritesGit ||
        !uses || !isActive('GA010', persist?.line ?? uses.line) || text(get(revised, 'with', 'persist-credentials')) !== 'false') continue
      if (persist) {
        const row = lines.at(persist.line)
        const match = /^(\s*persist-credentials:\s*)(?:true|'true'|"true")(\s*(?:#.*)?)$/i.exec(row)
        if (match) lines.replace(persist.line, `${match[1]}false${match[2]}`)
      } else {
        const withNode = get(step, 'with')
        if (withNode) {
          const row = /^([ ]*)with:\s*(?:#.*)?$/.exec(lines.at(withNode.line))
          const firstChild = entries(withNode).values().next().value
          const childIndent = firstChild && /^ +/.exec(lines.at(firstChild.line))?.[0]
          if (row && childIndent && childIndent.length > row[1].length) lines.after(withNode.line, `${childIndent}persist-credentials: false`)
        } else {
          const row = /^([ ]*)(- +)?uses:\s+[^\s{]+(?:\s+#.*)?\s*$/.exec(lines.at(uses.line))
          if (row) {
            const indent = row[1] + ' '.repeat(row[2]?.length ?? 0)
            lines.after(uses.line, `${indent}with:\n${indent}  persist-credentials: false`)
          }
        }
      }
    }
  }
  return lines.result()
}

const sgSummaries = new Map(sg.rules.map(([id, , , , summary]) => [id, summary]))

function fixSG({ content, kind }: AdapterContext, active: readonly Finding[]) {
  // CFN's YAML hardener outputs a whole new JSON document. Don't discard source syntax/comments.
  if ((kind !== 'terraform' && kind !== 'cfn-json') || content.includes('borea-ignore:')) return
  const doc = kind === 'terraform' ? sgTerraform(content) : sgCloud(content)
  const isActive = activeAt(active)
  const changes = new Map<Permission, Change>()
  const protectedRules = new Set<string>()
  const key = (p: Permission) => `${p.resource}:${p.line}`
  for (const permission of doc.permissions) evaluateSG(permission, finding => {
    if (finding.id === 'SG011' && isActive(finding.id, finding.line)) changes.set(permission, 'describe')
    // A description must not obscure this rule or another permission's waived finding.
    if (finding.id === 'SG013' || finding.id === 'SG011' && !isActive(finding.id, finding.line)) protectedRules.add(key(permission))
  })
  for (const permission of changes.keys()) if (protectedRules.has(key(permission))) changes.delete(permission)
  if (changes.size) return doc.rewrite(changes)
}

function fixS3({ content, kind }: AdapterContext, active: readonly Finding[]) {
  if (kind !== 's3-policy' || !active.some(f => f.ruleId === 'S3003')) return
  const { policy } = s3.parsePolicy(content)
  // Append the vendor's transport guard only for concrete scope, without overriding an explicit transport choice.
  const allows = policy.Statement.filter(s => s.Effect === 'Allow')
  if (allows.some(s => !s.Resource || Object.values(s.Condition ?? {}).some(fields =>
    Object.keys(fields).some(key => key.toLowerCase() === 'aws:securetransport')))) return
  const resources = new Set(allows.flatMap(s => s3.list(s.Resource)))
  if (!resources.size) return
  const buckets = new Set<string>()
  for (const resource of resources) {
    const bucket = /^arn:aws:s3:::([a-z\d][a-z\d.-]{1,61}[a-z\d])(?:\/[^$?]*)?$/.exec(resource)?.[1]
    if (!bucket) return
    buckets.add(bucket)
  }
  if (buckets.size !== 1) return
  const bucket = buckets.values().next().value!
  const guard = s3.buildHardenedPolicy(policy, { bucket }).Statement.find(s => s.Effect === 'Deny' &&
    s.Principal === '*' && s.Action === 's3:*' && s.Condition?.Bool?.['aws:SecureTransport'] === 'false' &&
    JSON.stringify(s.Resource) === JSON.stringify([`arn:aws:s3:::${bucket}`, `arn:aws:s3:::${bucket}/*`]))
  if (guard && !policy.Statement.some(s => JSON.stringify(s) === JSON.stringify(guard))) {
    return JSON.stringify({ ...policy, Statement: [...policy.Statement, guard] }, null, 2) + '\n'
  }
}

const iamResources = {
  aws_iam_policy: true, aws_iam_role_policy: true, aws_iam_user_policy: true, aws_iam_group_policy: true,
}
const iamFields = {
  sid: 'Sid', effect: 'Effect', actions: 'Action', not_actions: 'NotAction', resources: 'Resource', not_resources: 'NotResource',
} as const
const hclString = /"(?:[^"\\]|\\.)*"/
const literalHcl = new RegExp(`^(?:${hclString.source}|\\[\\s*(?:${hclString.source}(?:\\s*,\\s*${hclString.source})*\\s*,?\\s*)?\\])$`)

function terraformIAMDocument(block: HclBlock) {
  if (Object.keys(block.attrs).some(key => key !== 'version' && key !== 'policy_id') || block.blocks.some(item => item.type !== 'statement')) return
  const Statement: object[] = []
  const lines: number[] = []
  for (const statement of block.blocks) {
    const out: Record<string, unknown> = { Effect: 'Allow' }
    for (const [key, raw] of Object.entries(statement.attrs)) {
      if (!Object.hasOwn(iamFields, key) || !literalHcl.test(raw) || /\$\{|%\{/.test(raw)) return
      out[iamFields[key as keyof typeof iamFields]] = s3.parseHclExpression(raw)
    }
    const conditions: Record<string, Record<string, unknown>> = Object.create(null)
    const principals: Record<string, Record<string, unknown>> = Object.create(null)
    for (const item of statement.blocks) {
      if (item.blocks.length || Object.values(item.attrs).some(raw => !literalHcl.test(raw) || /\$\{|%\{/.test(raw))) return
      if (item.type === 'condition') {
        const test = s3.parseHclExpression(item.attrs.test ?? '')
        const variable = s3.parseHclExpression(item.attrs.variable ?? '')
        const values = s3.parseHclExpression(item.attrs.values ?? '')
        if (typeof test !== 'string' || typeof variable !== 'string' || !Array.isArray(values)) return
        const group = (conditions[test] ??= Object.create(null))
        if (Object.hasOwn(group, variable)) return
        group[variable] = values
      } else if (item.type === 'principals' || item.type === 'not_principals') {
        const type = s3.parseHclExpression(item.attrs.type ?? '')
        const ids = s3.parseHclExpression(item.attrs.identifiers ?? '')
        if (typeof type !== 'string' || !Array.isArray(ids)) return
        const group = (principals[item.type === 'principals' ? 'Principal' : 'NotPrincipal'] ??= Object.create(null))
        if (Object.hasOwn(group, type)) return
        group[type] = ids
      } else return
    }
    if (Object.keys(conditions).length) out.Condition = conditions
    Statement.push(Object.assign(out, principals))
    lines.push(statement.line)
  }
  if (Statement.length) return { input: { Statement }, lines }
}

function* terraformIAMPolicies(content: string) {
  for (const block of s3.parseHclBlocks(content)) {
    if (block.type === 'data' && block.labels[0] === 'aws_iam_policy_document') {
      const document = terraformIAMDocument(block)
      if (document) yield { ...document, line: block.line }
    } else if (block.type === 'resource' && Object.hasOwn(iamResources, block.labels[0])) {
      const raw = block.attrs.policy?.trim()
      if (!raw) continue
      const encode = /^jsonencode\s*\(\s*(\{[\s\S]*\})\s*\)$/.exec(raw)
      const heredoc = /^<<-?([\w-]+)\r?\n([\s\S]*)\r?\n[ \t]*\1$/.exec(raw)
      const input = encode ? s3.parseHclExpression(encode[1]) : heredoc ? heredoc[2] :
        literalHcl.test(raw) && raw.startsWith('"') ? s3.parseHclExpression(raw) : undefined
      if (input !== undefined) yield { input, line: block.line, lines: undefined }
    }
  }
}

function scanIAM({ content, kind }: AdapterContext): RawFinding[] {
  const normalize = (finding: iam.Finding, line = finding.line): RawFinding => ({
    ruleId: finding.id, title: finding.title, line, severity: finding.severity, message: finding.message, fix: finding.fix,
  })
  if (kind !== 'terraform') return iam.audit(content).findings.map(f => normalize(f))
  const findings: RawFinding[] = []
  for (const { input, line, lines } of terraformIAMPolicies(content)) {
    try {
      for (const finding of iam.audit(input).findings) findings.push(normalize(finding, lines?.[finding.statement] ?? line))
    } catch (error) {
      // Dynamic or partial HCL can contain an unevaluable policy alongside literal policies.
      if (!(error instanceof iam.PolicyError)) throw error
    }
  }
  return findings
}

function fixIAM({ content, kind }: AdapterContext, active: readonly Finding[]) {
  if (kind !== 'iam-json') return
  const isActive = activeAt(active)
  const { policy, lines } = iam.parsePolicy(content)
  const wildcard = /^(?:\*+|(?:[\w-]+|\*):\*+)$/
  const normalize = (action: string) => action.toLowerCase().replace(/\*+/g, '*').replace(/^\*:\*$/, '*')
  const denied = new Set(policy.Statement.filter(s => s.Effect === 'Deny' && !s.Principal && !s.NotPrincipal &&
    !Object.keys(s.Condition ?? {}).length && iamList(s.Resource).includes('*')).flatMap(s => iamList(s.Action).map(normalize)))
  const hasGlobalDeny = denied.has('*')
  if (!denied.size) return
  let changed = false
  const Statement = policy.Statement.flatMap((statement, i) => {
    if (statement.Effect !== 'Allow' || !statement.Action || statement.Principal || statement.NotPrincipal ||
      !['IL001', 'IL016'].some(id => isActive(id, lines[i] ?? 1))) return [statement]
    const before = iamList(statement.Action)
    if (!before.some(action => wildcard.test(action))) return [statement]
    const { rewrite } = iam.audit({ Statement: [statement] })
    const after = iamList(rewrite.Statement[0]?.Action)
    const kept = before.filter(action => !(wildcard.test(action) && !after.includes(action) &&
      (hasGlobalDeny || denied.has(normalize(action)))))
    // Every automatically removed action is already unconditionally denied.
    if (kept.length === before.length) return [statement]
    changed = true
    return kept.length ? [{ ...statement, Action: kept.length === 1 ? kept[0] : kept }] : []
  })
  if (changed) return JSON.stringify({ ...policy, Statement }, null, 2) + '\n'
}

// PlanBrake defines these rules in evaluatePolicy, not a separate metadata export.
const planDefinitions = {
  'protected-resource': ['critical', 'Protected resource changes', 'A protected resource is set to be deleted or replaced.', 'Change the Terraform configuration or obtain approval for the destructive operation.'],
  'stateful-delete-before-create': ['critical', 'Stateful delete-before-create replacement', 'A stateful resource will be destroyed before its replacement is created.', 'Remove the destructive replacement or plan a backed-up stateful migration.'],
  'stateful-delete': ['critical', 'Stateful resource deletion', 'A stateful resource is scheduled for deletion.', 'Verify backups and dependent services before approving deletion.'],
  'max-destroy-budget': ['high', 'Global destroy budget exceeded', 'The plan exceeds the global limit on deletions.', 'Review the deletes and regenerate a plan within the approved budget.'],
  'max-replace-budget': ['high', 'Global replace budget exceeded', 'The plan exceeds the global limit on replacements.', 'Review the replacements and regenerate a plan within the approved budget.'],
  'module-max-destroy-budget': ['high', 'Module destroy budget exceeded', 'The plan exceeds a module limit on deletions.', 'Review this module’s deletes and regenerate a plan within the approved budget.'],
  'module-max-replace-budget': ['high', 'Module replace budget exceeded', 'The plan exceeds a module limit on replacements.', 'Review this module’s replacements and regenerate a plan within the approved budget.'],
  'unrecognized-action': ['medium', 'Unrecognized Terraform action', 'The plan contains an unrecognized resource action sequence.', 'Check the Terraform plan format and review the action before applying.'],
  'resource-drift': ['low', 'Resource drift', 'The plan includes drift from the previous state.', 'Reconcile drift with the intended configuration before applying.'],
  PB_UNKNOWN_ATTR: ['medium', 'Unknown Terraform security attributes', 'Plan coverage is incomplete because security-critical attributes in after_unknown cannot be verified until apply.', 'Resolve the dependencies and regenerate the plan, or verify the effective security settings before approving deployment.'],
} satisfies Record<PlanRuleId | 'PB_UNKNOWN_ATTR', readonly [string, string, string, string]>

function planLocations(content: string) {
  const changes = new Map<string, number>(), drift = new Map<string, number>()
  let nesting = 0, line = 1, section: typeof changes | undefined, addressNext = false
  for (const [token] of content.matchAll(/"(?:[^"\\]|\\.)*"(?:\s*:)?|[{}\[\]\n]/g)) {
    switch (token) {
      case '\n': line++; break
      case '{': case '[': nesting++; break
      case '}': case ']': nesting--; if (nesting === 1) section = undefined; break
      default: {
        const key = token.endsWith(':')
        if (nesting === 1 && key) section = token.startsWith('"resource_changes"') ? changes : token.startsWith('"resource_drift"') ? drift : undefined
        if (nesting === 3 && section && addressNext && !key) {
          const address: string = JSON.parse(token)
          if (!section.has(address)) section.set(address, line)
        }
        addressNext = nesting === 3 && key && token.startsWith('"address"')
        for (let n = token.indexOf('\n'); n >= 0; n = token.indexOf('\n', n + 1)) line++
      }
    }
  }
  return { changes, drift }
}

function scanPlan({ content, now }: AdapterContext): RawFinding[] {
  const input = JSON.parse(content.replace(/^\uFEFF/, ''))
  const plan = normalizePlan(input)
  // No external PlanBrake policy/digest waivers are configured by this adapter.
  const { findings } = evaluatePolicy(plan, '', undefined, { now: now?.getTime() })
  let locations = findings.some(f => f.address) ? planLocations(content) : undefined
  const result: RawFinding[] = findings.map(f => ({
    ruleId: f.rule, severity: f.severity,
    line: f.address ? (f.rule === 'resource-drift' ? locations?.drift : locations?.changes)?.get(f.address) : 1,
    // Resource addresses can contain user-controlled for_each indices. Report structural risk, not these values.
    message: f.rule === 'max-destroy-budget' || f.rule === 'max-replace-budget' ? f.message : planDefinitions[f.rule][2],
  }))
  // normalizePlan validates and sorts the resources but deliberately drops all masks.
  for (const { address, change } of input.resource_changes) {
    const message = unknownPlanAttributes(change)
    if (!message) continue
    locations ??= planLocations(content)
    result.push({ ruleId: 'PB_UNKNOWN_ATTR', line: locations.changes.get(address), message })
  }
  return result
}

// The upstream Dockerfile checks use IDs assigned to Kyverno in the CLI.
function kubeRuleId(id: kube.RuleId) {
  return id === 'KG013' ? 'KG017' : id === 'KG014' ? 'KG018' : id
}

function scanKube({ file, content, kind }: AdapterContext): RawFinding[] {
  const result: RawFinding[] = []
  function* workloads() {
    for (const doc of manifestObjects(kube.parseYamlDocuments(content, file))) {
      if (!auditKyverno(doc, result) && kind === 'kube') yield doc
    }
  }
  const findings = kind === 'dockerfile' ? kube.auditDockerfile(content, file) :
    kube.auditKubernetes(content.includes('kyverno.io/') ? workloads() : content, file)
  for (const f of findings) result.push({
    ruleId: kubeRuleId(f.rule), line: f.line, severity: f.severity, title: f.title, fix: f.remediation,
    message: ['KG008', 'KG013', 'KG014'].includes(f.rule) ? kube.rules[f.rule].summary : f.message,
  })
  return result
}

function podSpec(doc: YMap) {
  switch (asString(mapGet(doc, 'kind'))) {
    case 'Pod': return mapGet(doc, 'spec')
    case 'Deployment': case 'StatefulSet': case 'DaemonSet': case 'ReplicaSet': case 'ReplicationController': case 'Job':
      return pathGet(doc, 'spec', 'template', 'spec')
    case 'CronJob': return pathGet(doc, 'spec', 'jobTemplate', 'spec', 'template', 'spec')
  }
}

function fixDockerfile(content: string, active: readonly Finding[]) {
  if (!active.some(f => f.ruleId === 'KG012') || content.includes('borea-ignore:')) return
  const rawLines = content.split(/\r?\n/)
  if (rawLines.some(line => /^\s*USER\s+/i.test(line))) return
  let lastFrom = ''
  let lastFromIdx = -1
  let insertBeforeIdx = -1
  for (let i = 0; i < rawLines.length; i++) {
    const fromMatch = /^\s*FROM\s+(?:--\S+\s+)*([^\s]+)/i.exec(rawLines[i])
    if (fromMatch) {
      lastFrom = fromMatch[1].toLowerCase()
      lastFromIdx = i
      insertBeforeIdx = -1
    } else if (lastFromIdx >= 0 && insertBeforeIdx < 0 && /^\s*(?:CMD|ENTRYPOINT)\b/i.test(rawLines[i])) {
      insertBeforeIdx = i
    }
  }
  if (!lastFrom) return
  const baseImage = lastFrom.split('/').at(-1)!.split(':')[0].split('@')[0]
  const user = baseImage === 'node' ? 'node'
    : /^(?:alpine|python|debian|ubuntu|golang|rust|nginx|ruby|php|openjdk|eclipse-temurin)$/.test(baseImage) ? 'nobody'
    : /(?:distroless|scratch)/.test(lastFrom) ? '65534:65534' : undefined
  if (!user) return
  const eol = content.includes('\r\n') ? '\r\n' : '\n'
  const out = [...rawLines]
  if (insertBeforeIdx >= 0) out.splice(insertBeforeIdx, 0, `USER ${user}`)
  else {
    while (out.length && out.at(-1) === '') out.pop()
    out.push(`USER ${user}`, '')
  }
  return out.join(eol)
}

function fixKube({ content, kind, file }: AdapterContext, active: readonly Finding[]) {
  if (kind === 'dockerfile') return fixDockerfile(content, active)
  if (!active.some(f => f.ruleId === 'KG001' || f.ruleId === 'KG003')) return
  const parsed = kube.parseYamlDocuments(content, file)
  if (parsed.some(hasYamlAliases)) return
  const docs = [...manifestObjects(parsed)]
  const policies = new Map<string, string | undefined>()
  for (const doc of docs) {
    if (asString(mapGet(doc, 'kind')) !== 'Namespace' || asString(mapGet(doc, 'apiVersion')) !== 'v1') continue
    const name = asString(pathGet(doc, 'metadata', 'name'))
    const policy = asString(pathGet(doc, 'metadata', 'labels', 'pod-security.kubernetes.io/enforce'))
    if (name) policies.set(name, policies.has(name) ? undefined : policy)
  }
  if (!policies.size) return
  const eligible = new Set<number>()
  for (const doc of docs) {
    const policy = policies.get(asString(pathGet(doc, 'metadata', 'namespace')) ?? 'default')
    if (policy !== 'baseline' && policy !== 'restricted') continue
    const spec = podSpec(doc)
    for (const group of ['containers', 'initContainers', 'ephemeralContainers']) for (const container of seqItems(mapGet(spec, group))) {
      const security = mapGet(container, 'securityContext')
      const privileged = mapEntry(security, 'privileged')
      const escalation = mapEntry(security, 'allowPrivilegeEscalation')
      if (privileged) eligible.add(privileged.line)
      if (escalation && policy === 'restricted') eligible.add(escalation.line)
    }
  }
  const isActive = activeAt(active)
  const lines = editLines(content)
  for (const { rule, line, patch } of kube.auditKubernetes(content, file)) {
    // Enforce only settings required by the declared admission profile.
    if ((rule !== 'KG001' && rule !== 'KG003') || !eligible.has(line) || !isActive(rule, line)) continue
    const key = rule === 'KG001' ? 'privileged' : 'allowPrivilegeEscalation'
    const row = /^( +)(privileged|allowPrivilegeEscalation):\s*(?:true|'true'|"true")(\s*(?:#.*)?)$/i.exec(lines.at(line))
    const setting = patch.split('\n').at(-1)?.trim()
    if (row?.[2] === key && setting === `${key}: false`) lines.replace(line, row[1] + setting + row[3])
  }
  return lines.result()
}

function* manifestObjects(docs: readonly kube.YNode[]): Generator<YMap> {
  function* expand(doc: kube.YNode): Generator<YMap> {
    if (doc.kind !== 'map') return
    const kind = asString(mapGet(doc, 'kind')) ?? ''
    if (/List$/.test(kind)) {
      for (const item of seqItems(mapGet(doc, 'items'))) yield* expand(item)
    } else yield doc
  }
  for (const doc of docs) yield* expand(doc)
}

function fixRBAC({ content, file }: AdapterContext, active: readonly Finding[]) {
  if (!active.some(f => f.ruleId === 'RB013')) return
  const { patch } = rbac.audit(content)
  const setting = /^automountServiceAccountToken: false$/m.exec(patch)?.[0]
  if (!setting) return
  const isActive = activeAt(active)
  const parsed = kube.parseYamlDocuments(content, file)
  if (parsed.some(hasYamlAliases)) return
  const docs = [...manifestObjects(parsed)]
  const usesToken = new Map<string, boolean>()
  for (const doc of docs) {
    const spec = podSpec(doc)
    if (!spec) continue
    const name = asString(mapGet(spec, 'serviceAccountName')) ?? asString(mapGet(spec, 'serviceAccount')) ?? 'default'
    const namespace = asString(pathGet(doc, 'metadata', 'namespace')) ?? 'default'
    const key = `${namespace}/${name}`
    usesToken.set(key, usesToken.get(key) === true || scalar(mapGet(spec, 'automountServiceAccountToken')) !== false)
  }
  const accountLines = new Map(rbac.parse(content).filter(o => o.kind === 'ServiceAccount' && o.automountServiceAccountToken == null)
    .map(o => [rbacLineOf(o), `${o.metadata.namespace ?? 'default'}/${o.metadata.name}`]))
  const lines = editLines(content)
  for (const doc of docs) {
    const account = accountLines.get(doc.line)
    if (!account || usesToken.get(account) !== false || !isActive('RB013', doc.line) || mapEntry(doc, 'automountServiceAccountToken')) continue
    const kind = mapEntry(doc, 'kind')
    if (!kind || asString(kind.value) !== 'ServiceAccount' || asString(mapGet(doc, 'apiVersion')) !== 'v1') continue
    const row = /^( *)kind:\s+(?:ServiceAccount|"ServiceAccount"|'ServiceAccount')\s*(?:#.*)?$/.exec(lines.at(kind.line))
    if (row) lines.after(kind.line, row[1] + setting)
  }
  return lines.result()
}

type NetworkPolicyLocation = { line: number; specLine: number; firstFieldLine?: number }
function networkPolicyLocations(content: string, file: string) {
  const locations = new Map<string, NetworkPolicyLocation | undefined>()
  for (const doc of manifestObjects(kube.parseYamlDocuments(content, file))) {
    if (asString(mapGet(doc, 'kind')) !== 'NetworkPolicy') continue
    const metadata = mapGet(doc, 'metadata'), spec = mapEntry(doc, 'spec')
    const name = asString(mapGet(metadata, 'name'))
    if (!name || spec?.value.kind !== 'map') continue
    const key = `${asString(mapGet(metadata, 'namespace')) ?? 'default'}/${name}`
    locations.set(key, locations.has(key) ? undefined : {
      line: doc.line, specLine: spec.line, firstFieldLine: spec.value.entries[0]?.line,
    })
  }
  return locations
}

function scanNetPol({ content, file }: AdapterContext) {
  const findings = auditCluster(loadCluster(content))
  if (!findings.length) return []
  // Location extraction is best effort; keep successful findings from the native manifest parser.
  let locations: ReadonlyMap<string, NetworkPolicyLocation | undefined> | undefined
  try { locations = networkPolicyLocations(content, file) } catch { /* different YAML subsets */ }
  return findings.map(({ ruleId, severity, title, policy, message, remediation }) => ({
    ruleId, severity, title, line: policy ? locations?.get(policy)?.line : undefined, message, fix: remediation,
  }))
}

function fixNetPol({ content, file }: AdapterContext, active: readonly Finding[]) {
  // Explicitly encode the engine's inferred policyTypes. Generated default-deny policies
  // and peer allowlists require topology/traffic review and are not an in-place fix.
  if (!active.some(f => f.ruleId === 'NP010')) return
  const isActive = activeAt(active)
  const cluster = loadCluster(content)
  const locations = networkPolicyLocations(content, file)
  const lines = editLines(content)
  for (const policy of cluster.policies) {
    if (policy.spec.policyTypes?.length) continue
    const key = `${policy.metadata.namespace ?? 'default'}/${policy.metadata.name}`
    const location = locations.get(key)
    if (!location?.firstFieldLine || !isActive('NP010', location.line)) continue
    const spec = /^( *)spec:\s*(?:#.*)?$/.exec(lines.at(location.specLine))
    const first = /^( +)\S/.exec(lines.at(location.firstFieldLine))
    if (spec && first && first[1].length > spec[1].length && policy.spec.policyTypes === undefined) {
      lines.after(location.specLine, `${first[1]}policyTypes: [${effectivePolicyTypes(policy).join(', ')}]`)
    }
  }
  return lines.result()
}

function fixDDL({ content, file, now }: AdapterContext, active: readonly Finding[]) {
  if (!active.some(f => f.ruleId === 'DW009')) return
  // A positive SET LOCAL outside a transaction does nothing. Honor the value already
  // chosen by the author only when a subsequent RESET explicitly bounds its lifetime.
  const [set, operation, reset, extra] = sqlStatements(content)
  if (!set || !operation || !reset || extra || set.length !== 5 || reset.length !== 2 ||
    set[0].word !== 'SET' || set[1].word !== 'LOCAL' || set[2].word !== 'LOCK_TIMEOUT' ||
    (set[3].raw !== '=' && set[3].word !== 'TO') || !/^'?\d+(?:\.\d+)?\s*(?:us|ms|s|min|h|d)?'?$/i.test(set[4].raw) ||
    parseFloat(set[4].raw.replace(/^'/, '')) <= 0 || reset[0].word !== 'RESET' || reset[1].word !== 'LOCK_TIMEOUT') return
  const { findings } = analyzeDDL(content, { file, now: now?.getTime() })
  const isActive = activeAt(active)
  const waits = findings.filter(f => f.id === 'DW009')
  if (waits.length && waits.every(f => isActive(f.id, f.line))) {
    return `${content.slice(0, set[1].start)}SESSION${content.slice(set[1].end)}`
  }
}

export const infraAdapters = {
  GHALint: {
    rules: rulesFor('GHALint', Object.entries(gha.rules).map(([id, [severity, title, summary, fix]]) => ({
      id, severity, title, summary,
      fix: id === 'GA003' ? `${fix} GitHub Actions lockfiles do not lock reusable workflows.` : fix,
    }))),
    scan: scanWorkflow,
    fix: fixWorkflow,
    fixRules: ['GA003', 'GA010', 'GA011'],
  },
  SGBrake: {
    rules: rulesFor('SGBrake', sg.rules.map(rule => {
      const [id, , title, severity, summary, fix] = rule
      return { id, title, severity, summary, fix, url: `https://sgbrake.borean.dev${sg.rulePath(rule)}` }
    })),
    scan: ({ content }) => sg.audit(content).findings.map(f => ({
      ruleId: f.id, line: f.line, severity: f.severity, title: f.title,
      message: sgSummaries.get(f.id), fix: f.remediation,
    })),
    fix: fixSG,
    fixRules: ['SG011'],
  },
  S3Guard: {
    rules: rulesFor('S3Guard', s3.ruleList.map(({ id, title, severity, summary, fix, path }) => ({
      id, title, severity, summary, fix, url: `https://s3guard.borean.dev${path}`,
    }))),
    scan: ({ content, file }) => s3.audit(content, { filename: file }).findings.map(f => ({
      ruleId: f.rule, line: f.line, severity: f.severity, title: f.title,
      message: s3.rules[f.rule].summary, fix: f.fix,
    })),
    fix: fixS3,
    fixRules: ['S3003'],
  },
  IAMLeast: {
    rules: rulesFor('IAMLeast', iam.rules.map(({ id, title, severity, risk, fix, path }) => ({
      id, title, severity, summary: risk, fix, url: `https://iamleast.borean.dev${path}`,
    }))),
    scan: scanIAM,
    fix: fixIAM,
    fixRules: ['IL001', 'IL016'],
  },
  PlanBrake: {
    rules: rulesFor('PlanBrake', Object.entries(planDefinitions).map(([id, [severity, title, summary, fix]]) => ({ id, severity, title, summary, fix }))),
    scan: scanPlan,
  },
  KubeGate: {
    rules: rulesFor('KubeGate', [
      ...Object.values(kube.rules).map(({ id, title, severity, summary, remediation }) => ({
        id: kubeRuleId(id), title, severity, summary, fix: remediation, url: `https://kubegate.borean.dev${kube.rulePath(id)}`,
      })),
      ...kyvernoRules,
    ]),
    scan: scanKube,
    fix: fixKube,
    fixRules: ['KG001', 'KG003', 'KG012'],
  },
  RBACLint: {
    rules: rulesFor('RBACLint', rbac.rules.map(({ id, title, severity, fix, path, slug }) => ({
      id, title, severity, summary: path, fix, url: `https://rbaclint.borean.dev/rules/${slug}`,
    }))),
    scan: ({ content }) => rbac.audit(content).findings.map(f => ({
      ruleId: f.id, line: f.line, title: f.title, severity: f.severity, message: `${f.resource}: ${f.evidence}`, fix: f.fix,
    })),
    fix: fixRBAC,
    fixRules: ['RB013'],
  },
  NetPolSim: {
    rules: rulesFor('NetPolSim', RULES.map(({ id, title, severity, summary, remediation }) => ({
      id, title, severity, summary, fix: remediation, url: `https://netpolsim.borean.dev${ruleDocsPath(id)}`,
    }))),
    scan: scanNetPol,
    fix: fixNetPol,
    fixRules: ['NP010'],
  },
  DDLWatch: {
    rules: rulesFor('DDLWatch', Object.entries(ddlRules).map(([id, { title, severity, why }]) => ({
      id, title, severity, summary: why, fix: why,
    }))),
    scan: ({ content, file, now }) => analyzeDDL(content, { file, now: now?.getTime() }).findings.map(f => ({
      ruleId: f.id, line: f.line, severity: f.severity, title: f.title, message: f.message,
      ...(f.rewrite && { fix: ['DW009', 'DW019'].includes(f.id) ? f.rewrite : `${f.message} Review the engine’s phased rewrite before applying.` }),
    })),
    fix: fixDDL,
    fixRules: ['DW009'],
  },
} satisfies Partial<Record<EngineName, Adapter>>
