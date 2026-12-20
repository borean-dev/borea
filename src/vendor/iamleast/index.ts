import { list, parsePolicy, PolicyError, record, type Policy, type Statement } from './parser.ts'
import { levels, rules, type Level, type Severity } from './rules.ts'
export { PolicyError, parsePolicy, levels, rules }
export type { Level, Severity, Policy }
export type Finding = {
  id: string; severity: Severity; title: string; message: string; fix: string
  statement: number; line: number; relatedStatement?: number
}
export type Options = { accountId?: unknown; scope?: unknown }
export type Report = { findings: Finding[]; rewrite: Policy; notes: string[] }

// Greedy glob matching with a single backtrack point. Never turn policy input into a regex.
function matches(pattern: string, operation: string) {
  const p = pattern.toLowerCase(), a = operation.toLowerCase()
  let i = 0, j = 0, star = -1, start = 0
  while (j < a.length) {
    if (p[i] === '?' || p[i] === a[j]) { i++; j++ }
    else if (p[i] === '*') { star = i++; start = j }
    else if (star >= 0) { i = star + 1; j = ++start }
    else return false
  }
  while (p[i] === '*') i++
  return i === p.length
}

const operations: [number, string[], boolean?][] = [
  [3, ['iam:CreatePolicyVersion', 'iam:SetDefaultPolicyVersion']],
  [4, ['iam:AttachUserPolicy', 'iam:AttachRolePolicy', 'iam:PutRolePolicy', 'iam:PutUserPolicy', 'iam:AttachGroupPolicy', 'iam:PutGroupPolicy', 'iam:AddUserToGroup']],
  [5, ['iam:CreateAccessKey', 'iam:UpdateLoginProfile', 'iam:CreateLoginProfile']],
  [6, ['sts:AssumeRole'], true], [9, ['s3:GetObject'], true], [10, ['kms:Decrypt'], true],
  [11, ['secretsmanager:GetSecretValue'], true], [13, ['ssm:SendCommand', 'ssm:StartSession'], true],
  [14, ['ec2:ModifyInstanceAttribute', 'iam:UpdateAssumeRolePolicy', 'lambda:UpdateFunctionCode', 'lambda:AddPermission']], [15, ['cloudtrail:StopLogging', 'cloudtrail:DeleteTrail']]
]
function isBroadResource(resource: string): boolean {
  const r = resource.trim()
  if (r === '*') return true
  if (!r.startsWith('arn:')) return false
  const parts = r.split(':')
  if (parts.length < 6) return false
  const account = parts[4]
  const res = parts.slice(5).join(':')
  if (res === '*' || res === '*/*' || /^(?:role|key|instance|bucket)\/\*$/i.test(res) || /^secret:\*$/i.test(res)) {
    return account === '' || account === '*' || parts[2] === 's3'
  }
  return false
}
function hasCallerConstraint(s: Statement): boolean {
  const keys = /^(?:aws:principalorgid|aws:principalaccount|aws:principalarn|aws:principalorgpaths|aws:sourceaccount|aws:sourcearn|aws:sourcevpc|aws:sourcevpce|aws:userid|aws:username|sts:externalid|s3:x-amz-acl|aws:principaltag\/.+|.*:aud|.*:sub)$/i
  for (const [op, fields] of Object.entries(s.Condition ?? {})) {
    for (const [k, v] of Object.entries(fields)) {
      if (keys.test(k)) return true
      if (k.toLowerCase() === 'aws:sourceip' && /IpAddress/i.test(op)) {
        const vals = list(v).map(String)
        if (vals.length && !vals.some(ip => ip === '0.0.0.0/0' || ip === '::/0')) return true
      }
    }
  }
  return false
}
const compute = ['lambda:CreateFunction', 'ec2:RunInstances', 'ecs:RegisterTaskDefinition', 'ecs:RunTask',
  'glue:CreateDevEndpoint', 'cloudformation:CreateStack', 'sagemaker:CreateNotebookInstance',
  'datapipeline:PutPipelineDefinition', 'codebuild:CreateProject']
const scopeTypes: Record<string, RegExp> = {
  'lambda:CreateFunction': /^lambda:[\w-]+:\d{12}:function:[\w-]+$/,
  's3:GetObject': /^s3:::[a-z0-9.-]+\/.+$/,
  'kms:Decrypt': /^kms:[\w-]+:\d{12}:key\/[\w-]+$/,
  'sts:AssumeRole': /^iam::\d{12}:role\/[\w+=,.@/-]+$/,
  'secretsmanager:GetSecretValue': /^secretsmanager:[\w-]+:\d{12}:secret:[\w+=,.@/-]+$/
}
function scopes(value: unknown): [string, string][] {
  if (value === undefined) return []
  if (!record(value)) throw new PolicyError('Scope must map action names to ARNs')
  const entries = Object.entries(value).sort(([a], [b]) => a < b ? -1 : 1)
  for (const [action, arn] of entries) {
    if (typeof arn !== 'string') throw new PolicyError('Expected a resource ARN')
    const service = /^arn:aws(?:-[a-z-]+)?:(.+)$/.exec(arn)?.[1]
    if (!Object.hasOwn(scopeTypes, action) || !service || /[?*$\s]/.test(arn) || !scopeTypes[action].test(service)) {
      throw new PolicyError(`Use concrete resource ARNs for: ${Object.keys(scopeTypes).join(', ')}`)
    }
  }
  return entries as [string, string][]
}

function required(s: Statement, name: string) {
  for (const [op, fields] of Object.entries(s.Condition ?? {})) {
    if (!/^(StringEquals|StringLike)$/i.test(op)) continue
    for (const [key, value] of Object.entries(fields)) {
      if (key.toLowerCase() !== name.toLowerCase()) continue
      const values = list(value)
      if (values.every(x => typeof x === 'string' && !/[?*$]/.test(x))) return values as string[]
    }
  }
}

export function audit(input: unknown, options: Options = {}): Report {
  const { policy, lines } = parsePolicy(input)
  if (options.accountId !== undefined && (typeof options.accountId !== 'string' || !/^\d{12}$/.test(options.accountId))) throw new PolicyError('Expected a 12-digit account ID')
  const approved = scopes(options.scope)
  const findings: Finding[] = [], notes: string[] = []
  const blocked = new Map<number, Set<string>>()
  const passes: number[] = [], creators = new Map<string, number>()
  const statements = policy.Statement
  const denies = statements.filter(s => s.Effect === 'Deny' && !s.Principal && !s.NotPrincipal && !Object.keys(s.Condition ?? {}).length && list(s.Resource).includes('*')).flatMap(s => list(s.Action))
  const denied = new Map<string, boolean>()
  function permitted(a: string) {
    if (!denies.length) return true
    if (!denied.has(a)) denied.set(a, denies.some(d => matches(d, a)))
    return !denied.get(a)
  }
  function flag(n: number, i: number, detail: string, actions?: string[], relatedStatement?: number) {
    const { id, severity, title, risk, fix } = rules[n - 1]
    findings.push({ id, severity, title, message: `${detail} ${risk}`, fix, statement: i, line: lines[i] ?? 1, relatedStatement })
    const remove = blocked.get(i) ?? new Set<string>()
    for (const a of actions ?? []) remove.add(a)
    blocked.set(i, remove)
  }
  for (const [i, s] of statements.entries()) {
    if (s.Effect !== 'Allow') continue
    const actions = list(s.Action), any = list(s.Resource).some(isBroadResource)
    const principals = typeof s.Principal === 'string' ? [s.Principal] : Object.values(s.Principal ?? {}).flat()
    if ((principals.includes('*') || s.NotPrincipal) && !hasCallerConstraint(s)) flag(7, i, 'Allow has no caller-constraining principal condition.')
    if (actions.some(a => matches(a, 'sts:AssumeRole')) && !required(s, 'sts:ExternalId')) {
      const external = principals.some(p => {
        const account = /^(?:arn:[^:]+:(?:iam|sts)::)?(\d{12})(?::|$)/.exec(p)?.[1]
        return account && account !== options.accountId
      })
      if (external) flag(8, i, 'Account principal can assume this role without a required external ID.')
    }
    if (s.NotAction || s.NotResource) flag(12, i, `Allow uses ${s.NotAction ? 'NotAction' : 'NotResource'}.`)
    const admin: string[] = [], specific: string[] = []
    for (const action of actions) {
      if (/^(?:\*+|\*:\*+)$/.test(action)) admin.push(action)
      else specific.push(action)
    }
    if (admin.length) flag(1, i, 'Action matches every AWS operation.', admin)
    for (const [n, ops, globalOnly] of operations) {
      if (globalOnly && !any) continue
      const hits = ops.filter(op => permitted(op) && specific.some(a => matches(a, op)))
      if (hits.length) flag(n, i, `${hits.join(', ')}${globalOnly ? ' on Resource "*"' : ''}.`, specific.filter(a => hits.some(op => matches(a, op))))
    }
    const wildcards = specific.filter(a => /:\*+$/.test(a))
    if (any && wildcards.length) flag(16, i, `${wildcards.join(', ')} on Resource "*".`, wildcards)
    if (permitted('iam:PassRole') && specific.some(a => matches(a, 'iam:PassRole'))) passes.push(i)
    for (const op of compute) if (!creators.has(op) && permitted(op) && specific.some(a => matches(a, op))) creators.set(op, i)
  }
  for (const i of passes) {
    const services = required(statements[i], 'iam:PassedToService')
    for (const [op, j] of creators) {
      const service = op.startsWith('ecs:') ? 'ecs-tasks' : op.split(':')[0]
      if (services && !services.includes(`${service}.amazonaws.com`)) continue
      flag(2, i, `iam:PassRole [${i}] + ${op} [${j}] → workload execution as the passed role → access under that role’s permissions. Requires compatible trust, ability to run the workload and a more privileged role.`, list(statements[i].Action).filter(a => matches(a, 'iam:PassRole')), j)
      if (list(statements[j].Resource).includes('*')) {
        const remove = blocked.get(j) ?? new Set<string>()
        for (const a of list(statements[j].Action)) if (matches(a, op)) remove.add(a)
        blocked.set(j, remove)
      }
    }
  }
  findings.sort((a, b) => levels.indexOf(a.severity) - levels.indexOf(b.severity) || a.id.localeCompare(b.id) || a.statement - b.statement)
  const rewrite: Policy = { ...policy, Statement: [] }
  const seenScoped = new Set<string>()
  for (const [i, s] of statements.entries()) {
    const remove = blocked.get(i)
    if (!remove) { rewrite.Statement.push(s); continue }
    if (s.Principal || s.NotPrincipal || s.NotResource || s.NotAction) {
      notes.push(`[${i}] Removed grant; supply reviewed principals, conditions and positive permissions.`)
      continue
    }
    const keep = list(s.Action).filter(a => !remove.has(a))
    if (keep.length) rewrite.Statement.push({ ...s, Action: keep.length === 1 ? keep[0] : keep })
    notes.push(`[${i}] Removed ${[...remove].join(', ')}. Only approved scoped replacements are included.`)
    if (!list(s.Resource).some(isBroadResource)) continue
    for (const [Action, Resource] of approved) {
      if (![...remove].some(a => matches(a, Action)) || !permitted(Action)) continue
      const scoped: Statement = { Effect: 'Allow', Action, Resource }
      if (s.Condition) scoped.Condition = s.Condition
      else if (Action === 's3:GetObject') scoped.Condition = { Bool: { 'aws:SecureTransport': 'true' } }
      const sig = JSON.stringify(scoped)
      if (!seenScoped.has(sig)) { seenScoped.add(sig); rewrite.Statement.push(scoped) }
    }
  }
  if (!rewrite.Statement.length) notes.push('No approved grants remain. Remove the policy rather than deploying an empty Statement array.')
  return { findings, rewrite, notes }
}

export function fails(findings: Finding[], threshold: Level) {
  return findings.some(f => levels.indexOf(f.severity) <= levels.indexOf(threshold))
}
