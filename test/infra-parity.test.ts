import { expect, test } from 'bun:test'
import { explainRule, formatReport, listRules, reportFormats, scanContent } from '../src/core/index.ts'

function kube(source: string, file = 'admission.yaml') {
  const result = scanContent(file, source, { only: ['KubeGate'] })
  expect(result.parseError).toBeUndefined()
  expect(result.checkedEngines).toContain('KubeGate')
  return result.findings
}

const scoped = `  failurePolicy: Fail
  matchConstraints:
    resourceRules:
      - apiGroups: [""]
        apiVersions: [v1]
        resources: [pods]
        operations: [CREATE, UPDATE]
`
const policy = (spec: string, kind = 'ValidatingPolicy', version = 'v1') => `apiVersion: policies.kyverno.io/${version}
kind: ${kind}
metadata: {name: admission-check}
spec:
${spec}`

test('KG013 reports both legacy policy kinds at the API declaration with a CEL migration path', () => {
  const findings = kube(`apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata: {name: require-owner}
---
kind: Policy
apiVersion: 'kyverno.io/v1'
metadata: {name: require-owner, namespace: finance}
`)
  expect(findings.map(f => [f.ruleId, f.line, f.severity])).toEqual([['KG013', 1, 'high'], ['KG013', 6, 'high']])
  for (const f of findings) {
    expect(f.message).toContain('1.20')
    for (const term of ['CEL', 'ValidatingPolicy', 'MutatingPolicy', 'GeneratingPolicy', 'policies.kyverno.io/v1']) expect(f.fix).toContain(term)
  }
})

test('Kyverno checks require the correct API/kind pair, not a substring, annotation or another policy group', () => {
  expect(kube(`apiVersion: kyverno.io/v1beta1
kind: ClusterPolicy
---
apiVersion: policy.example.org/v1
kind: Policy
---
apiVersion: kyverno.io/v1
kind: ValidatingPolicy
---
apiVersion: policies.kyverno.io/v1
kind: ClusterPolicy
---
apiVersion: v1
kind: ConfigMap
data:
  example: |
    apiVersion: kyverno.io/v1
    kind: Policy
`)).toEqual([])
})

test('KG014 requires a failure policy on both CEL versions across validate, mutate and generate', () => {
  for (const kind of ['ValidatingPolicy', 'MutatingPolicy', 'GeneratingPolicy']) {
    for (const version of ['v1alpha1', 'v1']) {
      expect(kube(policy(scoped, kind, version))).toEqual([])
      const missing = kube(policy(scoped.replace('  failurePolicy: Fail\n', ''), kind, version))
      expect(missing).toMatchObject([{ ruleId: 'KG014', severity: 'medium' }])
      expect(missing[0].message).toContain('failurePolicy')
    }
  }
})

test('KG014 detects unconstrained and wildcard selectors including a broad second resource rule', () => {
  for (const constraints of ['', '{}', '{resourceRules: []}', '{resourceRules: [{operations: [CREATE]}]}',
    '{resourceRules: [{resources: [pods]}, {resources: ["*/*"]}]}',
    '{resourceRules: [{resources: [pods], operations: ["*"]}]}']) {
    const findings = kube(policy(`  failurePolicy: Fail\n  matchConstraints: ${constraints}\n`))
    expect(findings.map(f => f.ruleId)).toEqual(['KG014'])
    expect(findings[0].message).toContain('matchConstraints')
  }
  const gaps = kube(policy('  validations: []\n'))
  expect(gaps.map(f => f.ruleId)).toEqual(['KG014'])
  expect(gaps[0].message).toContain('failurePolicy')
  expect(gaps[0].message).toContain('matchConstraints')
})

test('KG014 distinguishes audit-only privilege controls from ordinary logging and enforced checks', () => {
  const source = policy(scoped + `  validationFailureAction: Audit
  validations:
    - expression: >-
        object.spec.containers.all(c,
          !c.securityContext.allowPrivilegeEscalation)
`)
  const [gap] = kube(source)
  expect(gap).toMatchObject({ ruleId: 'KG014', severity: 'medium' })
  expect(gap.message).toContain('Audit')
  expect(kube(source.replace('Audit', 'Enforce'))).toEqual([])
  expect(kube(source.replace('validationFailureAction: Audit', 'validationActions: [Audit, Deny]'))).toEqual([])
  expect(kube(source.replace('!c.securityContext.allowPrivilegeEscalation', "c.name != 'test'") + '  # privileged\n')).toEqual([])
  expect(kube(policy(scoped + '  validationFailureAction: Audit\n').replace('admission-check', 'block-host-network'))[0].ruleId).toBe('KG014')
})

test('List and mixed YAML preserve workload findings without treating cluster policies as namespaced', () => {
  const findings = kube(`apiVersion: v1
kind: List
items:
  - kind: ClusterPolicy
    apiVersion: kyverno.io/v1
  - kind: Pod
    apiVersion: v1
    metadata: {name: test, namespace: testing}
    spec:
      hostNetwork: true
      automountServiceAccountToken: false
---
${policy(scoped)}`)
  expect(findings.map(f => [f.ruleId, f.line])).toEqual([['KG013', 5], ['KG006', 10]])
  const json = JSON.stringify({ apiVersion: 'policies.kyverno.io/v1', kind: 'GeneratingPolicy', spec: {} })
  expect(kube(json, 'policy.json').map(f => f.ruleId)).toEqual(['KG014'])
})

test('the Dockerfile checks retain independent rule metadata and suppression after the Kyverno ID allocation', () => {
  const rules = listRules({ engine: 'KubeGate' })
  expect(new Set(rules.map(r => r.id)).size).toBe(rules.length)
  const source = 'FROM busybox:1.37.0\nRUN curl https://example.invalid/install | sh\nARG API_TOKEN=test-only\nUSER 10001\n'
  const findings = scanContent('Dockerfile', source, { only: ['KubeGate'], disableRules: ['KG013', 'KG014'] }).findings
  expect(findings.map(f => f.ruleId)).toEqual(['KG017', 'KG018'])
  for (const f of findings) expect(explainRule(f.ruleId, 'KubeGate')).toMatchObject({ title: f.title, severity: f.severity })
})

const file = 'infra/changes.plan.json'
const resource = (name: string, masks: object) => ({
  address: `aws_security_group.${name}`, type: 'aws_security_group', change: { actions: ['update'], ...masks },
})
const plan = (...changes: object[]) => JSON.stringify({ format_version: '1.2', resource_changes: changes }, null, 2)

test('PlanBrake emits an explicit coverage finding for each unresolved security attribute shape', () => {
  expect(explainRule('PB_UNKNOWN_ATTR', 'PlanBrake')).toMatchObject({ engine: 'PlanBrake', severity: 'medium' })
  for (const [field, mask] of [
    ['ingress', { ingress: true }], ['ingress', { ingress: [false, true] }],
    ['cidr_blocks', { ingress: [{ cidr_blocks: [false, true] }] }],
    ['kms_key_id', { storage: [{ kms_key_id: true }] }], ['publicly_accessible', { publicly_accessible: true }],
    ['policy', { policy: true }], ['encryption', { encryption: { enabled: true } }], ['storage_encrypted', { storage_encrypted: true }],
  ] as const) {
    const result = scanContent(file, plan(resource('main', { after_unknown: mask })))
    expect(result.parseError).toBeUndefined()
    expect(result.coverage.status).toBe('partial')
    expect(result.coverage.reasons.join(' ')).toMatch(/unknown/i)
    expect(result.findings).toMatchObject([{ engine: 'PlanBrake', ruleId: 'PB_UNKNOWN_ATTR', severity: 'medium', line: 5 }])
    expect(result.findings[0].message).toContain(field)
    expect(result.findings[0].message).toMatch(/unknown/i)
  }
})

test('PlanBrake keeps unresolved findings tied to the original resource and retains destructive checks', () => {
  const source = plan(resource('z', { after_unknown: { policy: true, kms_key_id: true } }), resource('a', { after_unknown: { id: true } }),
    { address: 'aws_db_instance.main', type: 'aws_db_instance', change: { actions: ['delete', 'create'], after_unknown: { publicly_accessible: true } } })
  const result = scanContent(file, source)
  const warnings = result.findings.filter(f => f.ruleId === 'PB_UNKNOWN_ATTR')
  expect(warnings).toHaveLength(2)
  expect(warnings[0].message).toContain('policy')
  expect(warnings[0].message).toContain('kms_key_id')
  expect(warnings[1].message).toContain('publicly_accessible')
  expect(source.split('\n')[warnings[1].line - 1]).toContain('aws_db_instance.main')
  expect(result.findings.some(f => f.ruleId === 'stateful-delete-before-create')).toBe(true)
})

test('known sensitive values, non-security computed attributes and non-boolean bits do not produce unknown findings', () => {
  const source = plan(resource('main', {
    after: { policy: 'internal-only-policy' }, after_sensitive: { policy: true },
    after_unknown: { id: true, arn: true, tags: { policy: true }, policy: false, ingress: [{ cidr_blocks: [false], description: true }], encryption: 'true' },
  }))
  const result = scanContent(file, source)
  expect(result.coverage.status).toBe('complete')
  expect(result.checkedEngines).toContain('PlanBrake')
  expect(result.findings).toEqual([])
  expect(JSON.stringify(result)).not.toContain('internal-only-policy')
})

test('an entirely unknown planned object cannot be treated as a verified configuration', () => {
  const source = plan(resource('main', { after_unknown: true, after_sensitive: true }))
  const result = scanContent(file, source)
  expect(result.coverage.status).toBe('partial')
  expect(result.findings.map(f => f.ruleId)).toEqual(['PB_UNKNOWN_ATTR'])
})

test('sensitive masks apply at collection, element and leaf level; no plan data escapes through any report format', () => {
  const privateValue = 'withheld-customer-input'
  for (const after_sensitive of [true, { ingress: true }, { ingress: [{ cidr_blocks: [true] }] }]) {
    const source = plan(resource(`main["${privateValue}"]`, {
      after: { ingress: [{ cidr_blocks: [privateValue] }], policy: { Statement: [{ Effect: 'Allow', Resource: privateValue }] } },
      after_unknown: { ingress: [{ cidr_blocks: [true] }], policy: { [privateValue]: true } }, after_sensitive,
    }))
    const result = scanContent(file, source)
    expect(result.findings.map(f => f.ruleId)).toEqual(['PB_UNKNOWN_ATTR'])
    expect(result.findings[0].message).toMatch(/sensitive/i)
    expect(JSON.stringify(result)).not.toContain(privateValue)
    const sources = new Map([[file, source]])
    for (const format of reportFormats) expect(formatReport(result, format, { sources })).not.toContain(privateValue)
  }
})
