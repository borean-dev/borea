import { expect, test } from 'bun:test'
import { fixContent, scanContent } from '../src/core/index.ts'
import { audit as auditWorkflow, parseWorkflow } from '../src/vendor/ghalint/index.ts'
import { auditKubernetes, parseYamlDocuments } from '../src/vendor/kubegate/index.ts'
import { audit as auditRBAC, parse as parseRBAC } from '../src/vendor/rbaclint/index.ts'

const workflowFile = '.github/workflows/alias.yml'

test('workflow aliases resolve reviewed pins and report mutable uses at the alias', () => {
  const source = `on: push
permissions: read-all
env:
  PIN: &pin example/reviewed@0123456789abcdef0123456789abcdef01234567
  TAG: &tag actions/checkout@v4
jobs:
  check:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - uses: *pin
      - uses: *tag
`
  const options = { only: ['GHALint'] as const }
  const result = scanContent(workflowFile, source, options)
  expect(result.parseError).toBeUndefined()
  expect(result.findings.filter(f => f.ruleId === 'GA003').map(f => f.line)).toEqual([12])
  expect(fixContent(workflowFile, source, options).fixed).toBe(source)
})

test('workflow flow permissions and block script aliases retain use-site diagnostics', () => {
  const flow = `{
  on: pull_request,
  permissions: &scope {packages: write},
  jobs: {check: {
    permissions:
      *scope,
    runs-on: ubuntu-latest, timeout-minutes: 5, steps: [{run: echo ready}]
  }}
}`
  expect(auditWorkflow(flow).findings.filter(f => f.rule === 'GA017').map(f => f.line)).toEqual([3, 6])

  const block = `on: push
permissions: read-all
jobs:
  check:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - &step
        run: |
          echo ready
          npm publish
      - *step
`
  expect(auditWorkflow(block).findings.filter(f => f.rule === 'GA018').map(f => f.line)).toEqual([11, 12])
})

test('KubeGate resolves boolean and collection aliases in a multiline flow root', () => {
  const source = `{
  apiVersion: v1, kind: Pod, metadata: {name: web, namespace: app},
  spec: {
    hostNetwork: &level true,
    context: &security {privileged: *level},
    containers: [{name: web, securityContext: *security}]
  }
}`
  expect(auditKubernetes(source)).toEqual(expect.arrayContaining([
    expect.objectContaining({ rule: 'KG006', line: 4 }),
    expect.objectContaining({ rule: 'KG001', line: 6 }),
  ]))
  expect(auditKubernetes(source.replace('&level true', '&level false')).map(f => f.rule)).not.toContain('KG001')
})

test('KubeGate does not rewrite anchored settings shared with a separate resource', () => {
  const source = `apiVersion: v1
kind: Namespace
metadata: {name: enforced, labels: {pod-security.kubernetes.io/enforce: baseline}}
---
apiVersion: v1
kind: List
items:
  - apiVersion: v1
    kind: Pod
    metadata: {name: first, namespace: enforced}
    spec:
      containers:
        - name: web
          securityContext: &shared
            privileged: true
  - apiVersion: v1
    kind: Pod
    metadata: {name: second, namespace: elsewhere}
    spec:
      containers:
        - name: web
          securityContext: *shared
`
  const options = { only: ['KubeGate'] as const }
  const result = scanContent('pods.yaml', source, options)
  expect(result.parseError).toBeUndefined()
  expect(result.findings.filter(f => f.ruleId === 'KG001').map(f => f.line)).toEqual([15, 22])
  expect(fixContent('pods.yaml', source, options).fixed).toBe(source)
})

test('RBACLint resolves aliases to a flow verbs list and its scalar item', () => {
  const source = `{
  apiVersion: rbac.authorization.k8s.io/v1, kind: ClusterRole,
  metadata: {name: reader},
  rules: [
    {apiGroups: [''], resources: [configmaps], verbs: &permissions [&verb get]},
    {apiGroups: [''], resources: [secrets], verbs: *permissions},
    {apiGroups: [''], resources: [secrets], verbs: [*verb]}
  ]
}`
  expect(auditRBAC(source).findings.filter(f => f.id === 'RB003').map(f => f.line)).toEqual([6, 7])
  expect(auditRBAC(source.replaceAll('[secrets]', '[configmaps]')).findings).toEqual([])
})

test('YAML scanners reject unknown and cyclic aliases and bound recursive expansion', () => {
  const tree = ['  a0: &a0 [small]']
  for (let i = 1; i < 17; i++) tree.push(`  a${i}: &a${i} [*a${i-1}, *a${i-1}]`)
  const bomb = `extension:\n${tree.join('\n')}\n`
  for (const parse of [parseWorkflow, parseYamlDocuments, parseRBAC]) {
    expect(() => parse('extension: *missing\n')).toThrow(/unknown YAML alias/)
    expect(() => parse('extension: &self [*self]\n')).toThrow(/cyclic YAML alias/)
    expect(() => parse('base: &base {setting: true}\nextension: {<<: *base}\n')).toThrow(/merg/i)
    expect(() => parse(bomb)).toThrow(/YAML alias expansion limit exceeded/)
  }
  for (const parse of [parseYamlDocuments, parseRBAC]) {
    expect(() => parse('extension: &shared [small]\n---\nextension: *shared\n')).toThrow(/unknown YAML alias/)
  }
})
