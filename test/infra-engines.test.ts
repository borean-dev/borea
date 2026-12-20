import { expect, test } from 'bun:test'
import { fixContent, scanContent } from '../src/core/index.ts'
import type { EngineName } from '../src/core/types.ts'

function ids(engine: EngineName, file: string, source: string) {
  const result = scanContent(file, source, { only: [engine] })
  expect(result.parseError).toBeUndefined()
  return result.findings.map(f => f.ruleId)
}

const workflowFile = '.github/workflows/ci.yml'
const pinnedCheckout = 'actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683'
const workflow = `# Workflow note
name: Inspect
on: [push]
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@v4 # Keep our comment
`

test('GHALint detects mutable actions and pins reviewed checkout without replacing the job or comments', () => {
  expect(ids('GHALint', workflowFile, workflow)).toEqual(expect.arrayContaining(['GA003', 'GA010']))
  const fixed = fixContent(workflowFile, workflow, { only: ['GHALint'] })
  expect(fixed.fixed).toContain(`uses: ${pinnedCheckout} # Keep our comment`)
  expect(fixed.fixed).toContain('# Workflow note')
  expect(fixed.fixed).toContain('persist-credentials: false')
  expect(ids('GHALint', workflowFile, fixed.fixed)).toEqual([])
  const clean = workflow.replace('actions/checkout@v4', pinnedCheckout) + '        with:\n          persist-credentials: false\n'
  expect(ids('GHALint', workflowFile, clean)).toEqual([])
})

test('GHALint leaves an unknown action and a separately waived reviewed action unchanged', () => {
  const input = workflow.replace(' # Keep our comment', ' # borea-ignore: GA003 -- maintained upstream') +
    '        with:\n          persist-credentials: false\n      - uses: example/opaque-action@v1\n'
  const fixed = fixContent(workflowFile, input, { only: ['GHALint'] })
  expect(fixed.fixed).toBe(input)
})

const securityGroup = `resource "aws_security_group" "admin" {
  ingress {
    from_port = 22
    to_port = 22
    protocol = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
`

test('SGBrake detects public SSH, describes a permission, and does not revoke access automatically', () => {
  expect(ids('SGBrake', 'security.tf', securityGroup)).toEqual(expect.arrayContaining(['SG001', 'SG011']))
  const fixed = fixContent('security.tf', securityGroup, { only: ['SGBrake'] })
  expect(fixed.fixed).toContain('cidr_blocks = ["0.0.0.0/0"]')
  expect(ids('SGBrake', 'security.tf', fixed.fixed)).toEqual(expect.arrayContaining(['SG001']))
  expect(ids('SGBrake', 'security.tf', fixed.fixed)).not.toContain('SG011')
  const privateGroup = securityGroup.replace('0.0.0.0/0', '10.16.1.0/24').replace('    protocol', '    description = "SSH from operations subnet"\n    protocol')
  expect(ids('SGBrake', 'security.tf', privateGroup)).toEqual([])
})

test('SGBrake audits CloudFormation JSON and YAML security groups', () => {
  const json = JSON.stringify({ Resources: { Server: { Type: 'AWS::EC2::SecurityGroup', Properties: {
    GroupDescription: 'Admin ingress',
    SecurityGroupIngress: [{ IpProtocol: 'tcp', FromPort: 3389, ToPort: 3389, CidrIp: '0.0.0.0/0', Description: 'RDP' }],
  } } } }, null, 2)
  expect(ids('SGBrake', 'stack.json', json)).toContain('SG002')
  expect(ids('SGBrake', 'stack.json', json.replace('0.0.0.0/0', '10.16.1.0/24'))).toEqual([])
  const yaml = `Resources:
  Server:
    Type: AWS::EC2::SecurityGroup
    Properties:
      GroupDescription: Admin ingress
      SecurityGroupIngress:
        - IpProtocol: tcp
          FromPort: 3389
          ToPort: 3389
          CidrIp: 0.0.0.0/0
          Description: RDP
`
  expect(ids('SGBrake', 'stack.yaml', yaml)).toContain('SG002')
})

const accessGrant = { Sid: 'Read', Effect: 'Allow', Principal: { Service: 'cloudfront.amazonaws.com' }, Action: 's3:GetObject', Resource: 'arn:aws:s3:::private-site/*' }
const secureTransport = {
  Effect: 'Deny', Principal: '*', Action: 's3:*', Resource: ['arn:aws:s3:::private-site', 'arn:aws:s3:::private-site/*'],
  Condition: { Bool: { 'aws:SecureTransport': 'false' } },
}

test('S3Guard identifies public grants and adds only an exact-bucket transport guard', () => {
  const file = 'bucket-policy.json'
  const bad = JSON.stringify({ Statement: [{ ...accessGrant, Principal: '*' }] }, null, 2)
  expect(ids('S3Guard', file, bad)).toEqual(expect.arrayContaining(['S3001', 'S3003']))
  expect(ids('S3Guard', file, JSON.stringify({ Statement: [accessGrant, secureTransport] }))).toEqual([])
  const source = JSON.stringify({ Id: 'ExistingPolicy', Statement: [accessGrant] }, null, 2) + '\n'
  const fixed = fixContent(file, source, { only: ['S3Guard'] })
  expect(fixed.appliedRules).toEqual(['S3003'])
  const policy = JSON.parse(fixed.fixed)
  expect(policy.Id).toBe('ExistingPolicy')
  expect(policy.Statement[0]).toEqual(accessGrant)
  expect(policy.Statement[1]).toMatchObject(secureTransport)
  expect(ids('S3Guard', file, fixed.fixed)).toEqual([])
})

const iamFile = 'identity.json'
const iamRead = { Effect: 'Allow', Action: 'ec2:DescribeInstances', Resource: '*' }
const iamBroad = { Effect: 'Allow', Action: ['*', 'ec2:DescribeInstances'], Resource: '*' }

test('IAMLeast flags admin actions and does not guess a replacement access policy', () => {
  const json = JSON.stringify({ Statement: [iamBroad] })
  expect(ids('IAMLeast', iamFile, json)).toContain('IL001')
  expect(ids('IAMLeast', iamFile, JSON.stringify({ Statement: [iamRead] }))).toEqual([])
  expect(fixContent(iamFile, json, { only: ['IAMLeast'] }).fixed).toBe(json)
  const denied = { Effect: 'Deny', Action: '*', Resource: '*' }
  const redundant = JSON.stringify({ Statement: [iamBroad, denied] }, null, 2)
  const fixed = fixContent(iamFile, redundant, { only: ['IAMLeast'] })
  expect(JSON.parse(fixed.fixed).Statement).toEqual([iamRead, denied])
  expect(ids('IAMLeast', iamFile, fixed.fixed)).toEqual([])
})

test('IAMLeast audits literal Terraform JSON encodes and native policy documents', () => {
  expect(ids('IAMLeast', 'identity.tf', `resource "aws_iam_policy" "operator" {
  policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }] })
}
`)).toContain('IL001')
  const document = `data "aws_iam_policy_document" "operator" {
  statement {
    actions = ["*"]
    resources = ["*"]
  }
}
`
  const report = scanContent('identity.tf', document, { only: ['IAMLeast'] })
  expect(report.findings).toContainEqual(expect.objectContaining({ ruleId: 'IL001', line: 2 }))
  expect(ids('IAMLeast', 'identity.tf', document.replace('actions = ["*"]', 'actions = ["ec2:DescribeInstances"]'))).toEqual([])
})

test('PlanBrake detects delete-before-create, omitting state values and address indices', () => {
  const plan = (actions: string[]) => JSON.stringify({
    format_version: '1.2',
    resource_changes: [{ address: 'aws_db_instance.main["customer-index"]', type: 'aws_db_instance', change: {
      actions, before: { password: 'test-plan-value' }, after: null,
    } }],
  }, null, 2)
  const file = 'build/tfplan.json'
  const bad = plan(['delete', 'create'])
  const result = scanContent(file, bad, { only: ['PlanBrake'] })
  expect(result.parseError).toBeUndefined()
  expect(result.findings).toContainEqual(expect.objectContaining({ ruleId: 'stateful-delete-before-create', line: 5 }))
  expect(ids('PlanBrake', file, bad)).toContain('max-replace-budget')
  expect(JSON.stringify(result)).not.toContain('test-plan-value')
  expect(JSON.stringify(result)).not.toContain('customer-index')
  expect(ids('PlanBrake', file, plan(['update']))).toEqual([])
})

const securePod = `apiVersion: v1
kind: Pod
metadata:
  name: web
  namespace: app
spec:
  serviceAccountName: web
  automountServiceAccountToken: false
  containers:
    - name: web
      image: nginx:1.27.4
      securityContext:
        privileged: false # host privileges prohibited
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        runAsNonRoot: true
        runAsUser: 10001
        capabilities: {drop: [ALL]}
      resources:
        requests: {cpu: 100m, memory: 64Mi}
        limits: {cpu: 200m, memory: 128Mi}
      livenessProbe: {httpGet: {path: /, port: 8080}}
      readinessProbe: {httpGet: {path: /, port: 8080}}
`

test('KubeGate scopes its manifest fix to the declared pod security admission profile', () => {
  const badPod = securePod.replace('privileged: false', 'privileged: true')
  expect(ids('KubeGate', 'pod.yaml', badPod)).toContain('KG001')
  expect(ids('KubeGate', 'pod.yaml', securePod)).toEqual([])
  expect(fixContent('pod.yaml', badPod, { only: ['KubeGate'] }).fixed).toBe(badPod)
  const namespace = `apiVersion: v1
kind: Namespace
metadata:
  name: app
  labels:
    pod-security.kubernetes.io/enforce: baseline
---
`
  const fixed = fixContent('pod.yaml', namespace + badPod, { only: ['KubeGate'] })
  expect(fixed.fixed).toBe(namespace + securePod)
  expect(ids('KubeGate', 'pod.yaml', fixed.fixed)).toEqual([])
})

test('KubeGate uses its separate Dockerfile audit', () => {
  expect(ids('KubeGate', 'Dockerfile', 'FROM busybox:latest\nUSER root\n')).toEqual(expect.arrayContaining(['KG008', 'KG012']))
  expect(ids('KubeGate', 'Dockerfile', 'FROM busybox:1.37.0\nUSER 10001\n')).toEqual([])
})

const role = `apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: reader
  namespace: app
rules:
  - apiGroups: [""]
    resources: [configmaps]
    verbs: ["*"]
`

test('RBACLint distinguishes wildcard grants from scoped reads', () => {
  expect(ids('RBACLint', 'role.yaml', role)).toContain('RB002')
  expect(ids('RBACLint', 'role.yaml', role.replace('verbs: ["*"]', 'verbs: [get]'))).toEqual([])
  expect(fixContent('role.yaml', role, { only: ['RBACLint'] }).fixed).toBe(role)
})

test('RBACLint applies only the token setting from the replacement template', () => {
  const serviceAccount = `apiVersion: v1
kind: ServiceAccount
metadata:
  name: web
  namespace: app
  labels:
    managed-by: controller
`
  expect(ids('RBACLint', 'account.yaml', serviceAccount)).toContain('RB013')
  expect(fixContent('account.yaml', serviceAccount, { only: ['RBACLint'] }).fixed).toBe(serviceAccount)
  const source = serviceAccount + '---\n' + securePod
  const fixed = fixContent('account.yaml', source, { only: ['RBACLint'] })
  expect(fixed.fixed).toBe(source.replace('kind: ServiceAccount\n', 'kind: ServiceAccount\nautomountServiceAccountToken: false\n'))
  expect(ids('RBACLint', 'account.yaml', fixed.fixed)).toEqual([])
})

const netpol = `# Selected services retain their existing policy.
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  namespace: app
  name: restricted-ingress
spec:
  podSelector: {}
  ingress: []
`

test('NetPolSim makes inferred policyTypes explicit without changing selectors or ports', () => {
  expect(ids('NetPolSim', 'network.yaml', netpol)).toEqual(['NP010'])
  const clean = netpol.replace('spec:\n', 'spec:\n  policyTypes: [Ingress]\n')
  expect(ids('NetPolSim', 'network.yaml', clean)).toEqual([])
  const fixed = fixContent('network.yaml', netpol, { only: ['NetPolSim'] })
  expect(fixed.fixed).toBe(clean)
  expect(fixed.appliedRules).toEqual(['NP010'])
})

test('DDLWatch reports blocking builds and preserves unrelated migration SQL', () => {
  const file = 'migration.sql'
  const ddl = 'CREATE INDEX users_email_idx ON users (email);\n'
  expect(ids('DDLWatch', file, ddl)).toEqual(expect.arrayContaining(['DW001', 'DW009']))
  const source = `SET LOCAL lock_timeout = '1500ms';\n-- Do not change the index.\n${ddl.replace('INDEX', 'INDEX CONCURRENTLY')}RESET lock_timeout;\n`
  const clean = source.replace('SET LOCAL', 'SET SESSION')
  expect(ids('DDLWatch', file, clean)).toEqual([])
  expect(fixContent(file, ddl, { only: ['DDLWatch'] }).fixed).toBe(ddl)
  const fixed = fixContent(file, source, { only: ['DDLWatch'] })
  expect(fixed.fixed).toBe(clean)
  expect(fixed.appliedRules).toEqual(['DW009'])
})
