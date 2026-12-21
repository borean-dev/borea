import type { BenchPair } from './model.ts'

const json = (value: object) => JSON.stringify(value, null, 2) + '\n'

const ingress = (port: number, cidr: string) => `resource "aws_security_group" "listener" {
  name   = "service-listener"
  vpc_id = var.vpc_id
  ingress {
    description = "Approved service clients"
    from_port   = ${port}
    to_port     = ${port}
    protocol    = "tcp"
    cidr_blocks = ["${cidr}"]
  }
}
`

const egress = (protocol: string, port: number, cidr: string) => json({
  Resources: {
    WorkerGroup: {
      Type: 'AWS::EC2::SecurityGroup',
      Properties: {
        GroupDescription: 'Worker network controls',
        VpcId: { Ref: 'Vpc' },
        SecurityGroupEgress: [{ Description: 'Outbound artifact downloads', IpProtocol: protocol, FromPort: port, ToPort: port, CidrIp: cidr }],
      },
    },
  },
  Parameters: { Vpc: { Type: 'AWS::EC2::VPC::Id' } },
})

const objects = 'arn:aws:s3:::example-report-delivery/reports/*'
const reader = { AWS: 'arn:aws:iam::123456789012:role/report-reader' }
const transport = {
  Sid: 'RequireTLS', Effect: 'Deny', Principal: '*', Action: 's3:*',
  Resource: ['arn:aws:s3:::example-report-delivery', 'arn:aws:s3:::example-report-delivery/*'],
  Condition: { Bool: { 'aws:SecureTransport': 'false' } },
}
const bucketPolicy = (principal: string | typeof reader, action: string, tls = true) => json({
  Version: '2012-10-17', Statement: [
    {
      Sid: 'ReadReports', Effect: 'Allow', Principal: principal, Action: action, Resource: objects,
      ...(principal !== '*' && { Condition: { StringEquals: { 'aws:PrincipalOrgID': 'o-1234567890' } } }),
    },
    ...(tls ? [transport] : []),
  ],
})

const bucket = (access: string, blockPublicPolicy = true) => json({
  Resources: {
    Reports: {
      Type: 'AWS::S3::Bucket',
      Properties: {
        AccessControl: access,
        OwnershipControls: { Rules: [{ ObjectOwnership: 'ObjectWriter' }] },
        PublicAccessBlockConfiguration: {
          BlockPublicAcls: access === 'Private',
          IgnorePublicAcls: access === 'Private',
          BlockPublicPolicy: blockPublicPolicy,
          RestrictPublicBuckets: true,
        },
        BucketEncryption: { ServerSideEncryptionConfiguration: [{ ServerSideEncryptionByDefault: { SSEAlgorithm: 'AES256' } }] },
        VersioningConfiguration: { Status: 'Enabled' },
        LoggingConfiguration: { DestinationBucketName: 'example-central-access-logs', LogFilePrefix: 'reports/' },
        LifecycleConfiguration: { Rules: [{ Id: 'AbortIncompleteUploads', Status: 'Enabled', AbortIncompleteMultipartUpload: { DaysAfterInitiation: 7 } }] },
      },
    },
  },
})

const identityPolicy = (action: string, resource: string) => json({
  Version: '2012-10-17', Statement: [{ Effect: 'Allow', Action: action, Resource: resource }],
})
const logStream = 'arn:aws:logs:us-east-1:123456789012:log-group:/services/reporter:log-stream:production'
const writeLogs = identityPolicy('logs:PutLogEvents', logStream)

type PlanResource = {
  address: string
  mode: 'managed'
  name: string
  type: string
  change: {
    actions: readonly string[]
    before: object
    after: object | null
  }
}

const change = (address: string, type: string, actions: readonly string[]): PlanResource => {
  const name = address.slice(address.lastIndexOf('.') + 1)
  const before = { id: name, tags: { Owner: 'platform' } }
  const after = actions.includes('delete') && !actions.includes('create') ? null :
    actions.includes('no-op') ? before : { id: name, tags: { Owner: 'operations' } }
  return { address, mode: 'managed', name, type, change: { actions, before, after } }
}
const plan = (changes: readonly PlanResource[], drift: readonly PlanResource[] = []) => json({
  format_version: '1.2', terraform_version: '1.9.8', resource_changes: changes, resource_drift: drift,
})
const database = (actions: readonly string[]) => change('module.storage.aws_db_instance.reports', 'aws_db_instance', actions)
const alarms = (action: string) => ['latency', 'errors', 'capacity'].map(name =>
  change(`aws_cloudwatch_metric_alarm.${name}`, 'aws_cloudwatch_metric_alarm', [action]))

const digest = `sha256:${'a1'.repeat(32)}`
const pod = ({ privileged = false, escalation = false, hostNetwork = false } = {}) => `apiVersion: v1
kind: Pod
metadata:
  name: report-api
  namespace: reporting
spec:
  hostNetwork: ${hostNetwork}
  automountServiceAccountToken: false
  securityContext:
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: api
      image: registry.example.org/report-api@${digest}
      securityContext:
        privileged: ${privileged}
        allowPrivilegeEscalation: ${escalation}
        runAsNonRoot: true
        runAsUser: 10001
        readOnlyRootFilesystem: true
        capabilities:
          drop: [ALL]
      ports:
        - containerPort: 8080
      resources:
        requests: {cpu: 100m, memory: 64Mi}
        limits: {cpu: 500m, memory: 256Mi}
      livenessProbe:
        httpGet: {path: /live, port: 8080}
      readinessProbe:
        httpGet: {path: /ready, port: 8080}
`
const dockerfile = (user: number) => `FROM registry.example.org/report-runtime@${digest}
COPY report-api /usr/local/bin/report-api
USER ${user}
ENTRYPOINT ["/usr/local/bin/report-api"]
`

const legacyPolicy = `apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: disallow-privileged
spec:
  validationFailureAction: Enforce
  rules:
    - name: unprivileged-containers
      match:
        any:
          - resources: {kinds: [Pod]}
      validate:
        message: Privileged containers are not permitted.
        pattern:
          spec:
            containers:
              - securityContext:
                  privileged: false
`
const celPolicy = (version: 'v1' | 'v1alpha1', action: 'Deny' | 'Audit') => `apiVersion: policies.kyverno.io/${version}
kind: ValidatingPolicy
metadata:
  name: disallow-privileged
spec:
  failurePolicy: Fail
  matchConstraints:
    resourceRules:
      - apiGroups: [""]
        apiVersions: [v1]
        operations: [CREATE, UPDATE]
        resources: [pods]
  validationActions: [${action}]
  validations:
    - expression: >-
        object.spec.containers.all(c, !has(c.securityContext) ||
          !has(c.securityContext.privileged) || !c.securityContext.privileged)
      message: Privileged containers are not permitted.
`

const role = (resource: string, verbs: readonly string[]) => `apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: report-observer
  namespace: reporting
rules:
  - apiGroups: [""]
    resources: ${JSON.stringify([resource])}
    verbs: ${JSON.stringify(verbs)}
`
const observePods = role('pods', ['get', 'list', 'watch'])
const binding = (account: string, roleName = 'report-observer') => `apiVersion: rbac.authorization.k8s.io/v1
kind: ${roleName === 'cluster-admin' ? 'ClusterRoleBinding' : 'RoleBinding'}
metadata:
  name: observe-reports${roleName === 'cluster-admin' ? '' : '\n  namespace: reporting'}
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ${roleName === 'cluster-admin' ? 'ClusterRole' : 'Role'}
  name: ${roleName}
subjects:
  - kind: ServiceAccount
    name: ${account}
    namespace: reporting
`
const account = (automount: boolean) => `apiVersion: v1
kind: ServiceAccount
metadata:
  name: report-renderer
  namespace: reporting
automountServiceAccountToken: ${automount}
`

const network = (types: string, rules: string) => `apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: report-api-traffic
  namespace: reporting
spec:
  podSelector:
    matchLabels: {app: report-api}
${types}${rules}`
const ingressType = '  policyTypes: [Ingress]\n'
const egressType = '  policyTypes: [Egress]\n'
const gateway = (split: boolean, withPort = true) => `  ingress:
    - from:
        - namespaceSelector:
            matchLabels: {kubernetes.io/metadata.name: gateway}
        ${split ? '-' : ' '} podSelector:
            matchLabels: {app: internal-proxy}
${withPort ? '      ports:\n        - port: 8080\n' : ''}`
const upstream = (cidr: string) => `  egress:
    - to:
        - ipBlock:
            cidr: ${cidr}
      ports:
        - port: 443
`

const bounded = (statement: string) => `SET lock_timeout = '2s';\n${statement};\nRESET lock_timeout;\n`
const foreignKey = 'ALTER TABLE report_items ADD CONSTRAINT report_items_report_fk FOREIGN KEY (report_id) REFERENCES reports (id)'
const check = 'ALTER TABLE report_items ADD CONSTRAINT report_items_quantity_positive CHECK (quantity > 0)'
const concurrentIndex = 'CREATE INDEX CONCURRENTLY report_items_created_idx ON report_items (created_at)'
const postgres = (ssl: string, passwordEncryption: string) => `listen_addresses = 'localhost'
ssl = ${ssl}
password_encryption = '${passwordEncryption}'
log_connections = on
log_disconnections = on
`
const tenant = (force: boolean) => `CREATE TABLE reports (id bigint PRIMARY KEY, tenant_id uuid NOT NULL);
ALTER TABLE reports ENABLE ROW LEVEL SECURITY;
${force ? 'ALTER TABLE reports FORCE ROW LEVEL SECURITY;\n' : ''}CREATE POLICY report_tenant ON reports TO report_reader
  USING (tenant_id = current_setting('app.tenant_id', true)::uuid);
`

export const infraCases: readonly BenchPair[] = [
  { id: 'sg-public-ssh', engine: 'SGBrake', file: 'bastion.tf', vulnerable: ingress(22, '0.0.0.0/0'), hardened: ingress(22, '10.24.8.0/24'), expected: ['SG001', 'SG008'] },
  { id: 'sg-public-postgres', engine: 'SGBrake', file: 'database.tf', vulnerable: ingress(5432, '::/0'), hardened: ingress(5432, 'fd12:3456:789a:100::/64'), expected: ['SG003', 'SG008'] },
  { id: 'sg-broad-redis', engine: 'SGBrake', file: 'redis.tf', vulnerable: ingress(6379, '10.0.0.0/8'), hardened: ingress(6379, '10.35.12.0/24'), expected: ['SG008'] },
  { id: 'sg-unrestricted-egress', engine: 'SGBrake', file: 'workers.cfn.json', vulnerable: egress('-1', 0, '0.0.0.0/0'), hardened: egress('tcp', 443, '10.30.6.0/24'), expected: ['SG010'] },

  { id: 's3-public-report-read', engine: 'S3Guard', file: 'reports-policy.json', vulnerable: bucketPolicy('*', 's3:GetObject'), hardened: bucketPolicy(reader, 's3:GetObject'), expected: ['S3001'] },
  { id: 's3-missing-tls-deny', engine: 'S3Guard', file: 'transport-policy.json', vulnerable: bucketPolicy(reader, 's3:GetObject', false), hardened: bucketPolicy(reader, 's3:GetObject'), expected: ['S3003'] },
  { id: 's3-public-canned-acl', engine: 'S3Guard', file: 'reports.cfn.json', vulnerable: bucket('PublicRead'), hardened: bucket('Private'), expected: ['S3004', 'S3005'] },
  { id: 's3-partial-public-access-block', engine: 'S3Guard', file: 'report-storage.cfn.json', vulnerable: bucket('Private', false), hardened: bucket('Private'), expected: ['S3004'] },

  { id: 'iam-admin-grant', engine: 'IAMLeast', file: 'reporter-role.json', vulnerable: identityPolicy('*', '*'), hardened: writeLogs, expected: ['IL001'] },
  { id: 'iam-logs-service-wildcard', engine: 'IAMLeast', file: 'log-writer.json', vulnerable: identityPolicy('logs:*', '*'), hardened: writeLogs, expected: ['IL016'] },
  { id: 'iam-unbounded-kms-decrypt', engine: 'IAMLeast', file: 'report-decryption.json', vulnerable: identityPolicy('kms:Decrypt', '*'), hardened: identityPolicy('kms:Decrypt', 'arn:aws:kms:us-east-1:123456789012:key/11111111-2222-4333-8444-555555555555'), expected: ['IL010'] },
  { id: 'iam-unbounded-assume-role', engine: 'IAMLeast', file: 'report-role-switch.json', vulnerable: identityPolicy('sts:AssumeRole', '*'), hardened: identityPolicy('sts:AssumeRole', 'arn:aws:iam::123456789012:role/report-publisher'), expected: ['IL006'] },

  { id: 'plan-database-delete', engine: 'PlanBrake', file: 'storage.plan.json', vulnerable: plan([database(['delete'])]), hardened: plan([database(['no-op'])]), expected: ['protected-resource', 'stateful-delete', 'max-destroy-budget'] },
  { id: 'plan-database-replacement', engine: 'PlanBrake', file: 'database-update.plan.json', vulnerable: plan([database(['delete', 'create'])]), hardened: plan([database(['update'])]), expected: ['protected-resource', 'stateful-delete-before-create', 'max-replace-budget'] },
  { id: 'plan-mass-alarm-delete', engine: 'PlanBrake', file: 'monitoring.plan.json', vulnerable: plan(alarms('delete')), hardened: plan(alarms('no-op')), expected: ['max-destroy-budget'] },
  { id: 'plan-alarm-drift', engine: 'PlanBrake', file: 'monitoring-refresh.plan.json', vulnerable: plan(alarms('no-op'), [alarms('update')[0]]), hardened: plan(alarms('no-op')), expected: ['resource-drift'] },

  { id: 'kube-privileged-container', engine: 'KubeGate', file: 'report-privileged.yaml', vulnerable: pod({ privileged: true }), hardened: pod(), expected: ['KG001'] },
  { id: 'kube-privilege-escalation', engine: 'KubeGate', file: 'report-escalation.yaml', vulnerable: pod({ escalation: true }), hardened: pod(), expected: ['KG003'] },
  { id: 'kube-host-network', engine: 'KubeGate', file: 'report-network.yaml', vulnerable: pod({ hostNetwork: true }), hardened: pod(), expected: ['KG006'] },
  { id: 'kube-root-image-user', engine: 'KubeGate', file: 'report.Dockerfile', vulnerable: dockerfile(0), hardened: dockerfile(10001), expected: ['KG012'] },
  { id: 'kyverno-legacy-policy', engine: 'KubeGate', file: 'admission.yaml', vulnerable: legacyPolicy, hardened: celPolicy('v1', 'Deny'), expected: ['KG013'] },
  { id: 'kyverno-audit-only', engine: 'KubeGate', file: 'privilege-check.yaml', vulnerable: celPolicy('v1alpha1', 'Audit'), hardened: celPolicy('v1alpha1', 'Deny'), expected: ['KG014'] },

  { id: 'rbac-role-verb-wildcard', engine: 'RBACLint', file: 'report-role.yaml', vulnerable: role('configmaps', ['*']), hardened: role('configmaps', ['get']), expected: ['RB002'] },
  { id: 'rbac-cluster-admin-binding', engine: 'RBACLint', file: 'report-observer.yaml', vulnerable: binding('report-observer', 'cluster-admin'), hardened: `${observePods}---\n${binding('report-observer')}`, expected: ['RB001'] },
  { id: 'rbac-default-account-binding', engine: 'RBACLint', file: 'report-rolebinding.yaml', vulnerable: binding('default'), hardened: binding('report-observer'), expected: ['RB012'] },
  { id: 'rbac-token-automount', engine: 'RBACLint', file: 'report-renderer.yaml', vulnerable: account(true), hardened: account(false), expected: ['RB013'] },

  { id: 'netpol-selector-dash-or', engine: 'NetPolSim', file: 'gateway-access.yaml', vulnerable: network(ingressType, gateway(true)), hardened: network(ingressType, gateway(false)), expected: ['NP006'] },
  { id: 'netpol-wide-egress', engine: 'NetPolSim', file: 'report-egress.yaml', vulnerable: network(egressType, upstream('0.0.0.0/0')), hardened: network(egressType, upstream('10.54.22.0/24')), expected: ['NP008'] },
  { id: 'netpol-inferred-types', engine: 'NetPolSim', file: 'report-policy-types.yaml', vulnerable: network('', gateway(false)), hardened: network(ingressType, gateway(false)), expected: ['NP010'] },
  { id: 'netpol-ingress-all-ports', engine: 'NetPolSim', file: 'report-ingress-ports.yaml', vulnerable: network(ingressType, gateway(false, false)), hardened: network(ingressType, gateway(false)), expected: ['NP011'] },

  { id: 'ddl-blocking-index-build', engine: 'DDLWatch', file: '041-report-index.sql', vulnerable: bounded('CREATE INDEX report_items_created_idx ON report_items (created_at)'), hardened: bounded(concurrentIndex), expected: ['DW001'] },
  { id: 'ddl-unbounded-lock-wait', engine: 'DDLWatch', file: '042-report-index-timeout.sql', vulnerable: `${concurrentIndex};\n`, hardened: bounded(concurrentIndex), expected: ['DW009'] },
  { id: 'ddl-inline-foreign-key-validation', engine: 'DDLWatch', file: '043-report-items-fk.sql', vulnerable: bounded(foreignKey), hardened: bounded(`${foreignKey} NOT VALID;\nALTER TABLE report_items VALIDATE CONSTRAINT report_items_report_fk`), expected: ['DW007'] },
  { id: 'ddl-inline-check-validation', engine: 'DDLWatch', file: '044-report-items-quantity.sql', vulnerable: bounded(check), hardened: bounded(`${check} NOT VALID;\nALTER TABLE report_items VALIDATE CONSTRAINT report_items_quantity_positive`), expected: ['DW015'] },

  { id: 'pg-hba-trust', engine: 'PGSec', file: 'pg_hba.reports.conf', vulnerable: 'hostssl reports report_reader 10.24.8.0/24 trust\n', hardened: 'hostssl reports report_reader 10.24.8.0/24 scram-sha-256\n', expected: ['PG001'] },
  { id: 'pg-config-tls-disabled', engine: 'PGSec', file: 'postgresql.transport.conf', vulnerable: postgres('off', 'scram-sha-256'), hardened: postgres('on', 'scram-sha-256'), expected: ['PG005'] },
  { id: 'pg-config-md5-storage', engine: 'PGSec', file: 'postgresql.passwords.conf', vulnerable: postgres('on', 'md5'), hardened: postgres('on', 'scram-sha-256'), expected: ['PG006'] },
  { id: 'pg-tenant-rls-owner-bypass', engine: 'PGSec', file: '045-report-tenant.sql', vulnerable: tenant(false), hardened: tenant(true), expected: ['PG012'] },
]
