export const levels = ['none', 'critical', 'high', 'medium', 'low'] as const
export type Level = typeof levels[number]
export type Severity = Exclude<Level, 'none'>

const grant = (Action: string | string[], Resource = '*') => ({ Effect: 'Allow', Action, Resource })
const trust = (Principal: unknown) => ({ Effect: 'Allow', Principal, Action: 'sts:AssumeRole' })
const rule = (id: string, slug: string, severity: Severity, title: string, risk: string, fix: string, example: object) => ({
  id, path: `/rules/${id.toLowerCase()}-${slug}`, severity, title, risk, fix,
  policy: { Version: '2012-10-17', Statement: [example] }
})

export const rules = [
  rule('IL001', 'administrator-access', 'critical', 'Unrestricted administrator actions',
    'An all-action grant can include every control plane and future AWS operation, subject to resource scope and other controls.',
    'Replace the wildcard with the reviewed operations for one workload. Separate administration from deployment.', grant('*')),
  rule('IL002', 'passrole-compute', 'critical', 'PassRole and compute creation',
    'A deployer that controls compute and passes its execution role may indirectly use permissions it does not hold.',
    'Separate role passing from workload creation. Restrict execution role ARNs and bind iam:PassedToService to the intended service.', grant(['iam:PassRole', 'lambda:CreateFunction'])),
  rule('IL003', 'policy-versions', 'critical', 'Managed policy version control',
    'Changing the default version can change the permissions of every identity using that policy.',
    'Reserve version management for reviewed changes to named policies outside the caller’s own permissions.', grant('iam:CreatePolicyVersion')),
  rule('IL004', 'policy-attachment', 'critical', 'Policy or group membership change',
    'Policy edits and group membership changes can expand permissions on a reachable user or role.',
    'Separate access administration from deployment. Review group membership and allowed policies.', grant('iam:AttachRolePolicy')),
  rule('IL005', 'credential-control', 'critical', 'IAM credential control',
    'Creating keys or changing another user’s login can expose that user’s privileges.',
    'Use short-lived federation. Isolate any credential administration to explicitly managed users.', grant('iam:CreateAccessKey')),
  rule('IL006', 'unbounded-assume-role', 'high', 'Unbounded role assumption',
    'Any role that also trusts this caller could become reachable, including future roles.',
    'List the exact target role ARNs and review their trust relationships.', grant('sts:AssumeRole')),
  rule('IL007', 'wildcard-principal', 'critical', 'Unconditioned wildcard principal',
    'A wildcard principal with no condition leaves the trust boundary open to unintended callers.',
    'Name trusted principals explicitly. Bind trust to the required organization, source or identity claims.', trust('*')),
  rule('IL008', 'external-id', 'high', 'Account trust without an external ID',
    'Third-party role delegation without a required external ID can expose the role to confused-deputy risk. Unknown account ownership needs review.',
    'Confirm account ownership. For third parties require StringEquals on sts:ExternalId with a unique value issued by the provider.', trust({ AWS: 'arn:aws:iam::222222222222:root' })),
  rule('IL009', 's3-object-access', 'high', 'Unbounded S3 object access',
    'Object access can span unrelated buckets, including backups and deployment artifacts.',
    'Allow only the required object actions on named bucket prefixes. Scope bucket operations separately.', grant('s3:*')),
  rule('IL010', 'kms-decrypt', 'high', 'Unbounded KMS decryption',
    'Any compatible key policy could permit decryption across workloads.',
    'Select specific key ARNs and constrain the encryption context and calling service.', grant('kms:Decrypt')),
  rule('IL011', 'secrets-access', 'high', 'Unbounded secret reads',
    'The grant can include current and future secrets from unrelated applications.',
    'Name each required secret ARN and isolate secret readers by environment.', grant('secretsmanager:GetSecretValue')),
  rule('IL012', 'allow-exclusions', 'high', 'Allow with exclusions',
    'NotAction or NotResource grants by exclusion and can silently expand as services or resources are added.',
    'Replace the complement with an explicit inventory of required actions and resources.', { Effect: 'Allow', NotAction: 'iam:*', Resource: '*' }),
  rule('IL013', 'ssm-remote-access', 'critical', 'Unbounded Systems Manager access',
    'Remote commands or interactive sessions can cross the intended host boundary.',
    'Limit access to managed instance and document ARNs. Require an approved session workflow.', grant('ssm:StartSession')),
  rule('IL014', 'backdoor-controls', 'critical', 'Workload or trust changes',
    'Changes to workload code, instance settings or trusted callers can expose existing privileges.',
    'Restrict changes to named targets and separate trust administration from code releases.', grant('iam:UpdateAssumeRolePolicy')),
  rule('IL015', 'cloudtrail-evasion', 'high', 'CloudTrail evasion',
    'Stopping logging or deleting a trail can leave gaps in security evidence.',
    'Reserve trail management for security administrators and protect organization trails with explicit denies.', grant('cloudtrail:StopLogging')),
  rule('IL016', 'service-wildcard', 'medium', 'Service-wide wildcard',
    'A service wildcard on every resource includes unrelated operations and new APIs by default.',
    'Enumerate the operations used by the workload and assign resource scope per operation.', grant('rds:*'))
]

// Combined review fixture: the trust statement belongs on the role, not in its identity policy.
export const demo = { Version: '2012-10-17', Statement: [
  { Sid: 'DeployFunction', ...grant(['iam:PassRole', 'lambda:CreateFunction']) },
  { Sid: 'AssumeAnyRole', ...grant('sts:AssumeRole') },
  { Sid: 'DeployArtifacts', ...grant('s3:*') },
  { Sid: 'DecryptArtifacts', ...grant('kms:Decrypt') },
  { Sid: 'RoleTrust', ...trust('*') }
] }
export const demoScope = {
  'lambda:CreateFunction': 'arn:aws:lambda:us-east-1:111122223333:function:release-worker',
  's3:GetObject': 'arn:aws:s3:::example-release-artifacts/prod/build.zip',
  'kms:Decrypt': 'arn:aws:kms:us-east-1:111122223333:key/00000000-0000-4000-8000-000000000001',
  'sts:AssumeRole': 'arn:aws:iam::111122223333:role/ReleaseReader'
}
