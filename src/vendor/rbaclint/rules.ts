export const levels = ['low','medium','high','critical'] as const
export type Severity = typeof levels[number]
export const rbac = 'rbac.authorization.k8s.io'
export const admission = 'admissionregistration.k8s.io'
export const certificates = 'certificates.k8s.io'
const grant = (resources: string[], verbs: string[], group = '') => `apiVersion: ${rbac}/v1
kind: ClusterRole
metadata:
  name: build-agent
rules:
  - apiGroups: ${JSON.stringify([group])}
    resources: ${JSON.stringify(resources)}
    verbs: ${JSON.stringify(verbs)}`
const binding = (role: string, subjects: string) => `apiVersion: ${rbac}/v1
kind: ClusterRoleBinding
metadata:
  name: build-access
roleRef:
  apiGroup: ${rbac}
  kind: ClusterRole
  name: ${role}
subjects:
${subjects}`
const broad = '  - kind: Group\n    apiGroup: rbac.authorization.k8s.io\n    name: system:authenticated'
const defaultSA = '  - kind: ServiceAccount\n    name: default\n    namespace: build'
const account = 'apiVersion: v1\nkind: ServiceAccount\nmetadata:\n  name: build-agent\n  namespace: build'
export const demo = `${grant(['secrets'],['get','list','watch'])}
  - apiGroups: [""]
    resources: ["pods/exec"]
    verbs: ["create"]
  - apiGroups: ["*"]
    resources: ["roles", "clusterroles", "users", "groups"]
    verbs: ["escalate", "bind", "impersonate"]
  - apiGroups: ["*"]
    resources: ["deployments"]
    verbs: ["*"]
---
${binding('cluster-admin',broad+'\n'+defaultSA)}
---
${account}`
export type Rule = {id:string; slug:string; title:string; severity:Severity; path:string; fix:string; example:string}
const definitions: [string,string,Severity,string,string,string][] = [
  ['cluster-admin-binding','Cluster-admin binding','critical','The subject inherits every permission in the binding scope. A ClusterRoleBinding includes RBAC changes in every namespace, so a stolen identity can grant permanent access.','Replace cluster-admin with an explicit Role and bind only the workload identity in its namespace.',binding('cluster-admin','  - kind: User\n    name: ci-runner\n    apiGroup: rbac.authorization.k8s.io')],
  ['wildcards','Wildcard permissions','high','Wildcards cover matching APIs as the cluster evolves. A new resource or verb can silently expand this grant without another review.','Enumerate required API groups, resources and verbs. Review subresources separately.',grant(['*'],['*'],'*')],
  ['secrets-read','Cluster-wide Secret reads','critical','With a cluster-wide binding, get, list or watch returns Secret data across namespaces. A leaked token can let the reader act as another service account.','Remove list and watch. Prefer a mounted Secret, or scope get to named objects in one namespace.',grant(['secrets'],['get','list','watch'])],
  ['pod-connect','Pod remote access','high','Exec or attach can expose credentials in a running container. Port forwarding can reach internal services through the API server.','Separate interactive debugging from workload permissions. Issue short-lived, namespace-scoped access only when needed.',grant(['pods/exec','pods/attach','pods/portforward'],['create'])],
  ['pod-write','Pod creation or modification','high','Pod creation can run code as another ServiceAccount or mount namespace secrets. Permissive admission may also allow privileged host mounts; image changes can replace trusted code.','Restrict Pod writes to a deployment controller and enforce restricted Pod Security admission.',grant(['pods'],['create','patch','update'])],
  ['bind-escalate','RBAC bind or escalate','critical','With the corresponding write access, escalate bypasses the permission ceiling on role definitions and bind allows assigning a role the caller does not hold.','Remove these special verbs. Keep role management in a reviewed administrative workflow.',grant(['roles','clusterroles'],['bind','escalate'],rbac)],
  ['impersonation','Identity impersonation','critical','The API server can authorize requests as another user, group or ServiceAccount. An unrestricted target may include a privileged identity.','Remove impersonate or isolate a tightly named, low-privilege target behind an audited broker.',grant(['users','groups','serviceaccounts'],['impersonate'])],
  ['token-creation','ServiceAccount token minting','critical','Creating a TokenRequest for another ServiceAccount returns a bearer token carrying that account’s permissions.','Use projected, audience-bound tokens for the workload itself. Remove token creation from ordinary callers.',grant(['serviceaccounts/token'],['create'])],
  ['node-write','Node proxy or status write','critical','Node proxy access can reach powerful kubelet endpoints. Status writes can misrepresent node conditions to controllers and disrupt scheduling.','Reserve node subresources for authorized node components. Use metrics APIs for monitoring.',grant(['nodes/proxy','nodes/status'],['update','patch'])],
  ['admission-write','Admission webhook changes','critical','A modified webhook can receive matching admission requests. A mutating endpoint can inject code; a validating endpoint can block deployments.','Restrict webhook changes to reviewed platform releases. Monitor endpoint and CA changes.',grant(['mutatingwebhookconfigurations','validatingwebhookconfigurations'],['patch'],admission)],
  ['broad-subjects','Cluster-wide public subjects','critical','The binding reaches all authenticated identities or anonymous callers when anonymous access is enabled. Even a low-trust token may inherit this role.','Replace blanket groups and anonymous users with an explicit workload identity and a RoleBinding.',binding('view',broad)],
  ['default-service-account','Default ServiceAccount binding','high','Pods without an explicit serviceAccountName share the default identity. Unrelated workloads can inherit this authorization.','Create a separate ServiceAccount per workload and remove permissions from default.',binding('view',defaultSA)],
  ['token-automount','Automatic token mounting','medium','Unless a Pod overrides it, the workload receives API credentials. A container compromise can expose the mounted bearer token.','Set automountServiceAccountToken to false and explicitly project only required credentials.',account],
  ['csr-approval','Certificate request approval','critical','Approval together with signer permissions and issuance can turn a crafted CSR into a trusted client certificate for a privileged identity.','Separate request creation from approval. Restrict approvers to required signer names and validate identities.',grant(['certificatesigningrequests/approval'],['update','approve'],certificates)]
]
export const rules: Rule[] = definitions.map(([slug,title,severity,path,fix,example],i) => {
  const id = `RB${String(i+1).padStart(3,'0')}`
  return {id,slug:`${id.toLowerCase()}-${slug}`,title,severity,path,fix,example}
})
