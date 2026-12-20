export type Severity = 'critical' | 'high' | 'medium' | 'low';
export type RuleId =
  | 'KG001'
  | 'KG002'
  | 'KG003'
  | 'KG004'
  | 'KG005'
  | 'KG006'
  | 'KG007'
  | 'KG008'
  | 'KG009'
  | 'KG010'
  | 'KG011'
  | 'KG012'
  | 'KG013'
  | 'KG014'
  | 'KG015'
  | 'KG016';

export interface RuleMeta {
  id: RuleId;
  slug: string;
  severity: Severity;
  title: string;
  summary: string;
  why: string;
  remediation: string;
  patch: string;
  language: 'yaml' | 'dockerfile';
  badSnippet: string;
  goodSnippet: string;
  fixNote: string;
}

const containerBlock = `        - name: web
          image: ghcr.io/acme/web:1.27.3@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
          securityContext:
            privileged: false
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: ["ALL"]
          resources:
            requests:
              cpu: 100m
              memory: 128Mi
            limits:
              cpu: 500m
              memory: 256Mi
          livenessProbe:
            httpGet:
              path: /healthz
              port: 8080
          readinessProbe:
            httpGet:
              path: /readyz
              port: 8080`;

const hardenedManifest = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: production
spec:
  replicas: 2
  selector:
    matchLabels:
      app: web
  template:
    metadata:
      labels:
        app: web
    spec:
      automountServiceAccountToken: false
      securityContext:
        runAsNonRoot: true
        runAsUser: 10001
      containers:
${containerBlock}
---
apiVersion: policy/v1
kind: PodDisruptionBudget
metadata:
  name: web
  namespace: production
spec:
  minAvailable: 1
  selector:
    matchLabels:
      app: web
`;

const dockerfileSecure = `FROM node:20.11.1-bookworm-slim
WORKDIR /app
COPY package.json ./
RUN npm ci --omit=dev
COPY . .
EXPOSE 3000
USER node
CMD ["node", "server.js"]
`;

const resourcesBlock = `          resources:
            requests:
              cpu: 100m
              memory: 128Mi
            limits:
              cpu: 500m
              memory: 256Mi`;

const probesBlock = `          livenessProbe:
            httpGet:
              path: /healthz
              port: 8080
          readinessProbe:
            httpGet:
              path: /readyz
              port: 8080`;

function variantManifest(rule: RuleId): string {
  switch (rule) {
    case 'KG001':
      return hardenedManifest.replace('privileged: false', 'privileged: true');
    case 'KG002':
      return hardenedManifest.replace(
        'runAsNonRoot: true\n        runAsUser: 10001',
        'runAsNonRoot: false\n        runAsUser: 0',
      );
    case 'KG003':
      return hardenedManifest.replace('allowPrivilegeEscalation: false', 'allowPrivilegeEscalation: true');
    case 'KG004':
      return hardenedManifest.replace('readOnlyRootFilesystem: true', 'readOnlyRootFilesystem: false');
    case 'KG005':
      return hardenedManifest.replace('drop: ["ALL"]', 'drop: []\n              add: ["SYS_ADMIN"]');
    case 'KG006':
      return hardenedManifest.replace(
        'automountServiceAccountToken: false',
        'hostNetwork: true\n      automountServiceAccountToken: false',
      );
    case 'KG007':
      return hardenedManifest
        .replace(
          '      automountServiceAccountToken: false',
          `      volumes:
        - name: docker-sock
          hostPath:
            path: /var/run/docker.sock
      automountServiceAccountToken: false`,
        )
        .replace(
          '        - name: web\n',
          '        - name: web\n          volumeMounts:\n            - name: docker-sock\n              mountPath: /var/run/docker.sock\n',
        );
    case 'KG008':
      return hardenedManifest.replace(
        'ghcr.io/acme/web:1.27.3@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
        'ghcr.io/acme/web:latest',
      );
    case 'KG009':
      return hardenedManifest.replace(resourcesBlock + '\n', '');
    case 'KG010':
      return hardenedManifest.replace(probesBlock, '').replace('\n\n', '\n');
    case 'KG011':
      return hardenedManifest.replace('automountServiceAccountToken: false', 'automountServiceAccountToken: true');
    case 'KG015':
      return hardenedManifest
        .replace('replicas: 2', 'replicas: 1')
        .split('---')[0]
        .trimEnd() + '\n';
    case 'KG016':
      return hardenedManifest.replace('namespace: production', 'namespace: default');
    default:
      return hardenedManifest;
  }
}

function variantDockerfile(rule: RuleId): string {
  switch (rule) {
    case 'KG012':
      return dockerfileSecure.replace('USER node\n', '');
    case 'KG013':
      return dockerfileSecure.replace(
        'RUN npm ci --omit=dev',
        'RUN curl -fsSL https://example.com/install.sh | sh\nRUN npm ci --omit=dev',
      );
    case 'KG014':
      return dockerfileSecure.replace(
        'COPY . .',
        'ENV API_TOKEN=example-hardcoded-token\nCOPY . .',
      );
    default:
      return dockerfileSecure;
  }
}

const meta: Record<RuleId, Omit<RuleMeta, 'badSnippet' | 'goodSnippet' | 'language'>> = {
  KG001: {
    id: 'KG001',
    slug: 'privileged-container',
    severity: 'critical',
    title: 'Privileged container',
    summary: 'Container security context sets privileged: true, granting all host capabilities.',
    why: 'A privileged container can access host devices, kernel interfaces and other containers. Compromise becomes host compromise.',
    remediation: 'Set privileged: false, drop all capabilities and grant only the specific capabilities the workload needs.',
    patch: 'securityContext:\n  privileged: false',
    fixNote: 'Set privileged: false and drop ALL capabilities.',
  },
  KG002: {
    id: 'KG002',
    slug: 'run-as-root',
    severity: 'high',
    title: 'Container may run as root',
    summary: 'runAsNonRoot: true is missing or runAsUser is 0, so the container may run as UID 0.',
    why: 'Root inside a container can read mounted secrets, modify files and exploit kernel bugs with greater impact.',
    remediation: 'Set runAsNonRoot: true and a non-zero runAsUser (for example 10001) at pod or container level.',
    patch: 'securityContext:\n  runAsNonRoot: true\n  runAsUser: 10001',
    fixNote: 'Enforce a non-root UID at pod or container level.',
  },
  KG003: {
    id: 'KG003',
    slug: 'allow-privilege-escalation',
    severity: 'high',
    title: 'Privilege escalation is not disabled',
    summary: 'allowPrivilegeEscalation is not set to false, so setuid binaries and file capabilities can escalate privileges.',
    why: 'Linux no_new_privs is only applied when allowPrivilegeEscalation is false. Leaving it enabled is a common escalation path.',
    remediation: 'Set allowPrivilegeEscalation: false on every container security context.',
    patch: 'securityContext:\n  allowPrivilegeEscalation: false',
    fixNote: 'Set allowPrivilegeEscalation: false on each container.',
  },
  KG004: {
    id: 'KG004',
    slug: 'read-only-root-filesystem',
    severity: 'medium',
    title: 'Writable root filesystem',
    summary: 'readOnlyRootFilesystem is not true, so an attacker can write binaries or modify config inside the container.',
    why: 'An immutable root filesystem limits persistence and tampering. Writable state should use explicit emptyDir or volumes.',
    remediation: 'Set readOnlyRootFilesystem: true and mount writable paths such as /tmp with an emptyDir volume.',
    patch: 'securityContext:\n  readOnlyRootFilesystem: true',
    fixNote: 'Set readOnlyRootFilesystem: true and use emptyDir for writable paths.',
  },
  KG005: {
    id: 'KG005',
    slug: 'dangerous-capabilities',
    severity: 'high',
    title: 'Capabilities not dropped or dangerous capabilities added',
    summary: 'The container does not drop ALL capabilities or adds SYS_ADMIN or NET_ADMIN.',
    why: 'SYS_ADMIN grants broad mount and namespace control; NET_ADMIN can reconfigure networking and intercept traffic. Most workloads need no added capabilities.',
    remediation: 'Drop ALL capabilities, then add back only the minimal capability required (or none).',
    patch: 'securityContext:\n  capabilities:\n    drop: ["ALL"]\n    add: []',
    fixNote: 'Drop ALL and remove SYS_ADMIN/NET_ADMIN additions.',
  },
  KG006: {
    id: 'KG006',
    slug: 'host-namespaces',
    severity: 'high',
    title: 'Host network, PID or IPC namespace shared',
    summary: 'The pod sets hostNetwork, hostPID or hostIPC to true.',
    why: 'Sharing host namespaces lets a pod observe or interfere with host processes, sockets and services.',
    remediation: 'Remove host namespace sharing. Use a Service or NetworkPolicy instead of hostNetwork, and isolate process namespaces.',
    patch: 'spec:\n  hostNetwork: false\n  hostPID: false\n  hostIPC: false',
    fixNote: 'Disable hostNetwork, hostPID and hostIPC.',
  },
  KG007: {
    id: 'KG007',
    slug: 'hostpath-mount',
    severity: 'critical',
    title: 'Dangerous hostPath mount',
    summary: 'A volume mounts a sensitive host path such as /var/run/docker.sock, / or /etc.',
    why: 'Mounting the container runtime socket or host root filesystem gives a pod direct control of the node or its credentials.',
    remediation: 'Remove the hostPath volume. Use a PersistentVolumeClaim, projected Secret/ConfigMap or CSI driver instead.',
    patch: 'volumes: []\n# Remove the matching volumeMounts entry, or replace with a persistentVolumeClaim.',
    fixNote: 'Remove the hostPath volume and its volumeMount.',
  },
  KG008: {
    id: 'KG008',
    slug: 'mutable-image-tag',
    severity: 'medium',
    title: 'Mutable or unpinned image tag',
    summary: 'The image uses :latest, has no tag, or is otherwise not pinned to an immutable version.',
    why: 'Mutable tags make deployments non-reproducible and allow a compromised or changed upstream image to run without a manifest change.',
    remediation: 'Pin a specific version tag, ideally with a sha256 digest, and update it through a reviewed pull request.',
    patch: 'image: ghcr.io/acme/web:1.27.3@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
    fixNote: 'Pin an explicit version tag and digest in Kubernetes and Dockerfile FROM.',
  },
  KG009: {
    id: 'KG009',
    slug: 'missing-resource-limits',
    severity: 'medium',
    title: 'Missing CPU or memory requests and limits',
    summary: 'The container does not define all four of requests.cpu, requests.memory, limits.cpu and limits.memory.',
    why: 'Without requests the scheduler cannot place pods reliably; without limits one workload can starve a node.',
    remediation: 'Set CPU and memory requests and limits for every container based on measured usage.',
    patch: resourcesBlock,
    fixNote: 'Define requests and limits for both CPU and memory.',
  },
  KG010: {
    id: 'KG010',
    slug: 'missing-health-probes',
    severity: 'medium',
    title: 'Missing liveness or readiness probe',
    summary: 'The container is missing livenessProbe or readinessProbe.',
    why: 'Readiness probes keep traffic away from starting or unhealthy pods; liveness probes restart wedged containers.',
    remediation: 'Add livenessProbe and readinessProbe with realistic thresholds and a dedicated health endpoint.',
    patch: probesBlock,
    fixNote: 'Add liveness and readiness probes.',
  },
  KG011: {
    id: 'KG011',
    slug: 'automount-service-account-token',
    severity: 'medium',
    title: 'Service account token automounted',
    summary: 'automountServiceAccountToken is not false, so a Kubernetes API token is mounted into every pod.',
    why: 'A stolen or abused pod can use the token to query the Kubernetes API. Workloads that do not call the API should not receive one.',
    remediation: 'Set automountServiceAccountToken: false on the pod spec or service account unless the workload needs API access.',
    patch: 'automountServiceAccountToken: false',
    fixNote: 'Disable automatic service account token mounting.',
  },
  KG012: {
    id: 'KG012',
    slug: 'dockerfile-non-root-user',
    severity: 'high',
    title: 'Dockerfile has no non-root USER',
    summary: 'The final stage does not set a non-root USER, so the container starts as root.',
    why: 'Images that default to root run every process with broad privileges inside the container and weaken pod security.',
    remediation: 'Create or use a non-root user in the final stage and set USER to that account or numeric UID.',
    patch: 'RUN useradd --uid 10001 --create-home app\nUSER app',
    fixNote: 'Create and switch to a non-root user in the final stage.',
  },
  KG013: {
    id: 'KG013',
    slug: 'dockerfile-remote-code-execution',
    severity: 'critical',
    title: 'Dockerfile pipes remote script or adds a remote URL',
    summary: 'A RUN instruction pipes curl or wget output to a shell, or ADD fetches a remote URL.',
    why: 'Piping an unpinned remote script into a shell executes whatever the server returns today; ADD from a URL also bypasses layer cache and integrity review.',
    remediation: 'Download a pinned release archive, verify its checksum, then extract it. Use COPY for local files.',
    patch:
      'RUN curl -fsSLo /tmp/tool.tgz https://example.com/tool-1.2.3.tgz \\\n && echo "0123456789abcdef  /tmp/tool.tgz" | sha256sum -c - \\\n && tar -xzf /tmp/tool.tgz -C /usr/local/bin',
    fixNote: 'Download a pinned version, verify a checksum, then run it. Never pipe to sh.',
  },
  KG014: {
    id: 'KG014',
    slug: 'dockerfile-hardcoded-secrets',
    severity: 'high',
    title: 'Hardcoded secret in Dockerfile ENV or ARG',
    summary: 'An ENV or ARG instruction with a secret-like name assigns a literal value.',
    why: 'Build layers and image metadata are readable by anyone who can pull the image. Rotating a baked-in secret requires rebuilding.',
    remediation: 'Remove the default value. Provide secrets at runtime through the orchestrator, or use BuildKit secret mounts for build steps.',
    patch:
      '# Do not bake secrets into image layers.\n# Build-time: RUN --mount=type=secret,id=api_token ...\n# Runtime: inject API_TOKEN from a Kubernetes Secret.',
    fixNote: 'Remove the literal secret; inject it at build or runtime.',
  },
  KG015: {
    id: 'KG015',
    slug: 'missing-pod-disruption-budget',
    severity: 'medium',
    title: 'Single-replica Deployment without PodDisruptionBudget',
    summary: 'A Deployment runs one replica and no PodDisruptionBudget selects its pods.',
    why: 'Node drains and cluster upgrades can evict the only replica and take the service offline.',
    remediation: 'Run at least two replicas behind a PodDisruptionBudget, or add a matching PDB for intentional maintenance.',
    patch:
      'apiVersion: policy/v1\nkind: PodDisruptionBudget\nmetadata:\n  name: web\n  namespace: production\nspec:\n  minAvailable: 1\n  selector:\n    matchLabels:\n      app: web',
    fixNote: 'Add a matching PodDisruptionBudget and prefer two or more replicas.',
  },
  KG016: {
    id: 'KG016',
    slug: 'default-namespace',
    severity: 'low',
    title: 'Resource uses the default namespace',
    summary: 'metadata.namespace is missing or set to default.',
    why: 'The default namespace mixes workloads with other teams and makes RBAC, quotas and network policies harder to scope.',
    remediation: 'Set metadata.namespace to an explicit environment or team namespace.',
    patch: 'metadata:\n  namespace: production',
    fixNote: 'Set an explicit non-default metadata.namespace.',
  },
};

export const ruleIds: RuleId[] = [
  'KG001',
  'KG002',
  'KG003',
  'KG004',
  'KG005',
  'KG006',
  'KG007',
  'KG008',
  'KG009',
  'KG010',
  'KG011',
  'KG012',
  'KG013',
  'KG014',
  'KG015',
  'KG016',
];

function buildRules(): Record<RuleId, RuleMeta> {
  const out = {} as Record<RuleId, RuleMeta>;
  for (const id of ruleIds) {
    const base = meta[id];
    const docker = ['KG012', 'KG013', 'KG014'].includes(id);
    const badSnippet = docker ? variantDockerfile(id) : variantManifest(id);
    const goodSnippet = docker ? dockerfileSecure : hardenedManifest;
    out[id] = { ...base, language: docker ? 'dockerfile' : 'yaml', badSnippet, goodSnippet };
  }
  return out;
}

export const rules: Record<RuleId, RuleMeta> = buildRules();

export const severityRank: Record<Severity, number> = { critical: 4, high: 3, medium: 2, low: 1 };

export function rulePath(rule: RuleId): string {
  const meta = rules[rule];
  return `/rules/${rule.toLowerCase()}-${meta.slug}`;
}
