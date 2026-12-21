import {
  asNumber,
  asString,
  mapEntry,
  mapGet,
  parseYamlDocuments,
  pathGet,
  scalar,
  seqItems,
  type YMap,
  type YNode,
} from './yaml.ts';
import { parseDockerfile, parseEnvArgs, parseFrom, parseImageRef } from './dockerfile.ts';
import { rules, type RuleId, type Severity } from './rules.ts';

export interface Finding {
  rule: RuleId;
  severity: Severity;
  title: string;
  file: string;
  line: number;
  resource?: string;
  container?: string;
  message: string;
  remediation: string;
  patch: string;
  waived?: string;
}

export interface Counts {
  critical: number;
  high: number;
  medium: number;
  low: number;
  total: number;
}

export interface Report {
  findings: Finding[];
  counts: Counts;
  score: number;
  waived?: number;
}

export interface AuditInput {
  manifest?: string;
  dockerfile?: string;
  manifestName?: string;
  dockerfileName?: string;
}

export interface AuditSource {
  name: string;
  content: string;
  kind?: 'kubernetes' | 'dockerfile';
}

interface Resource {
  kind: string;
  name: string;
  namespace?: string;
  node: YMap;
  metadata?: YMap;
  podMeta?: YMap;
  podSpec?: YMap;
}

const CLUSTER_SCOPED: Record<string, true> = {
  Namespace: true,
  Node: true,
  PersistentVolume: true,
  ClusterRole: true,
  ClusterRoleBinding: true,
  StorageClass: true,
  CustomResourceDefinition: true,
  PriorityClass: true,
  ValidatingWebhookConfiguration: true,
  MutatingWebhookConfiguration: true,
  APIService: true,
  CSIDriver: true,
  RuntimeClass: true,
  IngressClass: true,
  PodSecurityPolicy: true,
};

function isTrue(node: YNode | undefined): boolean {
  const v = scalar(node);
  return v === true || v === 'true';
}

function isFalse(node: YNode | undefined): boolean {
  const v = scalar(node);
  return v === false || v === 'false';
}

function asMap(node: YNode | undefined): YMap | undefined {
  return node && node.kind === 'map' ? node : undefined;
}

function metadataOf(node: YMap | undefined): YMap | undefined {
  return asMap(mapGet(node, 'metadata'));
}

function mapToStrings(node: YMap | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  if (!node) return out;
  for (const entry of node.entries) {
    const value = asString(entry.value);
    if (value !== undefined) out[entry.key] = value;
  }
  return out;
}

function labelsOf(meta: YMap | undefined): Record<string, string> {
  return mapToStrings(asMap(mapGet(meta, 'labels')));
}

function collectResources(node: YNode, out: Resource[]): void {
  if (node.kind !== 'map') return;
  const kind = asString(mapGet(node, 'kind'));
  if (!kind) return;
  if (kind === 'List' || kind.endsWith('List')) {
    for (const item of seqItems(mapGet(node, 'items'))) collectResources(item, out);
    return;
  }
  const meta = metadataOf(node);
  const name = asString(mapGet(meta, 'name')) ?? 'unnamed';
  const namespace = asString(mapGet(meta, 'namespace'));
  let podSpec: YMap | undefined;
  let podMeta: YMap | undefined;
  if (kind === 'Pod') {
    podSpec = asMap(mapGet(node, 'spec'));
    podMeta = meta;
  } else if (
    ['Deployment', 'StatefulSet', 'DaemonSet', 'ReplicaSet', 'ReplicationController', 'Job'].includes(kind)
  ) {
    const tmpl = asMap(mapGet(mapGet(node, 'spec'), 'template'));
    podMeta = metadataOf(tmpl);
    podSpec = asMap(mapGet(tmpl, 'spec'));
  } else if (kind === 'CronJob') {
    const tmpl = asMap(pathGet(node, 'spec', 'jobTemplate', 'spec', 'template'));
    podMeta = metadataOf(tmpl);
    podSpec = asMap(mapGet(tmpl, 'spec'));
  }
  out.push({ kind, name, namespace, node, metadata: meta, podMeta, podSpec });
}

function parseSelectorMatches(
  selector: YMap | undefined,
  labels: Record<string, string>,
): boolean {
  if (!selector) return false;
  const matchLabels = mapToStrings(asMap(mapGet(selector, 'matchLabels')));
  for (const [key, value] of Object.entries(matchLabels)) {
    if (!(key in labels) || labels[key] !== value) return false;
  }
  const exprs = seqItems(mapGet(selector, 'matchExpressions'));
  for (const exprNode of exprs) {
    const expr = asMap(exprNode);
    if (!expr) continue;
    const key = asString(mapGet(expr, 'key'));
    const operator = asString(mapGet(expr, 'operator'));
    const values = seqItems(mapGet(expr, 'values')).map((v) => asString(v) ?? '');
    if (!key || !operator) continue;
    if (operator === 'In') {
      if (!(key in labels) || !values.includes(labels[key])) return false;
    } else if (operator === 'NotIn') {
      if (key in labels && values.includes(labels[key])) return false;
    } else if (operator === 'Exists') {
      if (!(key in labels)) return false;
    } else if (operator === 'DoesNotExist') {
      if (key in labels) return false;
    }
  }
  return true;
}

function hasMatchingPdb(resource: Resource, resources: Resource[]): boolean {
  const namespace = resource.namespace && resource.namespace.trim() ? resource.namespace : 'default';
  const podLabels = labelsOf(resource.podMeta);
  for (const pdb of resources) {
    if (pdb.kind !== 'PodDisruptionBudget') continue;
    const pdbNs = pdb.namespace && pdb.namespace.trim() ? pdb.namespace : 'default';
    if (pdbNs !== namespace) continue;
    const selector = asMap(mapGet(mapGet(pdb.node, 'spec'), 'selector'));
    if (!selector) continue;
    if (parseSelectorMatches(selector, podLabels)) return true;
  }
  return false;
}

function dangerousHostPath(raw: string): boolean {
  let p = raw.trim();
  if (p.length > 1) p = p.replace(/\/+$/, '');
  if (p === '/') return true;
  if (p === '/etc' || p.startsWith('/etc/')) return true;
  if (p === '/var/run/docker.sock' || p === '/run/docker.sock') return true;
  return false;
}

function pushFinding(
  out: Finding[],
  rule: RuleId,
  file: string,
  line: number,
  message: string,
  extra?: { resource?: string; container?: string },
): void {
  const meta = rules[rule];
  const finding: Finding = {
    rule,
    severity: meta.severity,
    title: meta.title,
    file,
    line: Math.max(1, line),
    message,
    remediation: meta.remediation,
    patch: meta.patch,
  };
  if (extra?.resource) finding.resource = extra.resource;
  if (extra?.container) finding.container = extra.container;
  out.push(finding);
}

function missingResourceFields(container: YMap): string[] {
  const missing: string[] = [];
  const resources = asMap(mapGet(container, 'resources'));
  const requests = asMap(mapGet(resources, 'requests'));
  const limits = asMap(mapGet(resources, 'limits'));
  const present = (node: YNode | undefined): boolean => {
    const v = scalar(node);
    return v !== undefined && v !== null && String(v).trim() !== '';
  };
  if (!present(mapGet(requests, 'cpu'))) missing.push('requests.cpu');
  if (!present(mapGet(requests, 'memory'))) missing.push('requests.memory');
  if (!present(mapGet(limits, 'cpu'))) missing.push('limits.cpu');
  if (!present(mapGet(limits, 'memory'))) missing.push('limits.memory');
  return missing;
}

function auditResource(
  resource: Resource,
  resources: Resource[],
  file: string,
  out: Finding[],
): void {
  const ref = `${resource.kind}/${resource.name}`;
  if (!CLUSTER_SCOPED[resource.kind]) {
    const nsNode = mapGet(resource.metadata, 'namespace');
    const ns = resource.namespace;
    if (!ns || !ns.trim() || ns.trim().toLowerCase() === 'default') {
      const message = !ns || !ns.trim()
        ? `${ref} does not set metadata.namespace and deploys to the default namespace`
        : `${ref} deploys to the default namespace`;
      pushFinding(out, 'KG016', file, nsNode?.line ?? resource.metadata?.line ?? resource.node.line, message, {
        resource: ref,
      });
    }
  }
  if (resource.kind === 'Deployment') {
    const spec = asMap(mapGet(resource.node, 'spec'));
    const replicasNode = mapGet(spec, 'replicas');
    const replicas = replicasNode ? asNumber(replicasNode) : 1;
    if ((replicas === undefined ? 1 : replicas) === 1 && !hasMatchingPdb(resource, resources)) {
      pushFinding(
        out,
        'KG015',
        file,
        replicasNode?.line ?? spec?.line ?? resource.node.line,
        `Deployment ${resource.name} declares 1 replica without a matching PodDisruptionBudget`,
        { resource: ref },
      );
    }
  }
  if (!resource.podSpec) return;
  const podSpec = resource.podSpec;
  for (const field of ['hostNetwork', 'hostPID', 'hostIPC']) {
    const entry = mapEntry(podSpec, field);
    if (isTrue(entry?.value)) {
      pushFinding(out, 'KG006', file, entry?.line ?? podSpec.line, `${ref} sets ${field}: true`, {
        resource: ref,
      });
    }
  }
  const automount = mapEntry(podSpec, 'automountServiceAccountToken');
  if (!isFalse(automount?.value)) {
    pushFinding(
      out,
      'KG011',
      file,
      automount?.line ?? podSpec.line,
      `${ref} does not disable automountServiceAccountToken`,
      { resource: ref },
    );
  }
  for (const volNode of seqItems(mapGet(podSpec, 'volumes'))) {
    if (volNode.kind !== 'map') continue;
    const hostPath = asMap(mapGet(volNode, 'hostPath'));
    const pathNode = mapGet(hostPath, 'path');
    const path = asString(pathNode);
    if (path && dangerousHostPath(path)) {
      const volumeName = asString(mapGet(volNode, 'name')) ?? 'volume';
      pushFinding(
        out,
        'KG007',
        file,
        pathNode?.line ?? volNode.line,
        `${ref} volume ${volumeName} mounts dangerous hostPath ${path}`,
        { resource: ref },
      );
    }
  }
  const podSecurity = asMap(mapGet(podSpec, 'securityContext'));
  const groups: [string, YNode[]][] = [
    ['containers', seqItems(mapGet(podSpec, 'containers'))],
    ['initContainers', seqItems(mapGet(podSpec, 'initContainers'))],
    ['ephemeralContainers', seqItems(mapGet(podSpec, 'ephemeralContainers'))],
  ];
  for (const [group, containers] of groups) {
    for (const containerNode of containers) {
      if (containerNode.kind !== 'map') continue;
      const container = containerNode;
      const name = asString(mapGet(container, 'name')) ?? 'container';
      const label = group === 'containers' ? `container ${name}` : `${group.replace(/s$/, '')} ${name}`;
      const security = asMap(mapGet(container, 'securityContext'));
      const extra = { resource: ref, container: name };
      const privileged = mapEntry(security, 'privileged');
      if (isTrue(privileged?.value)) {
        pushFinding(
          out,
          'KG001',
          file,
          privileged?.line ?? security?.line ?? container.line,
          `${label} sets privileged: true`,
          extra,
        );
      }
      const runAsUserNode = mapGet(security, 'runAsUser') ?? mapGet(podSecurity, 'runAsUser');
      const runAsNonRootNode = mapGet(security, 'runAsNonRoot') ?? mapGet(podSecurity, 'runAsNonRoot');
      const runAsUser = asNumber(runAsUserNode);
      if (runAsUser === 0) {
        pushFinding(
          out,
          'KG002',
          file,
          runAsUserNode?.line ?? container.line,
          `${label} runs as root (runAsUser: 0)`,
          extra,
        );
      } else if (!isTrue(runAsNonRootNode)) {
        pushFinding(
          out,
          'KG002',
          file,
          runAsNonRootNode?.line ?? security?.line ?? container.line,
          `${label} does not enforce runAsNonRoot: true`,
          extra,
        );
      }
      const escalation = mapEntry(security, 'allowPrivilegeEscalation');
      if (!isFalse(escalation?.value)) {
        pushFinding(
          out,
          'KG003',
          file,
          escalation?.line ?? security?.line ?? container.line,
          `${label} does not set allowPrivilegeEscalation: false`,
          extra,
        );
      }
      const readOnly = mapEntry(security, 'readOnlyRootFilesystem');
      if (!isTrue(readOnly?.value)) {
        pushFinding(
          out,
          'KG004',
          file,
          readOnly?.line ?? security?.line ?? container.line,
          `${label} does not set readOnlyRootFilesystem: true`,
          extra,
        );
      }
      const capabilities = asMap(mapGet(security, 'capabilities'));
      const drop = seqItems(mapGet(capabilities, 'drop')).map((v) => (asString(v) ?? '').toUpperCase());
      const add = seqItems(mapGet(capabilities, 'add'))
        .map((v) => (asString(v) ?? '').toUpperCase())
        .filter(Boolean);
      const droppedAll = drop.includes('ALL');
      const dangerous = add.filter((c) =>
        ['SYS_ADMIN', 'NET_ADMIN', 'CAP_SYS_ADMIN', 'CAP_NET_ADMIN', 'SYS_PTRACE', 'CAP_SYS_PTRACE'].includes(c),
      );
      if (!droppedAll || dangerous.length) {
        const parts: string[] = [];
        if (dangerous.length) parts.push(`adds dangerous capability ${dangerous.join(', ')}`);
        if (!droppedAll) parts.push('does not drop ALL capabilities');
        pushFinding(
          out,
          'KG005',
          file,
          capabilities?.line ?? security?.line ?? container.line,
          `${label} ${parts.join(' and ')}`,
          extra,
        );
      }
      const imageNode = mapGet(container, 'image');
      const image = asString(imageNode);
      if (image && parseImageRef(image).mutable) {
        const parsed = parseImageRef(image);
        const detail = parsed.tag && parsed.tag.toLowerCase() === 'latest'
          ? `uses mutable :latest image tag (${image})`
          : `uses unpinned image (${image})`;
        pushFinding(out, 'KG008', file, imageNode?.line ?? container.line, `${label} ${detail}`, extra);
      }
      const missing = missingResourceFields(container);
      if (missing.length) {
        pushFinding(
          out,
          'KG009',
          file,
          asMap(mapGet(container, 'resources'))?.line ?? container.line,
          `${label} is missing ${missing.join(', ')}`,
          extra,
        );
      }
      if (group === 'containers') {
        const missingProbes: string[] = [];
        if (!mapGet(container, 'livenessProbe')) missingProbes.push('livenessProbe');
        if (!mapGet(container, 'readinessProbe')) missingProbes.push('readinessProbe');
        if (missingProbes.length) {
          pushFinding(
            out,
            'KG010',
            file,
            container.line,
            `${label} is missing ${missingProbes.join(' and ')}`,
            extra,
          );
        }
      }
    }
  }
}

export function auditKubernetes(manifest: string | Iterable<YNode>, filename = 'manifest.yaml'): Finding[] {
  const docs = typeof manifest === 'string' ? parseYamlDocuments(manifest, filename) : manifest;
  const resources: Resource[] = [];
  for (const doc of docs) collectResources(doc, resources);
  const out: Finding[] = [];
  for (const resource of resources) auditResource(resource, resources, filename, out);
  return out.sort((a, b) => a.line - b.line || a.rule.localeCompare(b.rule));
}

function secretLikeName(name: string): boolean {
  if (/(_FILE|_PATH|_DIR)$/i.test(name)) return false;
  return /(secret|password|passwd|pwd|token|api[_-]?key|access[_-]?key|private[_-]?key|credential|auth)/i.test(name);
}

function variableReference(value: string): boolean {
  return /^\$\{?[A-Za-z_][A-Za-z0-9_]*\}?$/.test(value.trim());
}

function rootUser(value: string): boolean {
  const first = value.trim().split(':')[0].trim().toLowerCase();
  return first === '' || first === 'root' || first === '0';
}

export function auditDockerfile(content: string, filename = 'Dockerfile'): Finding[] {
  const df = parseDockerfile(content);
  const out: Finding[] = [];
  if (df.stages.length) {
    const final = df.stages[df.stages.length - 1];
    if (!final.user) {
      pushFinding(
        out,
        'KG012',
        filename,
        final.line,
        'final build stage has no USER instruction and runs as root by default',
      );
    } else if (rootUser(final.user.value)) {
      pushFinding(
        out,
        'KG012',
        filename,
        final.user.line,
        `final build stage switches to root user (USER ${final.user.value})`,
      );
    }
  }
  const stageAliases: Record<string, true> = {};
  for (const inst of df.instructions) {
    if (inst.command === 'FROM') {
      const parsed = parseFrom(inst.args);
      if (parsed.alias) stageAliases[parsed.alias.toLowerCase()] = true;
      const parentStage = parsed.image ? stageAliases[parsed.image.toLowerCase()] : false;
      if (parsed.image && parsed.image.toLowerCase() !== 'scratch' && !parentStage) {
        const ref = parseImageRef(parsed.image);
        if (ref.mutable) {
          const detail = ref.tag && ref.tag.toLowerCase() === 'latest'
            ? `uses mutable :latest base image (${parsed.image})`
            : `uses unpinned base image (${parsed.image})`;
          pushFinding(out, 'KG008', filename, inst.line, `Dockerfile FROM ${detail}`);
        }
      }
    } else if (inst.command === 'RUN') {
      if (/\b(?:curl|wget)\b[^|;\n]*\|\s*(?:sudo\s+)?(?:\/(?:usr\/)?bin\/)?(?:sh|bash|zsh|ash|dash)\b/i.test(inst.args)) {
        pushFinding(
          out,
          'KG013',
          filename,
          inst.line,
          'RUN pipes a remote script from curl or wget directly into a shell',
        );
      }
    } else if (inst.command === 'ADD') {
      const remote = /^\s*(?:--\S+\s+)*["']?(https?:\/\/[^\s"']+)/i.exec(inst.args);
      if (remote) {
        pushFinding(
          out,
          'KG013',
          filename,
          inst.line,
          `ADD fetches remote URL ${remote[1]} without checksum verification`,
        );
      }
    } else if (inst.command === 'ENV' || inst.command === 'ARG') {
      for (const pair of parseEnvArgs(inst)) {
        if (
          pair.value &&
          !variableReference(pair.value) &&
          secretLikeName(pair.key)
        ) {
          pushFinding(
            out,
            'KG014',
            filename,
            inst.line,
            `${inst.command} ${pair.key} embeds a hardcoded secret value in the image`,
          );
        }
      }
    }
  }
  return out.sort((a, b) => a.line - b.line || a.rule.localeCompare(b.rule));
}

export function summarizeFindings(findings: Finding[]): Report {
  const counts: Counts = { critical: 0, high: 0, medium: 0, low: 0, total: 0 };
  let waived = 0;
  for (const finding of findings) {
    if (finding.waived) {
      waived++;
      continue;
    }
    counts[finding.severity]++;
    counts.total++;
  }
  const score = Math.max(
    0,
    100 - counts.critical * 25 - counts.high * 12 - counts.medium * 6 - counts.low * 2,
  );
  const report: Report = { findings, counts, score };
  if (waived) report.waived = waived;
  return report;
}

export function audit(input: AuditInput): Report {
  const findings: Finding[] = [];
  if (input.manifest && input.manifest.trim()) {
    findings.push(...auditKubernetes(input.manifest, input.manifestName || 'manifest.yaml'));
  }
  if (input.dockerfile && input.dockerfile.trim()) {
    findings.push(...auditDockerfile(input.dockerfile, input.dockerfileName || 'Dockerfile'));
  }
  return summarizeFindings(findings);
}

export function isDockerfileName(name: string): boolean {
  const base = name.split(/[\\/]/).pop() ?? '';
  return /^(?:dockerfile|containerfile)(?:[._-].*)?$/i.test(base) || /\.dockerfile$/i.test(base);
}

export function inferKind(name: string, content: string): 'kubernetes' | 'dockerfile' {
  if (isDockerfileName(name)) return 'dockerfile';
  if (/^\s*(?:apiVersion|kind)\s*:/m.test(content)) return 'kubernetes';
  if (/^\s*(?:FROM|ARG|RUN|COPY|ADD|ENV|USER|WORKDIR|CMD|ENTRYPOINT)\s/m.test(content)) return 'dockerfile';
  return 'kubernetes';
}

export function auditSource(source: AuditSource): Finding[] {
  const kind = source.kind ?? inferKind(source.name, source.content);
  if (kind === 'dockerfile') return auditDockerfile(source.content, source.name);
  return auditKubernetes(source.content, source.name);
}

export function auditSources(sources: AuditSource[]): Report {
  const findings: Finding[] = [];
  for (const source of sources) findings.push(...auditSource(source));
  return summarizeFindings(findings);
}

export function shouldFail(report: Report, failOn: Severity | 'none'): boolean {
  if (failOn === 'none') return false;
  const order: Severity[] = ['low', 'medium', 'high', 'critical'];
  const threshold = order.indexOf(failOn);
  if (threshold < 0) return false;
  return report.findings.some((finding) => !finding.waived && order.indexOf(finding.severity) >= threshold);
}
