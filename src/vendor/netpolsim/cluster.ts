import type { Cluster, ContainerPort, K8sResource, NetworkPolicyResource, NetworkPolicySpec, PodInfo, PodPort } from './types.ts';
import { parseYamlDocuments } from './yaml.ts';

function asRecord(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === 'object' && !Array.isArray(value) ? (value as Record<string, unknown>) : null;
}

function asString(value: unknown, fallback = ''): string {
  return typeof value === 'string' ? value : fallback;
}

function normalizeLabels(value: unknown): Record<string, string> {
  const rec = asRecord(value);
  if (!rec) return {};
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(rec)) {
    if (v === null || v === undefined) continue;
    out[String(k)] = String(v);
  }
  return out;
}

function readContainerPorts(spec: unknown): PodPort[] {
  const rec = asRecord(spec);
  if (!rec) return [];
  const out: PodPort[] = [];
  const containers = Array.isArray(rec.containers) ? rec.containers : [];
  for (const container of containers) {
    const c = asRecord(container);
    if (!c || !Array.isArray(c.ports)) continue;
    for (const rawPort of c.ports) {
      const p = asRecord(rawPort) as ContainerPort | null;
      if (!p) continue;
      const port = Number(p.containerPort);
      if (!Number.isInteger(port) || port <= 0 || port > 65535) continue;
      const proto = asString(p.protocol, 'TCP').toUpperCase();
      out.push({
        name: p.name ? String(p.name) : undefined,
        port,
        protocol: proto === 'UDP' || proto === 'SCTP' ? proto : 'TCP',
        declared: true,
      });
    }
  }
  return out;
}

function readPodIp(raw: Record<string, unknown>): string | undefined {
  const status = asRecord(raw.status);
  if (status && typeof status.podIP === 'string' && status.podIP) return status.podIP;
  return undefined;
}

function expandResources(input: K8sResource[]): K8sResource[] {
  const out: K8sResource[] = [];
  const visit = (resource: K8sResource) => {
    out.push(resource);
    if (resource.kind === 'List' && Array.isArray(resource.items)) {
      for (const item of resource.items) {
        const rec = asRecord(item);
        if (rec) visit(rec as K8sResource);
      }
    }
  };
  for (const resource of input) {
    if (asRecord(resource)) visit(resource);
  }
  return out;
}

export function parseK8sManifests(yaml: string): K8sResource[] {
  const docs = parseYamlDocuments(yaml);
  const resources: K8sResource[] = [];
  for (const doc of docs) {
    const rec = asRecord(doc);
    if (rec && typeof rec.kind === 'string') resources.push(rec as K8sResource);
  }
  return resources;
}

export function buildCluster(resources: K8sResource[]): Cluster {
  const expanded = expandResources(resources);
  const namespaces = new Map<string, Record<string, string>>();
  const ensureNamespace = (name: string, labels?: Record<string, string>) => {
    const existing = namespaces.get(name) ?? {};
    const merged = { ...existing, ...(labels ?? {}) };
    // Kubernetes automatically applies this label to every namespace.
    merged['kubernetes.io/metadata.name'] = name;
    namespaces.set(name, merged);
    return merged;
  };

  for (const resource of expanded) {
    if (resource.kind !== 'Namespace') continue;
    const meta = asRecord(resource.metadata);
    const name = asString(meta?.name, '');
    if (name) ensureNamespace(name, normalizeLabels(meta?.labels));
  }

  const pods = new Map<string, PodInfo>();
  const policies: NetworkPolicyResource[] = [];
  let policyIndex = 0;

  const addPod = (pod: PodInfo) => {
    ensureNamespace(pod.namespace);
    const existing = pods.get(pod.id);
    if (!existing) {
      pods.set(pod.id, pod);
      return;
    }
    existing.labels = { ...existing.labels, ...pod.labels };
    if (existing.ports.length === 0) existing.ports = pod.ports;
    if (!existing.ip && pod.ip) existing.ip = pod.ip;
  };

  for (const resource of expanded) {
    const meta = asRecord(resource.metadata) ?? {};
    const namespace = asString(meta.namespace, 'default') || 'default';
    const name = asString(meta.name, '');
    if (resource.kind === 'Namespace') continue;

    if (resource.kind === 'Pod') {
      if (!name) continue;
      ensureNamespace(namespace);
      const spec = asRecord(resource.spec);
      addPod({
        id: `${namespace}/${name}`,
        name,
        namespace,
        labels: normalizeLabels(meta.labels),
        ports: readContainerPorts(spec),
        ip: readPodIp(resource as Record<string, unknown>),
        kind: 'Pod',
        raw: resource,
      });
      continue;
    }

    if (resource.kind === 'Deployment' || resource.kind === 'StatefulSet' || resource.kind === 'DaemonSet' || resource.kind === 'ReplicaSet') {
      if (!name) continue;
      ensureNamespace(namespace);
      const spec = asRecord(resource.spec);
      const template = asRecord(spec?.template);
      const templateMeta = asRecord(template?.metadata);
      const templateSpec = asRecord(template?.spec);
      const labels = normalizeLabels(templateMeta?.labels);
      addPod({
        id: `${namespace}/${name}`,
        name,
        namespace,
        labels,
        ports: readContainerPorts(templateSpec),
        ip: undefined,
        kind: resource.kind,
        raw: resource,
      });
      continue;
    }

    if (resource.kind === 'NetworkPolicy') {
      policyIndex++;
      ensureNamespace(namespace);
      const specRaw = asRecord(resource.spec) ?? {};
      const policyName = name || `unnamed-policy-${policyIndex}`;
      policies.push({
        ...resource,
        kind: 'NetworkPolicy',
        metadata: {
          ...(resource.metadata ?? {}),
          name: policyName,
          namespace,
        },
        spec: specRaw as NetworkPolicySpec,
      });
    }
  }

  return {
    namespaces,
    pods: Array.from(pods.values()),
    policies,
    resources: expanded,
  };
}

export function loadCluster(yaml: string): Cluster {
  return buildCluster(parseK8sManifests(yaml));
}

export function primaryPodPort(pod: PodInfo): { port: number; protocol: string } {
  const first = pod.ports.find((p) => p.protocol === 'TCP') ?? pod.ports[0];
  if (first) return { port: first.port, protocol: first.protocol };
  return { port: 80, protocol: 'TCP' };
}
