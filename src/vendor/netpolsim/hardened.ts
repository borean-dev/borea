import type { Cluster, PodInfo } from './types.ts';
import { primaryPodPort } from './cluster.ts';
import { databasePort, isBackendPod, isDatabasePod, isDnsPod, isFrontendPod, sanitizePolicyName, selectorLabels, yamlScalar } from './classify.ts';

function doc(lines: string[]): string {
  return lines.join('\n');
}

function selectorBlock(labels: Record<string, string>, indent: number): string[] {
  const pad = ' '.repeat(indent);
  const keys = Object.keys(labels).sort();
  const out: string[] = [];
  for (const key of keys) {
    out.push(`${pad}${yamlScalar(key)}: ${yamlScalar(labels[key])}`);
  }
  return out;
}

function writePodSelector(lines: string[], selector: Record<string, string>, indent: number): void {
  const pad = ' '.repeat(indent);
  lines.push(`${pad}podSelector:`);
  lines.push(`${pad}  matchLabels:`);
  lines.push(...selectorBlock(selector, indent + 4));
}

function writePeer(lines: string[], source: PodInfo, destination: PodInfo, indent: number): void {
  const pad = ' '.repeat(indent);
  lines.push(`${pad}- namespaceSelector:`);
  lines.push(`${pad}    matchLabels:`);
  lines.push(`${pad}      kubernetes.io/metadata.name: ${yamlScalar(source.namespace)}`);
  lines.push(`${pad}  podSelector:`);
  lines.push(`${pad}    matchLabels:`);
  lines.push(...selectorBlock(selectorLabels(source), indent + 6));
  // destination is only used to keep the signature explicit for future peer modes
  void destination;
}

function writeSingleNamespacePeer(lines: string[], source: PodInfo, indent: number): void {
  const pad = ' '.repeat(indent);
  lines.push(`${pad}- podSelector:`);
  lines.push(`${pad}    matchLabels:`);
  lines.push(...selectorBlock(selectorLabels(source), indent + 6));
}

function defaultDenyPolicy(namespace: string, name: string, direction: 'Ingress' | 'Egress'): string {
  const field = direction === 'Ingress' ? 'ingress' : 'egress';
  return doc([
    'apiVersion: networking.k8s.io/v1',
    'kind: NetworkPolicy',
    'metadata:',
    `  name: ${name}`,
    `  namespace: ${yamlScalar(namespace)}`,
    'spec:',
    '  podSelector: {}',
    '  policyTypes:',
    `    - ${direction}`,
    `  ${field}: []`,
  ]);
}

function dnsEgressPolicy(namespace: string): string {
  return doc([
    'apiVersion: networking.k8s.io/v1',
    'kind: NetworkPolicy',
    'metadata:',
    '  name: allow-dns-egress',
    `  namespace: ${yamlScalar(namespace)}`,
    'spec:',
    '  podSelector: {}',
    '  policyTypes:',
    '    - Egress',
    '  egress:',
    '    - to:',
    '        - namespaceSelector:',
    '            matchLabels:',
    '              kubernetes.io/metadata.name: kube-system',
    '          podSelector:',
    '            matchLabels:',
    '              k8s-app: kube-dns',
    '      ports:',
    '        - protocol: UDP',
    '          port: 53',
    '        - protocol: TCP',
    '          port: 53',
  ]);
}

function dnsIngressPolicy(): string {
  return doc([
    'apiVersion: networking.k8s.io/v1',
    'kind: NetworkPolicy',
    'metadata:',
    '  name: allow-dns-ingress',
    '  namespace: kube-system',
    'spec:',
    '  podSelector:',
    '    matchLabels:',
    '      k8s-app: kube-dns',
    '  policyTypes:',
    '    - Ingress',
    '  ingress:',
    '    - from:',
    '        - namespaceSelector: {}',
    '      ports:',
    '        - protocol: UDP',
    '          port: 53',
    '        - protocol: TCP',
    '          port: 53',
  ]);
}

function allowIngressPolicy(namespace: string, name: string, destination: PodInfo, source: PodInfo, port: number, protocol: string): string {
  const lines = [
    'apiVersion: networking.k8s.io/v1',
    'kind: NetworkPolicy',
    'metadata:',
    `  name: ${name}`,
    `  namespace: ${yamlScalar(namespace)}`,
    'spec:',
  ];
  writePodSelector(lines, selectorLabels(destination), 2);
  lines.push('  policyTypes:', '    - Ingress', '  ingress:', '    - from:');
  if (source.namespace === destination.namespace) writeSingleNamespacePeer(lines, source, 8);
  else writePeer(lines, source, destination, 8);
  lines.push('      ports:', `        - protocol: ${protocol}`, `          port: ${port}`);
  return doc(lines);
}

function allowEgressPolicy(namespace: string, name: string, source: PodInfo, destination: PodInfo, port: number, protocol: string): string {
  const lines = [
    'apiVersion: networking.k8s.io/v1',
    'kind: NetworkPolicy',
    'metadata:',
    `  name: ${name}`,
    `  namespace: ${yamlScalar(namespace)}`,
    'spec:',
  ];
  writePodSelector(lines, selectorLabels(source), 2);
  lines.push('  policyTypes:', '    - Egress', '  egress:', '    - to:');
  if (source.namespace === destination.namespace) writeSingleNamespacePeer(lines, destination, 8);
  else writePeer(lines, destination, source, 8);
  lines.push('      ports:', `        - protocol: ${protocol}`, `          port: ${port}`);
  return doc(lines);
}

export function generateHardenedYaml(cluster: Cluster): string {
  const docs: string[] = ['# Hardened zero-trust baseline generated by NetPolSim.'];
  const podsByNs = new Map<string, PodInfo[]>();
  for (const pod of cluster.pods) {
    const list = podsByNs.get(pod.namespace) ?? [];
    list.push(pod);
    podsByNs.set(pod.namespace, list);
  }
  const namespaces = Array.from(podsByNs.keys()).sort();

  for (const ns of namespaces) {
    docs.push(defaultDenyPolicy(ns, 'default-deny-ingress', 'Ingress'));
    docs.push(defaultDenyPolicy(ns, 'default-deny-egress', 'Egress'));
    docs.push(dnsEgressPolicy(ns));
  }

  const kubePods = podsByNs.get('kube-system') ?? [];
  if (kubePods.some(isDnsPod)) docs.push(dnsIngressPolicy());

  const frontends = cluster.pods.filter(isFrontendPod);
  const backends = cluster.pods.filter(isBackendPod);
  const databases = cluster.pods.filter(isDatabasePod);
  const pairs: { source: PodInfo; destination: PodInfo; port: number; protocol: string }[] = [];
  const seen = new Set<string>();
  const addPair = (source: PodInfo, destination: PodInfo, portInfo: { port: number; protocol: string }) => {
    if (source.id === destination.id) return;
    const key = `${source.id}->${destination.id}:${portInfo.protocol}/${portInfo.port}`;
    if (seen.has(key)) return;
    seen.add(key);
    pairs.push({ source, destination, port: portInfo.port, protocol: portInfo.protocol });
  };
  for (const frontend of frontends) {
    for (const backend of backends) addPair(frontend, backend, primaryPodPort(backend));
  }
  for (const backend of backends) {
    for (const database of databases) addPair(backend, database, databasePort(database));
  }

  const usedNames = new Set<string>();
  pairs.sort((a, b) => `${a.source.id}->${a.destination.id}`.localeCompare(`${b.source.id}->${b.destination.id}`));
  let pairIndex = 0;
  for (const pair of pairs) {
    pairIndex++;
    let base = sanitizePolicyName(`allow-${pair.source.name}-to-${pair.destination.name}`);
    if (base.length > 44) base = base.slice(0, 44).replace(/-+$/g, '');
    let ingressName = `${base}-in`;
    let egressName = `${base}-out`;
    let suffix = 1;
    while (usedNames.has(`${pair.destination.namespace}/${ingressName}`)) {
      ingressName = `${base}-${pairIndex}-${suffix}-in`.slice(0, 63);
      suffix++;
    }
    usedNames.add(`${pair.destination.namespace}/${ingressName}`);
    let egressSuffix = 1;
    const egressBase = egressName;
    while (usedNames.has(`${pair.source.namespace}/${egressName}`)) {
      egressName = `${egressBase.slice(0, 52)}-${egressSuffix}`.slice(0, 63);
      egressSuffix++;
    }
    usedNames.add(`${pair.source.namespace}/${egressName}`);
    docs.push(allowIngressPolicy(pair.destination.namespace, ingressName, pair.destination, pair.source, pair.port, pair.protocol));
    docs.push(allowEgressPolicy(pair.source.namespace, egressName, pair.source, pair.destination, pair.port, pair.protocol));
  }

  return docs.join('\n---\n') + '\n';
}
