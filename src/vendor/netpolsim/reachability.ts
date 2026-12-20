import type { Cluster, LabelSelector, MatrixCell, NetworkPolicyIngressRule, NetworkPolicyEgressRule, NetworkPolicyPeer, NetworkPolicyPort, NetworkPolicyResource, PodInfo, ReachabilityMatrix, TrafficResult } from './types.ts';
import { ipBlockMatches, selectorMatches } from './selectors.ts';
import { primaryPodPort } from './cluster.ts';

const MAX_AUDIT_PODS = 120;

export class PodLimitError extends Error {}

export function checkPodLimit(cluster: Cluster): void {
  if (cluster.pods.length > MAX_AUDIT_PODS) {
    throw new PodLimitError(`Audit limit is ${MAX_AUDIT_PODS} pods; received ${cluster.pods.length}. Split the manifests into smaller groups.`);
  }
}

export function effectivePolicyTypes(policy: NetworkPolicyResource): string[] {
  const declared = Array.isArray(policy.spec.policyTypes) ? policy.spec.policyTypes.filter((t) => typeof t === 'string') : [];
  if (declared.length > 0) {
    const types: string[] = [];
    for (const raw of declared) {
      const lower = raw.toLowerCase();
      if (lower === 'ingress' && !types.includes('Ingress')) types.push('Ingress');
      if (lower === 'egress' && !types.includes('Egress')) types.push('Egress');
    }
    return types;
  }
  return Array.isArray(policy.spec.egress) && policy.spec.egress.length > 0 ? ['Ingress', 'Egress'] : ['Ingress'];
}

export function policySelectsPod(policy: NetworkPolicyResource, pod: PodInfo): boolean {
  if ((policy.metadata.namespace ?? 'default') !== pod.namespace) return false;
  const selector = policy.spec.podSelector ?? {};
  return selectorMatches(selector, pod.labels);
}

export function namespaceMatchesSelector(cluster: Cluster, namespace: string, selector: LabelSelector | undefined): boolean {
  if (!selector) return false;
  const labels = cluster.namespaces.get(namespace) ?? { 'kubernetes.io/metadata.name': namespace };
  return selectorMatches(selector, labels);
}

function peerMatches(peer: NetworkPolicyPeer, policyNamespace: string, pod: PodInfo, cluster: Cluster): boolean {
  if (!peer || typeof peer !== 'object') return false;
  if (peer.ipBlock) {
    return ipBlockMatches(peer.ipBlock.cidr, peer.ipBlock.except, pod.ip);
  }
  const hasNamespaceSelector = peer.namespaceSelector !== undefined;
  const hasPodSelector = peer.podSelector !== undefined;
  if (!hasNamespaceSelector && !hasPodSelector) return true;
  if (hasNamespaceSelector) {
    if (!namespaceMatchesSelector(cluster, pod.namespace, peer.namespaceSelector)) return false;
    if (hasPodSelector && !selectorMatches(peer.podSelector, pod.labels)) return false;
    return true;
  }
  // A podSelector without a namespaceSelector only selects pods in the
  // NetworkPolicy's own namespace.
  if (pod.namespace !== policyNamespace) return false;
  return selectorMatches(peer.podSelector, pod.labels);
}

export function peerListMatches(peers: NetworkPolicyPeer[] | undefined, policyNamespace: string, pod: PodInfo, cluster: Cluster): boolean {
  if (peers === undefined) return true;
  if (!Array.isArray(peers) || peers.length === 0) return true;
  return peers.some((peer) => peerMatches(peer, policyNamespace, pod, cluster));
}

export function portsMatch(ports: NetworkPolicyPort[] | undefined, protocol: string, port: number, destinationPod: PodInfo): boolean {
  if (ports === undefined) return true;
  if (!Array.isArray(ports) || ports.length === 0) return true;
  const wantedProtocol = protocol.toUpperCase();
  for (const p of ports) {
    if (!p || typeof p !== 'object') continue;
    const ruleProtocol = (p.protocol ?? 'TCP').toUpperCase();
    if (ruleProtocol !== wantedProtocol) continue;
    if (p.port === undefined || p.port === null) return true;
    let start: number | null = null;
    if (typeof p.port === 'number' && Number.isInteger(p.port)) {
      start = p.port;
    } else if (typeof p.port === 'string') {
      if (/^\d+$/.test(p.port)) {
        start = Number(p.port);
      } else {
        const named = destinationPod.ports.find((dp) => dp.name === p.port);
        if (named && named.protocol === wantedProtocol && named.port === port) return true;
        continue;
      }
    }
    if (start === null) continue;
    if (p.endPort !== undefined && p.endPort !== null) {
      const end = Number(p.endPort);
      if (Number.isInteger(end) && port >= start && port <= end) return true;
    } else if (port === start) {
      return true;
    }
  }
  return false;
}

function directionRules(policy: NetworkPolicyResource, direction: 'ingress' | 'egress'): (NetworkPolicyIngressRule | NetworkPolicyEgressRule)[] {
  const raw = direction === 'ingress' ? policy.spec.ingress : policy.spec.egress;
  return Array.isArray(raw) ? raw : [];
}

function policyAllowsTraffic(
  policy: NetworkPolicyResource,
  direction: 'ingress' | 'egress',
  peerPod: PodInfo,
  port: number,
  protocol: string,
  destinationPod: PodInfo,
  cluster: Cluster,
): boolean {
  const policyNamespace = policy.metadata.namespace ?? 'default';
  for (const rule of directionRules(policy, direction)) {
    if (!rule || typeof rule !== 'object') continue;
    const peers = direction === 'ingress' ? (rule as NetworkPolicyIngressRule).from : (rule as NetworkPolicyEgressRule).to;
    if (!peerListMatches(peers, policyNamespace, peerPod, cluster)) continue;
    if (!portsMatch(rule.ports, protocol, port, destinationPod)) continue;
    return true;
  }
  return false;
}

function findPod(cluster: Cluster, ref: PodInfo | string): PodInfo {
  if (typeof ref !== 'string') return ref;
  const direct = cluster.pods.find((p) => p.id === ref);
  if (direct) return direct;
  const byName = cluster.pods.filter((p) => p.name === ref);
  if (byName.length === 1) return byName[0];
  throw new Error(`Pod not found: ${ref}`);
}

export function evaluateTraffic(
  cluster: Cluster,
  sourceRef: PodInfo | string,
  destinationRef: PodInfo | string,
  options: { port?: number; protocol?: string } = {},
): TrafficResult {
  const source = findPod(cluster, sourceRef);
  const destination = findPod(cluster, destinationRef);
  const fallback = options.port === undefined ? primaryPodPort(destination) : undefined;
  const port = fallback ? fallback.port : Number(options.port);
  const protocol = (options.protocol ?? fallback?.protocol ?? 'TCP').toUpperCase();
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error(`Invalid port: ${String(options.port)}`);

  if (source.id === destination.id) {
    return {
      allowed: true,
      ingressAllowed: true,
      egressAllowed: true,
      source: source.id,
      destination: destination.id,
      namespaceSource: source.namespace,
      namespaceDestination: destination.namespace,
      port,
      protocol,
      reason: 'loopback to self',
      ingressPolicies: [],
      egressPolicies: [],
    };
  }

  const egressPolicies = cluster.policies.filter(
    (p) => (p.metadata.namespace ?? 'default') === source.namespace
      && effectivePolicyTypes(p).includes('Egress')
      && policySelectsPod(p, source),
  );
  let egressAllowed = egressPolicies.length === 0;
  if (!egressAllowed) {
    egressAllowed = egressPolicies.some((p) => policyAllowsTraffic(p, 'egress', destination, port, protocol, destination, cluster));
  }

  const ingressPolicies = cluster.policies.filter(
    (p) => (p.metadata.namespace ?? 'default') === destination.namespace
      && effectivePolicyTypes(p).includes('Ingress')
      && policySelectsPod(p, destination),
  );
  let ingressAllowed = ingressPolicies.length === 0;
  if (!ingressAllowed) {
    ingressAllowed = ingressPolicies.some((p) => policyAllowsTraffic(p, 'ingress', source, port, protocol, destination, cluster));
  }

  const allowed = egressAllowed && ingressAllowed;
  let reason: string;
  if (allowed) {
    reason = egressPolicies.length === 0 && ingressPolicies.length === 0
      ? 'allowed: neither endpoint is isolated for this direction'
      : egressPolicies.length === 0
        ? 'allowed: egress not isolated; ingress policy permits'
        : ingressPolicies.length === 0
          ? 'allowed: ingress not isolated; egress policy permits'
          : 'allowed: egress and ingress policies permit';
  } else if (!egressAllowed && !ingressAllowed) {
    reason = `blocked: egress (${source.namespace}) and ingress (${destination.namespace}) policies deny`;
  } else if (!egressAllowed) {
    reason = `blocked: egress policy in namespace ${source.namespace} denies ${protocol}/${port}`;
  } else {
    reason = `blocked: ingress policy in namespace ${destination.namespace} denies ${protocol}/${port}`;
  }

  return {
    allowed,
    ingressAllowed,
    egressAllowed,
    source: source.id,
    destination: destination.id,
    namespaceSource: source.namespace,
    namespaceDestination: destination.namespace,
    port,
    protocol,
    reason,
    ingressPolicies: ingressPolicies.map((p) => `${p.metadata.namespace}/${p.metadata.name}`),
    egressPolicies: egressPolicies.map((p) => `${p.metadata.namespace}/${p.metadata.name}`),
  };
}

export function reachabilityMatrix(cluster: Cluster, options: { port?: number; protocol?: string } = {}): ReachabilityMatrix {
  checkPodLimit(cluster);
  const pods = cluster.pods.map((pod) => {
    const primary = primaryPodPort(pod);
    return {
      id: pod.id,
      name: pod.name,
      namespace: pod.namespace,
      labels: { ...pod.labels },
      port: options.port ?? primary.port,
      protocol: (options.protocol ?? primary.protocol).toUpperCase(),
    };
  });
  const cells: MatrixCell[] = [];
  for (const source of cluster.pods) {
    for (let i = 0; i < cluster.pods.length; i++) {
      const destination = cluster.pods[i];
      const { port, protocol } = pods[i];
      const result = evaluateTraffic(cluster, source, destination, pods[i]);
      cells.push({
        source: source.id,
        destination: destination.id,
        allowed: result.allowed,
        ingressAllowed: result.ingressAllowed,
        egressAllowed: result.egressAllowed,
        port,
        protocol,
        reason: result.reason,
      });
    }
  }
  return { pods, cells };
}

export function isDefaultDenyPolicy(policy: NetworkPolicyResource, direction: 'Ingress' | 'Egress'): boolean {
  const types = effectivePolicyTypes(policy);
  if (!types.includes(direction)) return false;
  const selector = policy.spec.podSelector ?? {};
  const labels = selector.matchLabels ?? {};
  const expressions = selector.matchExpressions ?? [];
  if (Object.keys(labels).length !== 0 || expressions.length !== 0) return false;
  const rules = direction === 'Ingress' ? policy.spec.ingress : policy.spec.egress;
  return rules == null || (Array.isArray(rules) && rules.length === 0);
}

export function hasDefaultDeny(cluster: Cluster, namespace: string, direction: 'Ingress' | 'Egress'): boolean {
  return cluster.policies.some(
    (p) => (p.metadata.namespace ?? 'default') === namespace && isDefaultDenyPolicy(p, direction),
  );
}
