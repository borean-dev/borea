import type { Cluster, Finding, NetworkPolicyEgressRule, NetworkPolicyIngressRule, NetworkPolicyPeer, NetworkPolicyPort, NetworkPolicyResource, PodInfo, Severity } from './types.ts';
import { RULES_BY_ID } from './rule-defs.ts';
import { cidrContains, selectorMatches } from './selectors.ts';
import { checkPodLimit, effectivePolicyTypes, evaluateTraffic, hasDefaultDeny, peerListMatches, policySelectsPod, portsMatch } from './reachability.ts';
import { databasePort, isDatabasePod, isFrontendPod } from './classify.ts';

const SEVERITY_RANK: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3 };
const SYSTEM_NAMESPACES = new Set(['kube-system', 'kube-public', 'kube-node-lease']);

function policyRef(policy: NetworkPolicyResource): string {
  return `${policy.metadata.namespace ?? 'default'}/${policy.metadata.name}`;
}

function ruleFinding(ruleId: string, key: string, fields: Omit<Finding, 'id' | 'ruleId' | 'severity' | 'title' | 'docs'> & { severity?: Severity }): Finding {
  const def = RULES_BY_ID.get(ruleId);
  if (!def) throw new Error(`Unknown rule ${ruleId}`);
  return {
    id: `${ruleId}:${key}`,
    ruleId,
    severity: fields.severity ?? def.severity,
    title: def.title,
    message: fields.message,
    namespace: fields.namespace,
    resource: fields.resource,
    policy: fields.policy,
    remediation: fields.remediation ?? def.remediation,
    docs: `/rules/${def.slug}`,
    evidence: fields.evidence,
  };
}

function isEmptyObject(value: unknown): value is Record<string, never> {
  return value !== null && typeof value === 'object' && !Array.isArray(value) && Object.keys(value as object).length === 0;
}

function peersOf(rule: NetworkPolicyIngressRule | NetworkPolicyEgressRule, direction: 'ingress' | 'egress'): NetworkPolicyPeer[] | undefined {
  return direction === 'ingress' ? (rule as NetworkPolicyIngressRule).from : (rule as NetworkPolicyEgressRule).to;
}

function rulesOf(policy: NetworkPolicyResource, direction: 'ingress' | 'egress'): (NetworkPolicyIngressRule | NetworkPolicyEgressRule)[] {
  const raw = direction === 'ingress' ? policy.spec.ingress : policy.spec.egress;
  return Array.isArray(raw) ? raw : [];
}

const DNS_PROBE: PodInfo = {
  id: 'kube-system/kube-dns',
  name: 'kube-dns',
  namespace: 'kube-system',
  labels: { 'k8s-app': 'kube-dns', 'kubernetes.io/metadata.name': 'kube-system', app: 'kube-dns' },
  ports: [
    { name: 'dns', port: 53, protocol: 'UDP', declared: true },
    { name: 'dns-tcp', port: 53, protocol: 'TCP', declared: true },
  ],
  ip: '10.96.0.10',
  kind: 'Pod',
};

function policyAllowsDns(policy: NetworkPolicyResource, cluster: Cluster, protocol: 'UDP' | 'TCP'): boolean {
  const ns = policy.metadata.namespace ?? 'default';
  for (const rule of rulesOf(policy, 'egress')) {
    if (!peerListMatches(rule.to, ns, DNS_PROBE, cluster)) continue;
    if (!portsMatch(rule.ports, protocol, 53, DNS_PROBE)) continue;
    return true;
  }
  return false;
}

function peerHasOnlyPodSelector(peer: NetworkPolicyPeer): boolean {
  return peer.podSelector !== undefined && peer.namespaceSelector === undefined && peer.ipBlock === undefined;
}

function peerHasOnlyNamespaceSelector(peer: NetworkPolicyPeer): boolean {
  return peer.namespaceSelector !== undefined && peer.podSelector === undefined && peer.ipBlock === undefined;
}

export function auditCluster(cluster: Cluster): Finding[] {
  checkPodLimit(cluster);
  const findings: Finding[] = [];
  const byNamespace = new Map<string, PodInfo[]>();
  for (const pod of cluster.pods) {
    const list = byNamespace.get(pod.namespace) ?? [];
    list.push(pod);
    byNamespace.set(pod.namespace, list);
  }

  // NP001 / NP002 — default-deny baseline for workload namespaces.
  for (const ns of Array.from(byNamespace.keys()).sort()) {
    if (SYSTEM_NAMESPACES.has(ns)) continue;
    const pods = byNamespace.get(ns) ?? [];
    if (!hasDefaultDeny(cluster, ns, 'Ingress')) {
      findings.push(ruleFinding('NP001', `namespace/${ns}`, {
        namespace: ns,
        resource: `namespace/${ns}`,
        message: `Namespace "${ns}" has no default-deny ingress NetworkPolicy. ${pods.length} workload pod(s) accept ingress from any source unless another policy selects them.`,
        evidence: { pods: pods.map((p) => p.id) },
      }));
    }
    if (!hasDefaultDeny(cluster, ns, 'Egress')) {
      findings.push(ruleFinding('NP002', `namespace/${ns}`, {
        namespace: ns,
        resource: `namespace/${ns}`,
        message: `Namespace "${ns}" has no default-deny egress NetworkPolicy. ${pods.length} workload pod(s) can send traffic to any destination.`,
        evidence: { pods: pods.map((p) => p.id) },
      }));
    }
  }

  for (const policy of cluster.policies) {
    const ns = policy.metadata.namespace ?? 'default';
    const ref = policyRef(policy);

    // NP003 / NP004 — explicit empty rule object allows all.
    for (const direction of ['ingress', 'egress'] as const) {
      const ruleId = direction === 'ingress' ? 'NP003' : 'NP004';
      const rules = rulesOf(policy, direction);
      rules.forEach((rule, index) => {
        if (isEmptyObject(rule)) {
          findings.push(ruleFinding(ruleId, `${ref}:${direction}[${index}]`, {
            namespace: ns,
            policy: ref,
            resource: `networkpolicy/${policy.metadata.name}`,
            message: `NetworkPolicy "${ref}" contains an empty ${direction} rule ({}), which allows all ${direction === 'ingress' ? 'sources to all ports' : 'destinations on all ports'}.`,
            evidence: { direction, ruleIndex: index, policyTypes: effectivePolicyTypes(policy) },
          }));
        }
      });

      // NP005 + NP006 + NP011 + NP013 iterate rule peers and ports.
      rules.forEach((rule, ruleIndex) => {
        const peers = peersOf(rule, direction);
        const peerArray = Array.isArray(peers) ? peers : [];
        peerArray.forEach((peer, peerIndex) => {
          if (isEmptyObject(peer)) {
            findings.push(ruleFinding('NP005', `${ref}:${direction}[${ruleIndex}].peer[${peerIndex}]`, {
              namespace: ns,
              policy: ref,
              resource: `networkpolicy/${policy.metadata.name}`,
              message: `NetworkPolicy "${ref}" has an empty ${direction === 'ingress' ? 'from' : 'to'} peer ({}), which matches every pod in every namespace.`,
              evidence: { direction, ruleIndex, peerIndex },
            }));
          }
          if (peerHasOnlyPodSelector(peer)) {
            const otherPods = cluster.pods.filter(
              (pod) => pod.namespace !== ns && selectorMatches(peer.podSelector, pod.labels),
            );
            if (otherPods.length > 0) {
              findings.push(ruleFinding('NP013', `${ref}:${direction}[${ruleIndex}].peer[${peerIndex}]`, {
                namespace: ns,
                policy: ref,
                resource: `networkpolicy/${policy.metadata.name}`,
                message: `Peer in "${ref}" uses podSelector without namespaceSelector. It only matches pods in namespace "${ns}", while matching pod(s) exist in other namespace(s): ${otherPods.map((p) => p.id).join(', ')}. Cross-namespace traffic will not be allowed.`,
                evidence: { direction, ruleIndex, peerIndex, otherPods: otherPods.map((p) => p.id) },
              }));
            }
          }
          if (peer.ipBlock) {
            const cidr = String(peer.ipBlock.cidr ?? '').trim();
            if (cidr === '0.0.0.0/0') {
              const except = (Array.isArray(peer.ipBlock.except) ? peer.ipBlock.except : []).map(String);
              const excludesImds = except.some((entry) => cidrContains(entry.trim(), '169.254.169.254'));
              if (!excludesImds) {
                findings.push(ruleFinding('NP008', `${ref}:${direction}[${ruleIndex}].peer[${peerIndex}]`, {
                  namespace: ns,
                  policy: ref,
                  resource: `networkpolicy/${policy.metadata.name}`,
                  message: `NetworkPolicy "${ref}" allows ipBlock 0.0.0.0/0 without excluding 169.254.169.254/32. Pods can reach cloud instance metadata (IMDS) and steal credentials.`,
                  evidence: { direction, ruleIndex, peerIndex, cidr, except },
                }));
              }
            }
          }
        });

        const hasOnlyPod = peerArray.some(peerHasOnlyPodSelector);
        const hasOnlyNamespace = peerArray.some(peerHasOnlyNamespaceSelector);
        if (hasOnlyPod && hasOnlyNamespace) {
          findings.push(ruleFinding('NP006', `${ref}:${direction}[${ruleIndex}]`, {
            namespace: ns,
            policy: ref,
            resource: `networkpolicy/${policy.metadata.name}`,
            message: `NetworkPolicy "${ref}" splits podSelector and namespaceSelector into separate ${direction === 'ingress' ? 'from' : 'to'} list items. Kubernetes ORs list items, so the result is broader than the intended AND.`,
            evidence: { direction, ruleIndex, peerCount: peerArray.length },
          }));
        }

        // NP011 — ports omitted on a non-empty allow rule, or a port entry without port.
        const keys = Object.keys(rule as object);
        const portsAbsent = rule.ports === undefined || (Array.isArray(rule.ports) && rule.ports.length === 0);
        if (keys.length > 0 && portsAbsent) {
          findings.push(ruleFinding('NP011', `${ref}:${direction}[${ruleIndex}]`, {
            namespace: ns,
            policy: ref,
            resource: `networkpolicy/${policy.metadata.name}`,
            message: `NetworkPolicy "${ref}" has a ${direction} allow rule without ports. All ports and protocols are open to the allowed peer(s).`,
            evidence: { direction, ruleIndex },
          }));
        } else if (Array.isArray(rule.ports)) {
          rule.ports.forEach((portRule: NetworkPolicyPort, portIndex: number) => {
            if (portRule && typeof portRule === 'object' && (portRule.port === undefined || portRule.port === null)) {
              findings.push(ruleFinding('NP011', `${ref}:${direction}[${ruleIndex}].port[${portIndex}]`, {
                namespace: ns,
                policy: ref,
                resource: `networkpolicy/${policy.metadata.name}`,
                message: `NetworkPolicy "${ref}" has a port entry with protocol ${String(portRule.protocol ?? 'TCP')} but no port, opening every port for that protocol.`,
                evidence: { direction, ruleIndex, portIndex },
              }));
            }
          });
        }
      });
    }

    // NP010 — policyTypes omitted.
    if (!Array.isArray(policy.spec.policyTypes) || policy.spec.policyTypes.length === 0) {
      const inferredPolicyTypes = effectivePolicyTypes(policy);
      findings.push(ruleFinding('NP010', ref, {
        namespace: ns,
        policy: ref,
        resource: `networkpolicy/${policy.metadata.name}`,
        message: `NetworkPolicy "${ref}" omits policyTypes. Kubernetes infers [${inferredPolicyTypes.join(', ')}], which is an easy-to-miss defaulting trap.`,
        evidence: { inferredPolicyTypes },
      }));
    }

    // NP012 — selector matches zero pods. Only evaluate when the namespace has
    // pods in the supplied manifests; policy-only bundles cannot prove orphanhood.
    const selected = cluster.pods.filter((pod) => policySelectsPod(policy, pod));
    if ((byNamespace.get(ns)?.length ?? 0) > 0 && selected.length === 0) {
      findings.push(ruleFinding('NP012', ref, {
        namespace: ns,
        policy: ref,
        resource: `networkpolicy/${policy.metadata.name}`,
        message: `NetworkPolicy "${ref}" selects zero pods in namespace "${ns}". The selector is an orphan or contains a typo, so the policy protects nothing.`,
        evidence: { podSelector: policy.spec.podSelector ?? {} },
      }));
    }
  }

  // NP007 — union of egress policies selecting a pod leaves DNS blocked.
  const dnsIssues = new Map<string, { policy: NetworkPolicyResource; pods: Set<string>; missing: Set<string> }>();
  for (const pod of cluster.pods) {
    const egressPolicies = cluster.policies.filter(
      (p) => (p.metadata.namespace ?? 'default') === pod.namespace
        && effectivePolicyTypes(p).includes('Egress')
        && policySelectsPod(p, pod),
    );
    if (egressPolicies.length === 0) continue;
    const missing: string[] = [];
    for (const protocol of ['UDP', 'TCP'] as const) {
      if (!egressPolicies.some((p) => policyAllowsDns(p, cluster, protocol))) missing.push(protocol);
    }
    if (missing.length === 0) continue;
    const primary = egressPolicies[0];
    const key = policyRef(primary);
    const entry = dnsIssues.get(key) ?? { policy: primary, pods: new Set<string>(), missing: new Set<string>() };
    entry.pods.add(pod.id);
    for (const p of missing) entry.missing.add(p);
    dnsIssues.set(key, entry);
  }
  for (const [key, issue] of dnsIssues) {
    const ns = issue.policy.metadata.namespace ?? 'default';
    const missing = Array.from(issue.missing).sort();
    findings.push(ruleFinding('NP007', key, {
      namespace: ns,
      policy: key,
      resource: `networkpolicy/${issue.policy.metadata.name}`,
      message: `Egress isolation in "${key}" blocks cluster DNS for ${Array.from(issue.pods).sort().join(', ')}. Missing allowed protocol(s) to kube-dns port 53: ${missing.join(', ')}.`,
      evidence: { pods: Array.from(issue.pods).sort(), missingProtocols: missing, dnsIp: '10.96.0.10' },
    }));
  }

  // NP009 — frontend/public tier can reach database tier.
  for (const source of cluster.pods) {
    if (!isFrontendPod(source)) continue;
    for (const destination of cluster.pods) {
      if (!isDatabasePod(destination)) continue;
      if (source.id === destination.id) continue;
      const portInfo = databasePort(destination);
      const traffic = evaluateTraffic(cluster, source, destination, portInfo);
      if (traffic.allowed) {
        findings.push(ruleFinding('NP009', `${source.id}->${destination.id}`, {
          namespace: source.namespace,
          resource: `${source.id} -> ${destination.id}`,
          message: `Frontend/public pod "${source.id}" can reach database pod "${destination.id}" on ${portInfo.protocol}/${portInfo.port}. Database traffic should be restricted to the backend/API tier.`,
          evidence: {
            source: source.id,
            destination: destination.id,
            port: portInfo.port,
            protocol: portInfo.protocol,
            reason: traffic.reason,
          },
        }));
      }
    }
  }

  // NP014 — kube-system has unrestricted ingress.
  if (cluster.namespaces.has('kube-system') && !hasDefaultDeny(cluster, 'kube-system', 'Ingress')) {
    findings.push(ruleFinding('NP014', 'namespace/kube-system', {
      namespace: 'kube-system',
      resource: 'namespace/kube-system',
      message: 'kube-system has no default-deny ingress NetworkPolicy. Control-plane and DNS add-on pods can be reached by arbitrary workloads.',
      evidence: { pods: cluster.pods.filter((p) => p.namespace === 'kube-system').map((p) => p.id) },
    }));
  }

  findings.sort((a, b) => (
    SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity]
    || a.ruleId.localeCompare(b.ruleId)
    || a.id.localeCompare(b.id)
  ));
  return findings;
}

export function summarizeFindings(findings: Finding[]): Record<Severity, number> & { total: number } {
  const summary: Record<Severity, number> & { total: number } = { critical: 0, high: 0, medium: 0, low: 0, total: findings.length };
  for (const f of findings) summary[f.severity]++;
  return summary;
}

export { SEVERITY_RANK };
