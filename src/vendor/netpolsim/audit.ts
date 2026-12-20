import type { AuditResult, Cluster, Finding, ReachabilityMatrix, TrafficResult } from './types.ts';
import { loadCluster } from './cluster.ts';
import { auditCluster, summarizeFindings } from './rules.ts';
import { evaluateTraffic, reachabilityMatrix } from './reachability.ts';
import { generateHardenedYaml } from './hardened.ts';
import { toGitHubAnnotations, toMarkdownReport, toSarif } from './report.ts';

export function auditClusterModel(cluster: Cluster, options: { artifact?: string; version?: string } = {}): AuditResult {
  const findings = auditCluster(cluster);
  const summary = summarizeFindings(findings);
  const matrix = reachabilityMatrix(cluster);
  const hardenedYaml = generateHardenedYaml(cluster);
  const base = {
    findings,
    summary,
    matrix,
    hardenedYaml,
    podCount: cluster.pods.length,
    policyCount: cluster.policies.length,
    namespaceCount: cluster.namespaces.size,
  };
  return {
    ...base,
    markdown: toMarkdownReport(base),
    sarif: toSarif(findings, options),
    annotations: toGitHubAnnotations(findings, options),
  };
}

export function auditYaml(yaml: string, options: { artifact?: string; version?: string } = {}): AuditResult {
  const cluster = loadCluster(yaml);
  return auditClusterModel(cluster, options);
}

export function simulateYaml(
  yaml: string,
  options: { source?: string; destination?: string; port?: number; protocol?: string } = {},
): { matrix: ReachabilityMatrix; traffic?: TrafficResult; findings: Finding[] } {
  const cluster = loadCluster(yaml);
  const matrix = reachabilityMatrix(cluster, { port: options.port, protocol: options.protocol });
  const findings = auditCluster(cluster);
  if (options.source && options.destination) {
    return {
      matrix,
      traffic: evaluateTraffic(cluster, options.source, options.destination, { port: options.port, protocol: options.protocol }),
      findings,
    };
  }
  return { matrix, findings };
}
