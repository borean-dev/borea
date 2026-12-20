export type Severity = 'critical' | 'high' | 'medium' | 'low';

export interface LabelSelectorRequirement {
  key: string;
  operator: 'In' | 'NotIn' | 'Exists' | 'DoesNotExist' | string;
  values?: string[];
}

export interface LabelSelector {
  matchLabels?: Record<string, string>;
  matchExpressions?: LabelSelectorRequirement[];
}

export interface NetworkPolicyPeer {
  podSelector?: LabelSelector;
  namespaceSelector?: LabelSelector;
  ipBlock?: { cidr: string; except?: string[] };
}

export interface NetworkPolicyPort {
  protocol?: string;
  port?: number | string;
  endPort?: number;
}

export interface NetworkPolicyIngressRule {
  from?: NetworkPolicyPeer[];
  ports?: NetworkPolicyPort[];
}

export interface NetworkPolicyEgressRule {
  to?: NetworkPolicyPeer[];
  ports?: NetworkPolicyPort[];
}

export interface NetworkPolicySpec {
  podSelector?: LabelSelector;
  policyTypes?: string[];
  ingress?: NetworkPolicyIngressRule[];
  egress?: NetworkPolicyEgressRule[];
}

export interface K8sMetadata {
  name?: string;
  namespace?: string;
  labels?: Record<string, string>;
  annotations?: Record<string, string>;
}

export interface ContainerPort {
  name?: string;
  containerPort?: number;
  protocol?: string;
}

export interface K8sResource {
  apiVersion?: string;
  kind?: string;
  metadata?: K8sMetadata;
  spec?: Record<string, unknown>;
  items?: unknown[];
  [key: string]: unknown;
}

export interface NetworkPolicyResource extends K8sResource {
  kind: 'NetworkPolicy';
  metadata: K8sMetadata & { name: string };
  spec: NetworkPolicySpec;
}

export interface PodPort {
  name?: string;
  port: number;
  protocol: 'TCP' | 'UDP' | 'SCTP';
  declared: boolean;
}

export interface PodInfo {
  id: string;
  name: string;
  namespace: string;
  labels: Record<string, string>;
  ports: PodPort[];
  ip?: string;
  kind: string;
  raw?: K8sResource;
}

export interface Cluster {
  namespaces: Map<string, Record<string, string>>;
  pods: PodInfo[];
  policies: NetworkPolicyResource[];
  resources: K8sResource[];
}

export interface TrafficResult {
  allowed: boolean;
  ingressAllowed: boolean;
  egressAllowed: boolean;
  source: string;
  destination: string;
  namespaceSource: string;
  namespaceDestination: string;
  port: number;
  protocol: string;
  reason: string;
  ingressPolicies: string[];
  egressPolicies: string[];
}

export interface MatrixCell {
  source: string;
  destination: string;
  allowed: boolean;
  ingressAllowed: boolean;
  egressAllowed: boolean;
  port: number;
  protocol: string;
  reason: string;
}

export interface ReachabilityMatrix {
  pods: { id: string; name: string; namespace: string; labels: Record<string, string>; port: number; protocol: string }[];
  cells: MatrixCell[];
}

export interface Finding {
  id: string;
  ruleId: string;
  severity: Severity;
  title: string;
  message: string;
  namespace?: string;
  resource?: string;
  policy?: string;
  remediation: string;
  docs: string;
  evidence?: Record<string, unknown>;
}

export interface RuleDefinition {
  id: string;
  slug: string;
  title: string;
  severity: Severity;
  category: string;
  summary: string;
  whyItMatters: string;
  remediation: string;
  badYaml: string;
  goodYaml: string;
  fixExplanation: string;
}

export interface AuditResult {
  findings: Finding[];
  summary: Record<Severity, number> & { total: number };
  matrix: ReachabilityMatrix;
  hardenedYaml: string;
  markdown: string;
  sarif: Record<string, unknown>;
  annotations: string[];
  podCount: number;
  policyCount: number;
  namespaceCount: number;
}
