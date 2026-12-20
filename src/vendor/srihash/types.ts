export type Severity = 'critical' | 'high' | 'medium' | 'low';
export type GradeLetter = 'A' | 'B' | 'C' | 'D' | 'F';

export interface RuleMetadata {
  id: string;
  slug: string;
  title: string;
  severity: Severity;
  category: string;
  summary: string;
  remediation: string;
  cwe: string;
  pci: string;
  reference: string;
}

export interface Finding {
  id: string;
  ruleId: string;
  slug: string;
  title: string;
  severity: Severity;
  category: string;
  line: number;
  tag: string;
  message: string;
  evidence?: string;
  remediation: string;
  reference: string;
  pci: string;
  cwe: string;
  waived?: boolean;
  waiverReason?: string;
}

export type IntegrityStatus =
  | 'valid-strong'
  | 'valid-sha256'
  | 'weak'
  | 'malformed'
  | 'missing';

export interface ExternalAsset {
  url: string;
  host: string;
  tag: 'script' | 'link';
  rel: string;
  line: number;
  pinned: boolean;
  integrity: string | null;
  algorithms: string[];
  integrityStatus: IntegrityStatus;
  crossorigin: string | null;
  approvedHost: boolean;
}

export interface FindingCounts {
  critical: number;
  high: number;
  medium: number;
  low: number;
  total: number;
}

export interface GradeResult {
  letter: GradeLetter;
  score: number;
  label: string;
}

export interface AuditInputSummary {
  kind: 'html';
  bytes: number;
  lines: number;
  tagsScanned: number;
  paymentPage: boolean;
  allowedHosts: string[];
}

export interface PatchNote {
  code: string;
  message: string;
}

export interface PatchResult {
  html: string;
  changed: boolean;
  applied: number;
  notes: PatchNote[];
  hashes: Record<string, string>;
}

export interface AuditResult {
  input: AuditInputSummary;
  inventory: ExternalAsset[];
  findings: Finding[];
  counts: FindingCounts;
  grade: GradeResult;
  patchedHtml: string;
  patchNotes: PatchNote[];
  hashes: Record<string, string>;
}

export interface AuditOptions {
  allowedHosts?: string[];
  paymentPage?: boolean;
  patch?: PatchOptions;
}

export interface PatchOptions {
  assets?: Record<string, string>;
  rewrites?: Record<string, string>;
  allowedHosts?: string[];
  algorithm?: 'sha384' | 'sha512';
  nonce?: string;
}

export interface ComplianceScanRecord {
  id: string;
  siteId?: string | null;
  siteName?: string | null;
  kind: string;
  grade: string;
  score: number;
  findingsCount: number;
  createdAt: number;
  audit: AuditResult;
}

export function asObject(value: unknown): Record<string, unknown> | null {
  return value && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

export class InputError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'InputError';
  }
}
