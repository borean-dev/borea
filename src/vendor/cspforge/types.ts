export type Severity = 'critical' | 'high' | 'medium' | 'low';
export type GradeLetter = 'A' | 'B' | 'C' | 'D' | 'F';

export type TokenKind = 'keyword' | 'nonce' | 'hash' | 'scheme' | 'host' | 'wildcard' | 'other';

export interface CspToken {
  raw: string;
  /** Unquoted source value, preserving original case. */
  value: string;
  /** Lowercase form used for keyword, scheme and host comparison. */
  lower: string;
  kind: TokenKind;
  quoted: boolean;
  quote?: "'" | '"';
}

export interface ParsedDirective {
  name: string;
  rawName: string;
  values: string[];
  tokens: CspToken[];
  index: number;
  /** True when this is a later duplicate ignored by the browser. */
  duplicate: boolean;
}

export interface DuplicateDirective {
  name: string;
  first: ParsedDirective;
  ignored: ParsedDirective;
  policyIndex: number;
}

export interface ParsedPolicy {
  raw: string;
  directives: ParsedDirective[];
  map: Record<string, ParsedDirective>;
  duplicates: DuplicateDirective[];
  invalidSegments: string[];
}

export interface ParsedCsp {
  raw: string;
  policies: ParsedPolicy[];
  /** Effective first-occurrence directives from the primary policy. */
  directives: Record<string, ParsedDirective>;
  duplicates: DuplicateDirective[];
  hasPolicy: boolean;
}

export interface RuleMetadata {
  id: string;
  code: string;
  slug: string;
  title: string;
  severity: Severity;
  category: string;
  summary: string;
  remediation: string;
  cwe: string;
  reference: string;
}

export interface Finding {
  id: string;
  ruleId: string;
  slug: string;
  title: string;
  severity: Severity;
  category: string;
  directive?: string;
  message: string;
  evidence?: string;
  remediation: string;
  reference: string;
  waived?: boolean;
  waiverReason?: string;
}

export type HeaderStatus = 'pass' | 'warn' | 'fail' | 'missing';

export interface HeaderCheck {
  header: string;
  key: string;
  present: boolean;
  value: string | null;
  status: HeaderStatus;
  summary: string;
  recommendation: string;
  /** Whether a non-pass status contributes to the overall score. */
  scored: boolean;
}

export interface HeaderAudit {
  headers: Record<string, string[]>;
  present: string[];
  cspHeaders: string[];
  cspReportOnly: string[];
  checks: HeaderCheck[];
  rawInputKind: 'header-block' | 'raw-policy' | 'object';
}

export interface GradeResult {
  letter: GradeLetter;
  score: number;
  label: string;
}

export interface FindingCounts {
  critical: number;
  high: number;
  medium: number;
  low: number;
  total: number;
}

export interface HardenedPolicy {
  nonce: string;
  policy: string;
  directives: { name: string; values: string[] }[];
  headers: Record<string, string>;
  headerBlock: string;
  notes: string[];
}

export interface AuditResult {
  input: {
    kind: 'header-block' | 'raw-policy' | 'object';
    cspHeaders: string[];
    headerNames: string[];
  };
  parsed: {
    policies: number;
    directives: { name: string; values: string[]; duplicate: boolean }[];
    duplicates: { directive: string; ignoredIndex: number; firstIndex: number }[];
    invalidSegments: string[];
  };
  headerChecks: HeaderCheck[];
  findings: Finding[];
  counts: FindingCounts;
  grade: GradeResult;
  hardened: HardenedPolicy;
}

export interface AuditOptions {
  nonce?: string;
  algorithm?: 'sha256' | 'sha384';
}

export interface StrictCspOptions {
  nonce?: string;
  nonceBytes?: number;
  scriptHashes?: string[];
  styleHashes?: string[];
  styleSrc?: string[];
  imgSrc?: string[];
  fontSrc?: string[];
  connectSrc?: string[];
  mediaSrc?: string[];
  frameSrc?: string[];
  formAction?: string[];
  frameAncestors?: string[];
  baseUri?: string[];
  objectSrc?: string[];
  reportUri?: string;
  reportTo?: string;
  upgradeInsecureRequests?: boolean;
  allowUnsafeInlineStyles?: boolean;
  includeTrustedTypes?: boolean;
  nonceBytesForStyle?: boolean;
}

export interface StrictCspResult {
  nonce: string;
  policy: string;
  headerValue: string;
  directives: { name: string; values: string[] }[];
  hashes: {
    scripts: string[];
    styles: string[];
  };
  headers: Record<string, string>;
  headerBlock: string;
  notes: string[];
}

export interface StrictFromScriptsOptions extends StrictCspOptions {
  scripts?: string[];
  styles?: string[];
  algorithm?: 'sha256' | 'sha384';
}

export interface AuditDiff {
  gradeBefore: GradeLetter;
  gradeAfter: GradeLetter;
  scoreBefore: number;
  scoreAfter: number;
  newFindings: Finding[];
  resolvedFindings: Finding[];
  persistentFindings: Finding[];
  changed: boolean;
}

export interface ComplianceCheckRecord {
  id: string;
  appId?: string | null;
  appName?: string | null;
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
