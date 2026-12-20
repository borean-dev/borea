import { cloud } from './cloud.ts';
import { terraform } from './terraform.ts';
import { evaluate, type Finding } from './rules.ts';
import type { Change, Document, Permission } from './model.ts';

export { rules, rulePath, severities, type Severity, type Finding } from './rules.ts';
export { render, formats, type Format } from './report.ts';

export interface Audit {
  format: Document['format'];
  scanned: number;
  findings: Finding[];
  summary: { critical: number; high: number; medium: number; low: number };
}

function parse(input: string) {
  if (!input.trim()) throw new Error('Provide Terraform, AWS CLI JSON or a CloudFormation template');
  return /^\s*[{[]/.test(input) || /^Resources\s*:/m.test(input) ? cloud(input) : terraform(input);
}

export function audit(input: string): Audit {
  const doc = parse(input);
  const result: Audit = { format: doc.format, scanned: doc.permissions.length, findings: [],
    summary: { critical: 0, high: 0, medium: 0, low: 0 } };
  for (const permission of doc.permissions) evaluate(permission, finding => {
    result.findings.push(finding);
    result.summary[finding.severity]++;
  });
  return result;
}

export function harden(input: string) {
  const doc = parse(input);
  const changes = new Map<Permission, Change>();
  for (const permission of doc.permissions) evaluate(permission, finding => {
    if (finding.id !== 'SG011') changes.set(permission, 'remove');
    else if (!changes.has(permission)) changes.set(permission, 'describe');
  });
  return doc.rewrite(changes);
}
