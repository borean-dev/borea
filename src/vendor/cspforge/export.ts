import type { AuditResult, ComplianceCheckRecord, Finding } from './types.ts';

const FORMULA_START = /^[=+\-@\t\r]/;
const FORMULA_AFTER_SPACE = /^[ \u00a0]+[=+\-@]/;

export function csvCell(value: string | number | bigint | null | undefined): string {
  let text = value === null || value === undefined ? '' : String(value);
  if (FORMULA_START.test(text) || FORMULA_AFTER_SPACE.test(text)) text = `'${text}`;
  if (/[",\r\n\t]/.test(text) || /^[\s]|[\s]$/.test(text)) {
    return `"${text.replace(/"/g, '""')}"`;
  }
  return text;
}

function csvRow(values: (string | number | bigint | null | undefined)[]): string {
  return values.map(csvCell).join(',');
}

function findingRow(item: Finding): (string | number)[] {
  return [
    item.ruleId,
    item.severity,
    item.title,
    item.directive ?? '',
    item.message,
    item.evidence ?? '',
    item.remediation,
    item.reference,
    item.waived ? 'yes' : 'no',
  ];
}

export function exportFindingsCSV(result: AuditResult): string {
  const lines = [
    csvRow([
      'Rule ID',
      'Severity',
      'Title',
      'Directive',
      'Message',
      'Evidence',
      'Remediation',
      'Reference',
      'Waived',
    ]),
  ];
  if (result.findings.length === 0) {
    lines.push(
      csvRow([
        'NONE',
        'info',
        'No findings',
        '',
        `Grade ${result.grade.letter} (${result.grade.score}/100)`,
        '',
        '',
        '',
        'no',
      ]),
    );
  } else {
    for (const item of result.findings) lines.push(csvRow(findingRow(item)));
  }
  return `${lines.join('\r\n')}\r\n`;
}

export function exportComplianceCSV(
  records: ComplianceCheckRecord[],
  meta: { workspaceName?: string; generatedAt?: Date } = {},
): string {
  const workspace = meta.workspaceName ?? '';
  const lines = [
    csvRow([
      'Workspace',
      'Check ID',
      'Created At',
      'App',
      'Kind',
      'Grade',
      'Score',
      'Rule ID',
      'Severity',
      'Title',
      'Directive',
      'Message',
      'Evidence',
      'Remediation',
      'Waived',
    ]),
  ];
  for (const record of records) {
    const created = new Date(record.createdAt).toISOString();
    if (record.audit.findings.length === 0) {
      lines.push(
        csvRow([
          workspace,
          record.id,
          created,
          record.appName ?? '',
          record.kind,
          record.grade,
          record.score,
          '',
          '',
          'No findings',
          '',
          '',
          '',
          '',
          'no',
        ]),
      );
      continue;
    }
    for (const item of record.audit.findings) {
      lines.push(
        csvRow([
          workspace,
          record.id,
          created,
          record.appName ?? '',
          record.kind,
          record.grade,
          record.score,
          item.ruleId,
          item.severity,
          item.title,
          item.directive ?? '',
          item.message,
          item.evidence ?? '',
          item.remediation,
          item.waived ? 'yes' : 'no',
        ]),
      );
    }
  }
  if (records.length === 0) {
    const generated = (meta.generatedAt ?? new Date()).toISOString();
    lines.push(
      csvRow([
        workspace,
        '',
        generated,
        '',
        'summary',
        '',
        '',
        '',
        '',
        'No checks recorded yet',
        '',
        '',
        '',
        '',
        'no',
      ]),
    );
  }
  return `${lines.join('\r\n')}\r\n`;
}

export const exportAuditCSV = exportFindingsCSV;
export const exportCSV = exportFindingsCSV;
