import type { AuditResult, ComplianceScanRecord, ExternalAsset, Finding } from './types.ts';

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
    String(item.line),
    item.tag,
    item.title,
    item.message,
    item.evidence ?? '',
    item.pci,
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
      'Line',
      'Tag',
      'Title',
      'Message',
      'Evidence',
      'PCI DSS',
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
        '1',
        '',
        'No findings',
        `Grade ${result.grade.letter} (${result.grade.score}/100)`,
        '',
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

function inventoryRow(asset: ExternalAsset): (string | number)[] {
  return [
    asset.tag,
    asset.rel,
    String(asset.line),
    asset.url,
    asset.host,
    asset.pinned ? 'yes' : 'no',
    asset.integrity ?? '',
    asset.algorithms.join(' '),
    asset.integrityStatus,
    asset.crossorigin ?? '',
    asset.approvedHost ? 'yes' : 'no',
  ];
}

export function exportInventoryCSV(result: AuditResult): string {
  const lines = [
    csvRow([
      'PCI DSS 4.0 Req 6.4.3 Script Inventory',
      'Tag',
      'Rel',
      'Line',
      'URL',
      'Host',
      'Pinned',
      'Integrity',
      'Algorithms',
      'Integrity Status',
      'Crossorigin',
      'Approved Host',
      'Payment Page',
    ]),
  ];
  for (const asset of result.inventory) {
    lines.push(csvRow(['yes', ...inventoryRow(asset), result.input.paymentPage ? 'yes' : 'no']));
  }
  if (result.inventory.length === 0) {
    lines.push(csvRow(['no', 'NONE', '', '1', '', '', '', '', '', '', '', '', result.input.paymentPage ? 'yes' : 'no']));
  }
  return `${lines.join('\r\n')}\r\n`;
}

export function exportComplianceCSV(
  records: ComplianceScanRecord[],
  meta: { workspaceName?: string; generatedAt?: Date } = {},
): string {
  const workspace = meta.workspaceName ?? '';
  const lines = [
    csvRow([
      'Workspace',
      'PCI DSS 4.0 Req 6.4.3 Script Inventory',
      'Scan ID',
      'Created At',
      'Site',
      'Kind',
      'Grade',
      'Score',
      'Tag',
      'Line',
      'URL',
      'Host',
      'Pinned',
      'Integrity Status',
      'Integrity',
      'Crossorigin',
      'Approved Host',
    ]),
  ];
  for (const record of records) {
    const created = new Date(record.createdAt).toISOString();
    if (record.audit.inventory.length === 0) {
      lines.push(
        csvRow([
          workspace,
          'inventory',
          record.id,
          created,
          record.siteName ?? '',
          record.kind,
          record.grade,
          String(record.score),
          '',
          '',
          '',
          '',
          '',
          '',
          '',
          '',
          '',
        ]),
      );
      continue;
    }
    for (const asset of record.audit.inventory) {
      lines.push(
        csvRow([
          workspace,
          'inventory',
          record.id,
          created,
          record.siteName ?? '',
          record.kind,
          record.grade,
          String(record.score),
          asset.tag,
          String(asset.line),
          asset.url,
          asset.host,
          asset.pinned ? 'yes' : 'no',
          asset.integrityStatus,
          asset.integrity ?? '',
          asset.crossorigin ?? '',
          asset.approvedHost ? 'yes' : 'no',
        ]),
      );
    }
  }
  if (records.length === 0) {
    const generated = (meta.generatedAt ?? new Date()).toISOString();
    lines.push(
      csvRow([
        workspace,
        'inventory',
        '',
        generated,
        '',
        'summary',
        '',
        '',
        '',
        '',
        '',
        '',
        '',
        '',
        '',
        '',
        'No scans recorded yet',
      ]),
    );
  }
  return `${lines.join('\r\n')}\r\n`;
}

export const exportAuditCSV = exportFindingsCSV;
export const exportCSV = exportFindingsCSV;
