import { RULES, RULE_RANGE } from './rules.ts';
import type { AuditResult, ComplianceCheckRecord } from './types.ts';

export interface PdfOptions {
  brandName?: string;
  footer?: string;
  generatedAt?: Date;
}

function pdfAscii(value: string): string {
  return value
    .replace(/[\u2018\u2019\u201a\u201b]/g, "'")
    .replace(/[\u201c\u201d\u201e\u201f]/g, '"')
    .replace(/[\u2013\u2014\u2212]/g, '-')
    .replace(/\u2026/g, '...')
    .replace(/[\u00a0\u2007\u202f]/g, ' ')
    .replace(/[\u2022\u25cf]/g, '-')
    .replace(/\u00d7/g, 'x')
    .replace(/[^\x20-\x7e]/g, '?');
}

function pdfEscape(value: string): string {
  return pdfAscii(value).replace(/\\/g, '\\\\').replace(/\(/g, '\\(').replace(/\)/g, '\\)');
}

function charWidth(ch: string, size: number): number {
  if (ch === ' ') return size * 0.28;
  if ('ilI.,:;!|\'`'.includes(ch)) return size * 0.27;
  if ('mwMW@'.includes(ch)) return size * 0.86;
  if ('fjrt()[]{}'.includes(ch)) return size * 0.36;
  if (ch >= 'A' && ch <= 'Z') return size * 0.67;
  if (ch >= '0' && ch <= '9') return size * 0.56;
  return size * 0.52;
}

function textWidth(value: string, size: number): number {
  let width = 0;
  for (const ch of value) width += charWidth(ch, size);
  return width;
}

function wrapText(value: string, maxWidth: number, size: number): string[] {
  const clean = pdfAscii(value).replace(/\s+/g, ' ').trim();
  if (!clean) return [''];
  const words = clean.split(' ');
  const lines: string[] = [];
  let line = '';
  const pushLine = () => {
    if (line) lines.push(line);
    line = '';
  };
  for (const word of words) {
    const candidate = line ? `${line} ${word}` : word;
    if (textWidth(candidate, size) <= maxWidth) {
      line = candidate;
      continue;
    }
    pushLine();
    if (textWidth(word, size) <= maxWidth) {
      line = word;
      continue;
    }
    let piece = '';
    for (const ch of word) {
      if (textWidth(piece + ch, size) > maxWidth) {
        lines.push(piece);
        piece = ch;
      } else {
        piece += ch;
      }
    }
    line = piece;
  }
  pushLine();
  return lines.length ? lines : [''];
}

class PdfPageBuilder {
  pages: string[][] = [];
  private current: string[] = [];
  y = 0;
  readonly pageHeight = 842;
  readonly left = 52;
  readonly right = 543;
  readonly top = 800;
  readonly bottom = 58;

  constructor() {
    this.newPage();
  }

  newPage(): void {
    if (this.current.length > 0) this.pages.push(this.current);
    this.current = [];
    this.y = this.top;
  }

  private ensure(height: number): void {
    if (this.y - height < this.bottom) this.newPage();
  }

  text(
    value: string,
    x: number,
    y: number,
    size = 9.5,
    opts: { bold?: boolean; align?: 'left' | 'right'; color?: string } = {},
  ): void {
    const font = opts.bold ? 'F2' : 'F1';
    const safe = pdfEscape(value);
    let drawX = x;
    if (opts.align === 'right') drawX = x - textWidth(pdfAscii(value), size);
    // Always use the six-number Tm matrix operator for positioning.
    this.current.push(
      `BT /${font} ${size} Tf${opts.color ? ` ${opts.color}` : ' 0 g'} 1 0 0 1 ${drawX.toFixed(2)} ${y.toFixed(2)} Tm (${safe}) Tj ET`,
    );
  }

  line(y: number, width = 0.6, gray = 0.78): void {
    this.current.push(
      `${gray} G ${width} w ${this.left} ${y.toFixed(2)} m ${this.right} ${y.toFixed(2)} l S 0 G`,
    );
  }

  heading(value: string): void {
    this.ensure(34);
    this.y -= 20;
    this.text(value, this.left, this.y, 14, { bold: true });
    this.y -= 6;
    this.line(this.y);
    this.y -= 14;
  }

  subheading(value: string): void {
    this.ensure(24);
    this.y -= 14;
    this.text(value, this.left, this.y, 10.5, { bold: true });
    this.y -= 14;
  }

  paragraph(value: string, size = 9, color?: string): void {
    const lines = wrapText(value, this.right - this.left, size);
    for (const line of lines) {
      this.ensure(size + 5);
      this.text(line, this.left, this.y, size, color ? { color } : {});
      this.y -= size + 4;
    }
  }

  // Description wraps across lines; the right-hand value is emitted exactly
  // once on the first line and never repeated on continuation lines.
  row(
    description: string,
    value: string,
    opts: { bold?: boolean; size?: number; indent?: number } = {},
  ): void {
    const size = opts.size ?? 9;
    const indent = opts.indent ?? 0;
    const valueWidth = textWidth(pdfAscii(value), size);
    const descWidth = Math.max(80, this.right - (this.left + indent) - valueWidth - 14);
    const lines = wrapText(description, descWidth, size);
    const rowHeight = lines.length * (size + 3.5) + 3;
    this.ensure(rowHeight);
    this.text(lines[0], this.left + indent, this.y, size, { bold: opts.bold });
    if (value) this.text(value, this.right, this.y, size, { bold: opts.bold, align: 'right' });
    this.y -= size + 3.5;
    for (let i = 1; i < lines.length; i++) {
      this.text(lines[i], this.left + indent + 8, this.y, size);
      this.y -= size + 3.5;
    }
    this.y -= 1.5;
  }

  tableHeader(left: string, right: string): void {
    this.ensure(18);
    this.text(left, this.left, this.y, 8.5, { bold: true, color: '0.35 g' });
    this.text(right, this.right, this.y, 8.5, { bold: true, align: 'right', color: '0.35 g' });
    this.y -= 12;
    this.line(this.y, 0.4, 0.85);
    this.y -= 11;
  }

  finish(): string[][] {
    if (this.current.length > 0) {
      this.pages.push(this.current);
      this.current = [];
    }
    return this.pages;
  }
}

function dateLabel(date: Date): string {
  return date.toISOString().slice(0, 10);
}

function dateTimeLabel(timestamp: number): string {
  return new Date(timestamp).toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
}

function addFooters(
  pages: string[][],
  doc: PdfPageBuilder,
  footerBase: string,
  rightLabel: string,
): void {
  const pageCount = pages.length;
  pages.forEach((commands, index) => {
    const y = 34;
    const leftText = `${footerBase}${footerBase ? '  |  ' : ''}${rightLabel}`;
    commands.push(
      `0.78 G 0.5 w ${doc.left} 46 m ${doc.right} 46 l S 0 G`,
      `BT /F1 8 Tf 0.4 g 1 0 0 1 ${doc.left} ${y} Tm (${pdfEscape(leftText)}) Tj ET`,
      `BT /F1 8 Tf 0.4 g 1 0 0 1 ${doc.right - 52} ${y} Tm (${pdfEscape(`Page ${index + 1} of ${pageCount}`)}) Tj ET`,
    );
  });
}

function assemblePdf(
  pages: string[][],
  meta: { title: string; producer: string; generatedAt: Date },
): Uint8Array<ArrayBuffer> {
  const pageCount = pages.length;
  const infoObjNum = 5 + pageCount * 2;
  const objects: string[] = [];
  const kids = pages.map((_, i) => `${5 + i * 2} 0 R`).join(' ');
  objects.push(`<< /Type /Catalog /Pages 2 0 R >>`);
  objects.push(`<< /Type /Pages /Kids [${kids}] /Count ${pageCount} >>`);
  objects.push(`<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>`);
  objects.push(`<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>`);
  pages.forEach((commands, i) => {
    const content = commands.join('\n');
    const pageNum = 5 + i * 2;
    const contentNum = pageNum + 1;
    objects.push(
      `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents ${contentNum} 0 R >>`,
    );
    objects.push(`<< /Length ${content.length} >>\nstream\n${content}\nendstream`);
  });
  const stamp = meta.generatedAt.toISOString().replace(/[-:T]/g, '').slice(0, 14);
  objects.push(
    `<< /Title (${pdfEscape(meta.title)}) /Producer (${pdfEscape(meta.producer)}) /CreationDate (D:${stamp}Z) >>`,
  );

  let pdf = '%PDF-1.4\n%CSPForge\n';
  const offsets: number[] = [];
  objects.forEach((body, index) => {
    offsets.push(pdf.length);
    pdf += `${index + 1} 0 obj\n${body}\nendobj\n`;
  });
  const xrefOffset = pdf.length;
  const size = objects.length + 1;
  pdf += `xref\n0 ${size}\n`;
  pdf += '0000000000 65535 f \n';
  for (const offset of offsets) {
    pdf += `${String(offset).padStart(10, '0')} 00000 n \n`;
  }
  pdf += `trailer\n<< /Size ${size} /Root 1 0 R /Info ${infoObjNum} 0 R >>\nstartxref\n${xrefOffset}\n%%EOF\n`;
  const encoded = new TextEncoder().encode(pdf);
  const out = new Uint8Array(new ArrayBuffer(encoded.byteLength));
  out.set(encoded);
  return out;
}

function writeAuditSections(doc: PdfPageBuilder, result: AuditResult): void {
  doc.heading('Executive Summary');
  doc.row(`Security grade: ${result.grade.letter} (${result.grade.score}/100) - ${result.grade.label}`, `${result.counts.total} findings`, {
    bold: true,
  });
  doc.row(
    'Findings by severity',
    `${result.counts.critical} critical | ${result.counts.high} high | ${result.counts.medium} medium | ${result.counts.low} low`,
  );
  doc.row('CSP policies parsed', String(result.parsed.policies));
  doc.row('HTTP headers audited', String(result.headerChecks.length));
  doc.y -= 4;

  doc.heading('Findings and Remediation');
  if (result.findings.length === 0) {
    doc.row(`No findings. The CSP and HTTP security headers pass all ${RULES.length} rules.`, 'PASS', { bold: true });
  } else {
    doc.tableHeader('Finding / Remediation', 'Severity');
    for (const item of result.findings) {
      const detail = [
        `${item.ruleId} ${item.title}`,
        item.message,
        item.directive ? `Directive: ${item.directive}.` : '',
        item.evidence ? `Evidence: ${item.evidence}.` : '',
        `Remediation: ${item.remediation}`,
        item.waived ? `Waived: ${item.waiverReason ?? 'accepted risk'}.` : '',
      ]
        .filter(Boolean)
        .join(' ');
      doc.row(detail, item.severity.toUpperCase());
    }
  }
  doc.y -= 4;

  doc.heading('HTTP Security Header Audit');
  doc.tableHeader('Header / Assessment', 'Status');
  for (const check of result.headerChecks) {
    doc.row(
      `${check.header}: ${check.summary}${check.value ? ` Value: ${check.value}.` : ''} Recommendation: ${check.recommendation}`,
      check.status.toUpperCase(),
    );
  }
  doc.y -= 4;

  doc.heading('Hardened CSP Level 3 Headers');
  doc.tableHeader('Directive / Header', 'Hardened value');
  for (const directive of result.hardened.directives) {
    doc.row(
      directive.name,
      directive.values.length ? directive.values.join(' ') : '(no value)',
    );
  }
  doc.y -= 4;
  doc.paragraph(
    `Policy: ${result.hardened.policy}`,
    8.5,
    '0.25 g',
  );
  for (const note of result.hardened.notes) {
    doc.row(`- ${note}`, '');
  }
}

export function generateAuditPdf(result: AuditResult, options: PdfOptions = {}): Uint8Array<ArrayBuffer> {
  const doc = new PdfPageBuilder();
  const brand = options.brandName?.trim() || 'CSPForge';
  const generatedAt = options.generatedAt ?? new Date();
  const productLine = options.brandName?.trim() ? brand : 'CSPForge CSP Audit Report';

  doc.text(productLine, doc.left, doc.y, 10, { bold: true, color: '0.29 0.13 0.64 rg' });
  doc.text(`Generated ${dateLabel(generatedAt)}`, doc.right, doc.y, 9, { align: 'right', color: '0.35 g' });
  doc.y -= 16;
  doc.line(doc.y, 1.2, 0.1);
  doc.y -= 26;
  doc.text('Content-Security-Policy & HTTP Security Header Audit', doc.left, doc.y, 18, { bold: true });
  doc.y -= 18;
  doc.text(`Grade ${result.grade.letter} - ${result.grade.label}`, doc.left, doc.y, 10.5, { color: '0.3 g' });
  doc.y -= 22;

  writeAuditSections(doc, result);

  doc.heading('Methodology and Disclaimer');
  doc.paragraph(
    `CSPForge parses CSP Level 3 directives and evaluates ${RULES.length} rules (${RULE_RANGE}) plus the audited HTTP security header set. Results reflect the supplied headers only. This report is not legal, tax, or compliance advice and does not replace a manual application security review.`,
    8.5,
    '0.35 g',
  );

  const pages = doc.finish();
  addFooters(
    pages,
    doc,
    options.footer?.trim() || (options.brandName?.trim() ? `${brand} - CSP audit` : 'CSPForge - Content-Security-Policy audit'),
    result.grade.letter,
  );
  return assemblePdf(pages, {
    title: `${brand} CSP Audit Report`,
    producer: brand,
    generatedAt,
  });
}

export function generateCompliancePdf(
  records: ComplianceCheckRecord[],
  meta: { workspaceName?: string; tier?: string; generatedAt?: Date; seller?: string } = {},
  options: PdfOptions = {},
): Uint8Array<ArrayBuffer> {
  const doc = new PdfPageBuilder();
  const brand = options.brandName?.trim() || 'CSPForge';
  const generatedAt = meta.generatedAt ?? options.generatedAt ?? new Date();
  const workspaceName = meta.workspaceName?.trim() || 'Workspace';

  doc.text(brand === 'CSPForge' ? 'CSPForge Compliance Report' : brand, doc.left, doc.y, 10, {
    bold: true,
    color: '0.29 0.13 0.64 rg',
  });
  doc.text(`Generated ${dateLabel(generatedAt)}`, doc.right, doc.y, 9, { align: 'right', color: '0.35 g' });
  doc.y -= 16;
  doc.line(doc.y, 1.2, 0.1);
  doc.y -= 26;
  doc.text('CSP & HTTP Security Header Compliance Report', doc.left, doc.y, 18, { bold: true });
  doc.y -= 18;
  doc.text(`${workspaceName} - ${meta.tier ?? 'workspace'} plan`, doc.left, doc.y, 10.5, { color: '0.3 g' });
  doc.y -= 22;

  const totalFindings = records.reduce((sum, record) => sum + record.audit.findings.length, 0);
  const worst = records.reduce((best, record) => {
    const rank: Record<string, number> = { A: 5, B: 4, C: 3, D: 2, F: 1 };
    return (rank[record.grade] ?? 0) < (rank[best] ?? 6) ? record.grade : best;
  }, 'A');
  doc.heading('Workspace Summary');
  doc.row('Workspace', workspaceName, { bold: true });
  doc.row('Checks included in this report', String(records.length));
  doc.row('Total findings across checks', String(totalFindings));
  doc.row('Lowest grade in this report', worst, { bold: true });
  doc.y -= 4;

  doc.heading('Recorded Checks');
  if (records.length === 0) {
    doc.row('No checks recorded yet. Run an authenticated check to populate compliance exports.', 'EMPTY');
  } else {
    for (const record of records) {
      doc.subheading(
        `${dateTimeLabel(record.createdAt)} - ${record.appName ?? 'No app'} - ${record.kind} - Grade ${record.grade} (${record.score}/100)`,
      );
      if (record.audit.findings.length === 0) {
        doc.row('No findings for this check.', 'PASS');
        continue;
      }
      doc.tableHeader('Finding / Remediation', 'Severity');
      for (const item of record.audit.findings) {
        const detail = [
          `${item.ruleId} ${item.title}`,
          item.message,
          item.directive ? `Directive: ${item.directive}.` : '',
          `Remediation: ${item.remediation}`,
          item.waived ? `Waived: ${item.waiverReason ?? 'accepted risk'}.` : '',
        ]
          .filter(Boolean)
          .join(' ');
        doc.row(detail, `${item.severity.toUpperCase()}${item.waived ? ' / WAIVED' : ''}`);
      }
      doc.y -= 3;
    }
  }

  doc.heading('Methodology and Disclaimer');
  doc.paragraph(
    'This compliance report summarizes CSPForge checks stored for the workspace. Each check is evaluated against CSP Level 3 and HTTP security header rules. Reports are informational and are not legal, tax, or compliance advice; validate findings against your own risk appetite and regulatory obligations.',
    8.5,
    '0.35 g',
  );

  const pages = doc.finish();
  addFooters(
    pages,
    doc,
    options.footer?.trim() || 'CSPForge - CSP & HTTP security header compliance',
    workspaceName,
  );
  return assemblePdf(pages, {
    title: `${brand} Compliance Report`,
    producer: brand,
    generatedAt,
  });
}

export const buildAuditPDF = generateAuditPdf;
export const buildCompliancePDF = generateCompliancePdf;
