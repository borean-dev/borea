import type { Report } from './audit.ts';
import { ruleIds, rules, rulePath, type Severity } from './rules.ts';

function escapeHtml(value: string): string {
  return value
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function markdownCell(value: string): string {
  return value
    .replace(/[\r\n\t]/g, ' ')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('|', '\\|')
    .replaceAll('`', '\\`');
}

export function markdownReport(report: Report, brand = 'KubeGate'): string {
  const { counts, findings, score } = report;
  const status = counts.total === 0 ? 'PASS' : 'ACTION REQUIRED';
  const lines: string[] = [];
  lines.push(`## ${markdownCell(brand)}: ${status}`);
  lines.push('');
  lines.push(
    `**Score:** ${score}/100 · **${counts.total} findings** · ${counts.critical} critical · ${counts.high} high · ${counts.medium} medium · ${counts.low} low${report.waived ? ` · ${report.waived} waived` : ''}`,
  );
  lines.push('');
  if (findings.length === 0) {
    lines.push('No Dockerfile or Kubernetes production-readiness findings were detected.');
  } else {
    lines.push('| Severity | Rule | Location | Resource | Issue | Remediation |');
    lines.push('| --- | --- | --- | --- | --- | --- |');
    for (const finding of findings) {
      const statusLabel = finding.waived ? 'WAIVED' : finding.severity.toUpperCase();
      lines.push(
        `| ${statusLabel} | ${finding.rule} · ${markdownCell(finding.title)} | ${markdownCell(finding.file)}:${finding.line} | ${markdownCell(finding.resource ?? 'n/a')} | ${markdownCell(finding.message)}${finding.waived ? ` (waived: ${markdownCell(finding.waived)})` : ''} | ${markdownCell(finding.remediation)} |`,
      );
    }
    lines.push('');
    lines.push('### Secure fix snippets');
    lines.push('');
    const seen: Record<string, true> = {};
    for (const finding of findings) {
      if (seen[finding.rule]) continue;
      seen[finding.rule] = true;
      const meta = rules[finding.rule];
      lines.push(`#### ${finding.rule}: ${markdownCell(meta.title)}`);
      lines.push('');
      lines.push('```' + meta.language);
      lines.push(meta.patch);
      lines.push('```');
      lines.push('');
    }
  }
  return lines.join('\n');
}

function sarifLevel(severity: Severity): 'error' | 'warning' | 'note' {
  if (severity === 'critical' || severity === 'high') return 'error';
  if (severity === 'medium') return 'warning';
  return 'note';
}

function sarifUri(file: string): string {
  return file.replaceAll('\\', '/').split('/').map(encodeURIComponent).join('/');
}

export function sarifReport(report: Report): Record<string, unknown> {
  const used = ruleIds.filter((id) => report.findings.some((finding) => finding.rule === id));
  const primary = report.findings[0]?.file ?? 'manifest.yaml';
  const results = report.findings.map((finding) => {
    const result: Record<string, unknown> = {
      ruleId: finding.rule,
      ruleIndex: used.indexOf(finding.rule),
      level: sarifLevel(finding.severity),
      message: { text: `${finding.message}. ${finding.remediation}` },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: sarifUri(finding.file) },
            region: { startLine: Math.max(1, finding.line), startColumn: 1 },
          },
          logicalLocations: finding.resource
            ? [{ name: finding.resource, fullyQualifiedName: finding.container ? `${finding.resource}/${finding.container}` : finding.resource }]
            : [],
        },
      ],
      partialFingerprints: {
        'kubegate/v1': `${finding.rule}:${finding.file}:${finding.line}:${finding.container ?? finding.resource ?? 'pod'}`,
      },
      properties: {
        severity: finding.severity,
        ...(finding.container ? { container: finding.container } : {}),
      },
    };
    if (finding.waived) result.suppressions = [{ kind: 'external', justification: finding.waived }];
    return result;
  });
  const ruleDescriptors = used.map((id) => {
    const meta = rules[id];
    return {
      id,
      name: `${id}-${meta.slug}`,
      shortDescription: { text: meta.title },
      fullDescription: { text: meta.summary },
      help: { text: meta.remediation, markdown: `${meta.summary}\n\n${meta.patch}` },
      helpUri: `https://kubegate.borean.dev${rulePath(id)}`,
      defaultConfiguration: { level: sarifLevel(meta.severity) },
      properties: { tags: ['security', 'kubernetes', 'dockerfile', 'production-readiness'] },
    };
  });
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'KubeGate',
            semanticVersion: '1.0.0',
            version: '1.0.0',
            rules: ruleDescriptors,
          },
        },
        originalUriBaseIds: {
          '%SRCROOT%': { uri: 'file:///' },
        },
        artifacts: [{ location: { uri: sarifUri(primary) } }],
        results,
      },
    ],
  };
}

function escapeCommandData(value: string): string {
  return value.replaceAll('%', '%25').replaceAll('\r', '%0D').replaceAll('\n', '%0A');
}

function escapeCommandProperty(value: string): string {
  return escapeCommandData(value).replaceAll(':', '%3A').replaceAll(',', '%2C');
}

export function githubAnnotations(report: Report): string {
  return report.findings
    .map((finding) => {
      const level = finding.waived
        ? 'notice'
        : finding.severity === 'critical' || finding.severity === 'high'
          ? 'error'
          : finding.severity === 'medium'
            ? 'warning'
            : 'notice';
      const title = `KubeGate ${finding.rule} ${finding.title}`;
      const text = `${finding.message}. Fix: ${finding.remediation}${finding.waived ? ` (waived: ${finding.waived})` : ''}`;
      return `::${level} file=${escapeCommandProperty(finding.file)},line=${finding.line},col=1,title=${escapeCommandProperty(title)}::${escapeCommandData(text)}`;
    })
    .join('\n');
}

export function textReport(report: Report): string {
  const header = `KubeGate: ${report.counts.total} findings (${report.counts.critical} critical, ${report.counts.high} high, ${report.counts.medium} medium, ${report.counts.low} low) · score ${report.score}/100`;
  const rows = report.findings.map(
    (finding) =>
      `${finding.waived ? 'WAIVED' : finding.severity.toUpperCase()} ${finding.rule} ${finding.file}:${finding.line} ${finding.resource ? `[${finding.resource}${finding.container ? '/' + finding.container : ''}] ` : ''}${finding.message.replace(/[\x00-\x1f]/g, ' ')}`,
  );
  return [header, ...rows].join('\n');
}

export function csvField(value: string): string {
  let s = String(value);
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
  if (/[",\r\n]/.test(s)) s = `"${s.replaceAll('"', '""')}"`;
  return s;
}

export function csvReport(report: Report): string {
  const header = ['rule', 'severity', 'title', 'file', 'line', 'resource', 'container', 'message', 'remediation', 'waived'];
  const rows = report.findings.map((finding) => [
    finding.rule,
    finding.severity,
    finding.title,
    finding.file,
    String(finding.line),
    finding.resource ?? '',
    finding.container ?? '',
    finding.message,
    finding.remediation,
    finding.waived ?? '',
  ]);
  return [header, ...rows].map((row) => row.map((cell) => csvField(cell)).join(',')).join('\r\n') + '\r\n';
}

function asciiText(value: string): string {
  return value
    .replace(/[\u2013\u2014]/g, '-')
    .replace(/[\u2018\u2019]/g, "'")
    .replace(/[\u201C\u201D]/g, '"')
    .replace(/\u00a0/g, ' ')
    .replace(/\u2022/g, '*')
    .replace(/[^\x20-\x7E]/g, '?');
}

function escapePdf(value: string): string {
  return asciiText(value).replace(/\\/g, '\\\\').replace(/\(/g, '\\(').replace(/\)/g, '\\)');
}

function wrapText(value: string, maxWidth: number, size: number): string[] {
  const clean = asciiText(value).replace(/\s+/g, ' ').trim();
  if (!clean) return [''];
  const maxChars = Math.max(4, Math.floor(maxWidth / (size * 0.5)));
  const words = clean.split(' ');
  const lines: string[] = [];
  let line = '';
  for (const word of words) {
    const candidate = line ? `${line} ${word}` : word;
    if (candidate.length <= maxChars) {
      line = candidate;
      continue;
    }
    if (line) lines.push(line);
    if (word.length <= maxChars) {
      line = word;
    } else {
      let rest = word;
      while (rest.length > maxChars) {
        lines.push(rest.slice(0, maxChars));
        rest = rest.slice(maxChars);
      }
      line = rest;
    }
  }
  if (line) lines.push(line);
  return lines.length ? lines : [''];
}

class PdfWriter {
  pages: string[][] = [[]];
  y = 752;

  get ops(): string[] {
    return this.pages[this.pages.length - 1];
  }

  textAt(x: number, y: number, text: string, size = 9, bold = false): void {
    const font = bold ? 'F2' : 'F1';
    this.ops.push(
      `BT /${font} ${size} Tf 0.08 0.12 0.16 rg 1 0 0 1 ${Math.round(x * 10) / 10} ${Math.round(y * 10) / 10} Tm (${escapePdf(text)}) Tj ET`,
    );
  }

  rightText(right: number, y: number, text: string, size = 9, bold = false): void {
    const width = asciiText(text).length * size * 0.5;
    this.textAt(right - width, y, text, size, bold);
  }

  rule(y: number): void {
    this.ops.push(`0.7 w 0.72 0.72 0.72 RG 40 ${y} m 555 ${y} l S`);
  }

  ensureSpace(height: number): void {
    if (this.y - height < 56) {
      this.pages.push([]);
      this.y = 786;
      this.textAt(40, 806, 'KubeGate Production Readiness Report (continued)', 9, true);
      this.rule(798);
    }
  }

  section(title: string): void {
    this.ensureSpace(34);
    this.textAt(40, this.y, title, 11, true);
    this.y -= 6;
    this.rule(this.y);
    this.y -= 14;
  }

  paragraph(text: string, size = 9, bold = false, indent = 0): void {
    const lines = wrapText(text, 515 - indent, size);
    this.ensureSpace(lines.length * (size + 3) + 4);
    for (const line of lines) {
      this.textAt(40 + indent, this.y, line, size, bold);
      this.y -= size + 3;
    }
    this.y -= 3;
  }

  /** Wrapped label with a right-hand value drawn exactly once on the first line. */
  rowWithValue(label: string, value: string, size = 9, bold = false, indent = 0): void {
    const amountText = asciiText(value);
    const amountWidth = amountText.length * size * 0.5 + 2;
    const left = 40 + indent;
    const labelWidth = Math.max(60, 555 - left - amountWidth - 10);
    const lines = wrapText(label, labelWidth, size);
    this.ensureSpace(lines.length * (size + 3) + 4);
    for (let i = 0; i < lines.length; i++) {
      this.textAt(left, this.y, lines[i], size, bold);
      if (i === 0) this.textAt(555 - amountWidth, this.y, amountText, size, true);
      this.y -= size + 3;
    }
    this.y -= 2;
  }
}

/** Pure TypeScript %PDF-1.4 report with exact byte xref offsets and Tm text matrices. */
export function pdfReport(report: Report, options: { brand?: string; generatedAt?: string } = {}): string {
  const brand = asciiText(options.brand || 'KubeGate').slice(0, 60);
  const generatedAt = asciiText(options.generatedAt || new Date().toISOString().slice(0, 10)).slice(0, 40);
  const pdf = new PdfWriter();
  pdf.textAt(40, 800, 'KubeGate Production Readiness Report', 18, true);
  pdf.rightText(555, 802, brand, 10, true);
  pdf.textAt(40, 780, `Generated ${generatedAt} · Score ${report.score}/100 · ${report.counts.total} findings`, 9);
  pdf.rule(764);
  pdf.y = 750;

  pdf.section('Summary');
  pdf.rowWithValue('Critical findings', String(report.counts.critical));
  pdf.rowWithValue('High findings', String(report.counts.high));
  pdf.rowWithValue('Medium findings', String(report.counts.medium));
  pdf.rowWithValue('Low findings', String(report.counts.low));
  pdf.rowWithValue('Active findings total', String(report.counts.total));
  if (report.waived) pdf.rowWithValue('Waived findings', String(report.waived));

  pdf.section('Findings');
  if (report.findings.length === 0) {
    pdf.paragraph('No production-readiness findings were detected.');
  }
  for (const finding of report.findings) {
    pdf.ensureSpace(52);
    const status = finding.waived ? `WAIVED · ${finding.waived}` : finding.severity.toUpperCase();
    pdf.textAt(40, pdf.y, `${finding.rule}  ${finding.title}`, 10, true);
    pdf.rightText(555, pdf.y, `${finding.file}:${finding.line}`, 8);
    pdf.y -= 12;
    pdf.paragraph(finding.message, 9);
    pdf.paragraph(`Fix: ${finding.remediation}`, 8.5);
    if (status) pdf.paragraph(`Status: ${status}`, 8);
    pdf.y -= 2;
  }
  const totalPages = pdf.pages.length;
  for (let i = 0; i < totalPages; i++) {
    pdf.pages[i].push(
      `BT /F1 8 Tf 0.45 0.5 0.55 rg 1 0 0 1 40 30 Tm (KubeGate - Page ${i + 1} of ${totalPages}) Tj ET`,
    );
  }

  const objects: string[] = [];
  objects[1] = '<< /Type /Catalog /Pages 2 0 R >>';
  objects[3] = '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>';
  objects[4] = '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>';
  const kids: string[] = [];
  for (let i = 0; i < pdf.pages.length; i++) {
    const pageId = 5 + i * 2;
    const contentId = pageId + 1;
    kids.push(`${pageId} 0 R`);
    objects[pageId] = `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents ${contentId} 0 R >>`;
    const stream = pdf.pages[i].join('\n');
    objects[contentId] = `<< /Length ${stream.length} >>\nstream\n${stream}\nendstream`;
  }
  objects[2] = `<< /Type /Pages /Kids [${kids.join(' ')}] /Count ${pdf.pages.length} >>`;
  const maxId = objects.length - 1;

  let out = '%PDF-1.4\n';
  const offsets: number[] = [];
  for (let id = 1; id <= maxId; id++) {
    if (!objects[id]) throw new Error('PDF object table is incomplete');
    offsets[id] = out.length;
    out += `${id} 0 obj\n${objects[id]}\nendobj\n`;
  }
  const xrefOffset = out.length;
  out += `xref\n0 ${maxId + 1}\n0000000000 65535 f \n`;
  for (let id = 1; id <= maxId; id++) {
    out += `${String(offsets[id]).padStart(10, '0')} 00000 n \n`;
  }
  out += `trailer\n<< /Size ${maxId + 1} /Root 1 0 R >>\nstartxref\n${xrefOffset}\n%%EOF\n`;
  return out;
}

export function svgReport(report: Report): string {
  const { counts, score } = report;
  const shown = report.findings.slice(0, 6);
  const width = 420;
  const height = 176 + shown.length * 20;
  const rows: [string, number, string][] = [
    ['critical', counts.critical, '#dc2626'],
    ['high', counts.high, '#ea580c'],
    ['medium', counts.medium, '#ca8a04'],
    ['low', counts.low, '#2563eb'],
  ];
  const barRows = rows
    .map(([label, count, color], i) => {
      const y = 74 + i * 22;
      return `<text x="20" y="${y + 12}" font-family="system-ui,sans-serif" font-size="12" fill="#334155">${escapeHtml(label)}</text><rect x="96" y="${y}" width="${Math.min(160, count * 12)}" height="14" rx="3" fill="${color}"/><text x="270" y="${y + 12}" font-family="system-ui,sans-serif" font-size="12" font-weight="700" fill="#0f172a">${count}</text>`;
    })
    .join('');
  const findingRows = shown
    .map((finding, i) => {
      const y = 168 + i * 20;
      const line = `${finding.rule} ${finding.title}: ${finding.message}`;
      const clipped = line.length > 72 ? line.slice(0, 69) + '...' : line;
      return `<text x="20" y="${y}" font-family="system-ui,sans-serif" font-size="11" fill="${finding.waived ? '#64748b' : '#0f172a'}">${escapeHtml(finding.waived ? `[waived] ${clipped}` : clipped)}</text>`;
    })
    .join('');
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${width}" height="${height}" viewBox="0 0 ${width} ${height}" role="img" aria-label="KubeGate report summary">
<title>${escapeHtml('KubeGate report summary')}</title>
<rect width="${width}" height="${height}" rx="12" fill="#f8fafc" stroke="#cbd5e1"/>
<text x="20" y="30" font-family="system-ui,sans-serif" font-size="16" font-weight="700" fill="#0f172a">${escapeHtml('KubeGate report')}</text>
<text x="400" y="30" text-anchor="end" font-family="system-ui,sans-serif" font-size="12" fill="#475569">${escapeHtml(`score ${score}/100`)}</text>
<text x="20" y="52" font-family="system-ui,sans-serif" font-size="12" fill="#475569">${escapeHtml(`${counts.total} active findings`)}</text>
${barRows}
${findingRows}
</svg>`;
}

export function formatReport(report: Report, format: string, options: { brand?: string; generatedAt?: string } = {}): string {
  switch (format.toLowerCase()) {
    case 'json':
      return JSON.stringify(report, null, 2);
    case 'sarif':
      return JSON.stringify(sarifReport(report), null, 2);
    case 'markdown':
    case 'md':
      return markdownReport(report, options.brand);
    case 'github':
    case 'annotations':
      return githubAnnotations(report);
    case 'text':
    case 'table':
      return textReport(report);
    case 'csv':
      return csvReport(report);
    case 'pdf':
      return pdfReport(report, options);
    case 'svg':
      return svgReport(report);
    default:
      throw new Error(`Unknown output format: ${format}`);
  }
}
