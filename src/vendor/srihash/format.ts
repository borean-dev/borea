import { RULES, SEVERITY_RANK } from './rules.ts';
import type { AuditResult, ExternalAsset, Finding, Severity } from './types.ts';

export type OutputFormat = 'json' | 'text' | 'markdown' | 'md' | 'sarif' | 'github' | 'annotations';

function mdEscape(value: string): string {
  return value.replace(/\|/g, '\\|').replace(/\r?\n/g, ' ').trim();
}

function annotationMessage(value: string): string {
  return value.replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
}

function annotationProperty(value: string): string {
  return annotationMessage(value).replace(/,/g, '%2C').replace(/:/g, '%3A');
}

export function severityToSarifLevel(severity: Severity): 'error' | 'warning' | 'note' {
  if (severity === 'critical' || severity === 'high') return 'error';
  if (severity === 'medium') return 'warning';
  return 'note';
}

export function severityToAnnotation(severity: Severity): 'error' | 'warning' | 'notice' {
  if (severity === 'critical' || severity === 'high') return 'error';
  if (severity === 'medium') return 'warning';
  return 'notice';
}

function integrityLabel(asset: ExternalAsset): string {
  if (!asset.integrity) return 'missing';
  return `${asset.integrityStatus} (${asset.integrity.slice(0, 32)}${asset.integrity.length > 32 ? '…' : ''})`;
}

export function formatText(result: AuditResult): string {
  const lines: string[] = [];
  lines.push('SRIHash: HTML Subresource Integrity & Supply-Chain Audit');
  lines.push(`Grade: ${result.grade.letter} (${result.grade.score}/100): ${result.grade.label}`);
  lines.push(
    `Findings: ${result.counts.total} total (${result.counts.critical} critical, ${result.counts.high} high, ${result.counts.medium} medium, ${result.counts.low} low)`,
  );
  lines.push(`Payment page: ${result.input.paymentPage ? 'yes' : 'no'} · Tags scanned: ${result.input.tagsScanned}`);
  lines.push('');
  if (result.findings.length === 0) {
    lines.push('No findings. Every audited tag passes SR001–SR014.');
  } else {
    for (const item of result.findings) {
      lines.push(`[${item.severity.toUpperCase()}] ${item.ruleId}: ${item.title} (line ${item.line})`);
      lines.push(`  ${item.message}`);
      if (item.evidence) lines.push(`  Evidence: ${item.evidence}`);
      lines.push(`  PCI: ${item.pci}`);
      lines.push(`  Fix: ${item.remediation}`);
      lines.push('');
    }
  }
  lines.push('External script & stylesheet inventory (PCI DSS 4.0 Req 6.4.3):');
  if (result.inventory.length === 0) {
    lines.push('  (none)');
  } else {
    for (const asset of result.inventory) {
      lines.push(
        `  [${asset.tag === 'script' ? 'SCRIPT' : 'STYLE'}] line ${asset.line} ${asset.url}: pinned=${asset.pinned ? 'yes' : 'no'}, integrity=${integrityLabel(asset)}, crossorigin=${asset.crossorigin ?? 'missing'}, allowlisted=${asset.approvedHost ? 'yes' : 'no'}`,
      );
    }
  }
  lines.push('');
  lines.push('Patched HTML:');
  lines.push(result.patchedHtml.trimEnd());
  return `${lines.join('\n')}\n`;
}

export function formatMarkdown(result: AuditResult): string {
  const lines: string[] = [];
  lines.push('# SRIHash Supply-Chain Audit Report');
  lines.push('');
  lines.push(`**Grade:** ${result.grade.letter} (${result.grade.score}/100): ${result.grade.label}`);
  lines.push('');
  lines.push(
    `**Findings:** ${result.counts.total} total: ${result.counts.critical} critical, ${result.counts.high} high, ${result.counts.medium} medium, ${result.counts.low} low`,
  );
  lines.push('');
  lines.push(`**Payment page detected:** ${result.input.paymentPage ? 'yes' : 'no'} · **Tags scanned:** ${result.input.tagsScanned}`);
  lines.push('');
  lines.push('## Findings');
  lines.push('');
  if (result.findings.length === 0) {
    lines.push('No findings. All 14 rules pass for the supplied HTML.');
  } else {
    lines.push('| Rule | Severity | Line | Finding | Remediation |');
    lines.push('| --- | --- | --- | --- | --- |');
    for (const item of result.findings) {
      lines.push(
        `| ${item.ruleId}: ${mdEscape(item.title)} | ${item.severity.toUpperCase()}${item.waived ? ' (waived)' : ''} | ${item.line} | ${mdEscape(item.message)} | ${mdEscape(item.remediation)} |`,
      );
    }
  }
  lines.push('');
  lines.push('## External Script & Stylesheet Inventory (PCI DSS 6.4.3)');
  lines.push('');
  if (result.inventory.length === 0) {
    lines.push('No external scripts or stylesheets found.');
  } else {
    lines.push('| Tag | Line | URL | Host | Pinned | Integrity | Crossorigin | Allowlisted |');
    lines.push('| --- | --- | --- | --- | --- | --- | --- | --- |');
    for (const asset of result.inventory) {
      lines.push(
        `| ${asset.tag} | ${asset.line} | ${mdEscape(asset.url)} | ${mdEscape(asset.host)} | ${asset.pinned ? 'yes' : 'no'} | ${mdEscape(integrityLabel(asset))} | ${mdEscape(asset.crossorigin ?? 'missing')} | ${asset.approvedHost ? 'yes' : 'no'} |`,
      );
    }
  }
  lines.push('');
  lines.push('## Patched HTML');
  lines.push('');
  lines.push('```html');
  lines.push(result.patchedHtml.trimEnd());
  lines.push('```');
  lines.push('');
  if (result.patchNotes.length > 0) {
    lines.push('### Patch notes');
    lines.push('');
    for (const note of result.patchNotes) lines.push(`- **${note.code}**: ${note.message}`);
    lines.push('');
  }
  return lines.join('\n');
}

export function formatSarif(
  result: AuditResult,
  options: { filename?: string; toolUri?: string; version?: string } = {},
): string {
  const filename = options.filename ?? 'index.html';
  const toolUri = options.toolUri ?? 'https://srihash.dev';
  const ruleIndex: Record<string, number> = {};
  RULES.forEach((rule, index) => {
    ruleIndex[rule.id] = index;
  });
  const sarif = {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'SRIHash',
            version: options.version ?? '1.0.0',
            informationUri: toolUri,
            rules: RULES.map((rule) => ({
              id: rule.id,
              name: rule.title,
              shortDescription: { text: rule.title },
              fullDescription: { text: rule.summary },
              help: {
                text: `${rule.summary}\n\nRemediation: ${rule.remediation}`,
                markdown: `${rule.summary}\n\n**Remediation:** ${rule.remediation}`,
              },
              helpUri: `${toolUri}/rules/${rule.slug}`,
              defaultConfiguration: { level: severityToSarifLevel(rule.severity) },
              properties: {
                severity: rule.severity,
                category: rule.category,
                cwe: rule.cwe,
                pci: rule.pci,
                tags: ['security', 'sri', 'supply-chain', rule.category],
              },
            })),
          },
        },
        results: result.findings.map((item) => ({
          ruleId: item.ruleId,
          ruleIndex: ruleIndex[item.ruleId] ?? 0,
          level: severityToSarifLevel(item.severity),
          message: { text: item.message },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: filename },
                region: { startLine: Math.max(1, item.line), startColumn: 1 },
              },
            },
          ],
          properties: {
            severity: item.severity,
            line: item.line,
            tag: item.tag,
            evidence: item.evidence ?? null,
            remediation: item.remediation,
            pci: item.pci,
            waived: Boolean(item.waived),
            grade: result.grade.letter,
            score: result.grade.score,
          },
        })),
        properties: {
          grade: result.grade.letter,
          score: result.grade.score,
          counts: result.counts,
          inventoryCount: result.inventory.length,
        },
      },
    ],
  };
  return `${JSON.stringify(sarif, null, 2)}\n`;
}

export function formatGithubAnnotations(result: AuditResult, filename = 'index.html'): string {
  const lines: string[] = [];
  if (result.findings.length === 0) {
    lines.push(
      `::notice file=${annotationProperty(filename)},line=1,col=1,title=SRIHash::No findings. Grade ${result.grade.letter} (${result.grade.score}/100).`,
    );
    return `${lines.join('\n')}\n`;
  }
  for (const item of result.findings) {
    const level = severityToAnnotation(item.severity);
    const title = `${item.ruleId} ${item.title}${item.waived ? ' (waived)' : ''}`;
    const message = annotationMessage(`${item.message} Remediation: ${item.remediation}`);
    lines.push(
      `::${level} file=${annotationProperty(filename)},line=${Math.max(1, item.line)},col=1,title=${annotationProperty(title)}::${message}`,
    );
  }
  return `${lines.join('\n')}\n`;
}

export function formatAudit(
  result: AuditResult,
  format: OutputFormat = 'text',
  options: { filename?: string; toolUri?: string; version?: string } = {},
): string {
  switch (format) {
    case 'json':
      return `${JSON.stringify(result, null, 2)}\n`;
    case 'markdown':
    case 'md':
      return formatMarkdown(result);
    case 'sarif':
      return formatSarif(result, options);
    case 'github':
    case 'annotations':
      return formatGithubAnnotations(result, options.filename);
    case 'text':
    default:
      return formatText(result);
  }
}

export function resultMeetsThreshold(result: AuditResult, threshold: Severity | 'none'): boolean {
  if (threshold === 'none') return false;
  return result.findings.some((item: Finding) => !item.waived && SEVERITY_RANK[item.severity] >= SEVERITY_RANK[threshold]);
}
