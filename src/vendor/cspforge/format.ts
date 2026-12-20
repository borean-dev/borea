import { RULES, SEVERITY_RANK } from './rules.ts';
import type { AuditResult, Finding, Severity } from './types.ts';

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

export function formatText(result: AuditResult): string {
  const lines: string[] = [];
  lines.push('CSPForge: Content-Security-Policy Audit');
  lines.push(`Grade: ${result.grade.letter} (${result.grade.score}/100): ${result.grade.label}`);
  lines.push(
    `Findings: ${result.counts.total} total (${result.counts.critical} critical, ${result.counts.high} high, ${result.counts.medium} medium, ${result.counts.low} low)`,
  );
  lines.push('');
  if (result.findings.length === 0) {
    lines.push(`No findings. The CSP and audited HTTP security headers pass all ${RULES.length} rules.`);
  } else {
    for (const item of result.findings) {
      lines.push(`[${item.severity.toUpperCase()}] ${item.ruleId}: ${item.title}`);
      if (item.directive) lines.push(`  Directive: ${item.directive}`);
      lines.push(`  ${item.message}`);
      if (item.evidence) lines.push(`  Evidence: ${item.evidence}`);
      lines.push(`  Fix: ${item.remediation}`);
      lines.push('');
    }
  }
  lines.push('HTTP security headers:');
  for (const check of result.headerChecks) {
    lines.push(`  [${check.status.toUpperCase()}] ${check.header}: ${check.summary}`);
  }
  lines.push('');
  lines.push('Hardened CSP Level 3 policy:');
  lines.push(`  ${result.hardened.policy}`);
  return `${lines.join('\n')}\n`;
}

export function formatMarkdown(result: AuditResult): string {
  const lines: string[] = [];
  lines.push('# CSPForge CSP Audit Report');
  lines.push('');
  lines.push(`**Grade:** ${result.grade.letter} (${result.grade.score}/100): ${result.grade.label}`);
  lines.push('');
  lines.push(
    `**Findings:** ${result.counts.total} total: ${result.counts.critical} critical, ${result.counts.high} high, ${result.counts.medium} medium, ${result.counts.low} low`,
  );
  lines.push('');
  lines.push('## Findings');
  lines.push('');
  if (result.findings.length === 0) {
    lines.push(`No findings. All ${RULES.length} rules pass for the supplied headers.`);
  } else {
    lines.push('| Rule | Severity | Directive | Finding | Remediation |');
    lines.push('| --- | --- | --- | --- | --- |');
    for (const item of result.findings) {
      lines.push(
        `| ${item.ruleId}: ${mdEscape(item.title)} | ${item.severity.toUpperCase()} | ${mdEscape(item.directive ?? 'N/A')} | ${mdEscape(item.message)} | ${mdEscape(item.remediation)} |`,
      );
    }
  }
  lines.push('');
  lines.push('## HTTP Security Header Audit');
  lines.push('');
  lines.push('| Header | Status | Value | Summary |');
  lines.push('| --- | --- | --- | --- |');
  for (const check of result.headerChecks) {
    lines.push(
      `| ${mdEscape(check.header)} | ${check.status.toUpperCase()} | ${mdEscape(check.value ?? 'N/A')} | ${mdEscape(check.summary)} |`,
    );
  }
  lines.push('');
  lines.push('## Hardened CSP Level 3 Rewrite');
  lines.push('');
  lines.push('```http');
  lines.push(result.hardened.headerBlock);
  lines.push('```');
  lines.push('');
  lines.push('### Notes');
  lines.push('');
  for (const note of result.hardened.notes) lines.push(`- ${note}`);
  lines.push('');
  return lines.join('\n');
}

export function formatSarif(
  result: AuditResult,
  options: { filename?: string; toolUri?: string; version?: string } = {},
): string {
  const filename = options.filename ?? 'headers.txt';
  const toolUri = options.toolUri ?? 'https://cspforge.dev';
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
            name: 'CSPForge',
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
                tags: ['security', 'csp', rule.category],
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
                region: { startLine: 1, startColumn: 1 },
              },
            },
          ],
          properties: {
            severity: item.severity,
            directive: item.directive ?? null,
            evidence: item.evidence ?? null,
            remediation: item.remediation,
            grade: result.grade.letter,
            score: result.grade.score,
          },
        })),
        properties: {
          grade: result.grade.letter,
          score: result.grade.score,
          counts: result.counts,
        },
      },
    ],
  };
  return `${JSON.stringify(sarif, null, 2)}\n`;
}

export function formatGithubAnnotations(result: AuditResult, filename = 'headers.txt'): string {
  const lines: string[] = [];
  if (result.findings.length === 0) {
    lines.push(
      `::notice file=${annotationProperty(filename)},line=1,col=1,title=CSPForge::No CSP findings. Grade ${result.grade.letter} (${result.grade.score}/100).`,
    );
    return `${lines.join('\n')}\n`;
  }
  for (const item of result.findings) {
    const level = severityToAnnotation(item.severity);
    const title = `${item.ruleId} ${item.title}`;
    const message = annotationMessage(
      `${item.message}${item.directive ? ` [directive: ${item.directive}]` : ''} Remediation: ${item.remediation}`,
    );
    lines.push(
      `::${level} file=${annotationProperty(filename)},line=1,col=1,title=${annotationProperty(title)}::${message}`,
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

export function findingMeetsThreshold(finding: Finding, threshold: Severity | 'none'): boolean {
  if (threshold === 'none') return false;
  return SEVERITY_RANK[finding.severity] >= SEVERITY_RANK[threshold];
}

export function resultMeetsThreshold(result: AuditResult, threshold: Severity | 'none'): boolean {
  return result.findings.some((item) => findingMeetsThreshold(item, threshold));
}

