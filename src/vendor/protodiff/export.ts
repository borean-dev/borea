import type { Report, Severity } from './diff.ts';
import { codes, rules } from './rules.ts';

export const formats = ['text', 'markdown', 'json', 'sarif', 'github'] as const;
export type Format = (typeof formats)[number];
const levels: Record<Severity, string> = { breaking: 'error', risky: 'warning', compatible: 'note' };
function escapeCommand(value: string) {
  return value.replace(
    /[%\r\n:,]/g,
    (c) => '%' + c.charCodeAt(0).toString(16).padStart(2, '0').toUpperCase(),
  );
}
function cell(value: string) {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/[\\|`*_\[\]]/g, '\\$&')
    .replace(/[\r\n]/g, ' ');
}
export function formatReport(report: Report, format: Format = 'text', file = 'new.proto'): string {
  const { findings, summary: s } = report;
  const summary = `${s.breaking} breaking · ${s.risky} risky · ${s.compatible} compatible`;
  switch (format) {
    case 'json':
      return JSON.stringify(report, null, 2);
    case 'github':
      return findings
        .map((f) => {
          const level = f.severity === 'compatible' ? 'notice' : levels[f.severity];
          return `::${level} file=${escapeCommand(file)},line=${f.line},title=ProtoDiff ${f.rule}::${escapeCommand(f.path + ': ' + f.message)}`;
        })
        .join('\n');
    case 'sarif':
      return JSON.stringify(
        {
          $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
          version: '2.1.0',
          runs: [
            {
              tool: {
                driver: {
                  name: 'ProtoDiff',
                  version: '1.0.0',
                  rules: codes.map((id) => ({
                    id,
                    shortDescription: { text: rules[id][0] },
                    help: { text: rules[id][1] },
                  })),
                },
              },
              results: findings
                .filter((f) => f.severity !== 'compatible')
                .map((f) => ({
                  ruleId: f.rule,
                  level: levels[f.severity],
                  message: { text: `${f.path}: ${f.message}. ${f.fix}` },
                  locations: [
                    {
                      physicalLocation: {
                        artifactLocation: { uri: file.split('/').map(encodeURIComponent).join('/') },
                        region: { startLine: f.line },
                      },
                    },
                  ],
                })),
            },
          ],
        },
        null,
        2,
      );
    case 'markdown':
      return [
        '## ProtoDiff · PR changelog',
        '',
        summary,
        '',
        '| Impact | Rule | Schema location | Change |',
        '| --- | --- | --- | --- |',
        ...findings.map(
          (f) => `| ${f.severity} | ${f.rule} | ${cell(f.path)} (L${f.line}) | ${cell(f.message)} |`,
        ),
        '',
        '### Wire compatibility',
        '',
        '| Field | Before | After | Status |',
        '| --- | --- | --- | --- |',
        ...report.matrix.map(
          (m) => `| ${cell(m.path)} | ${cell(m.before)} | ${cell(m.after)} | ${m.status} |`,
        ),
      ].join('\n');
    case 'text':
      return [
        `ProtoDiff: ${summary}`,
        ...findings.map(
          (f) =>
            `${f.severity.toUpperCase()} ${f.rule} ${file}:${f.line} ${f.path}: ${f.message.replace(/[\r\n]/g, ' ')}`,
        ),
      ].join('\n');
  }
}
