import { ids, rules, type Finding } from './rules.ts';
export const formats = ['text', 'json', 'markdown', 'sarif', 'github', 'patch'];

export function format(findings: Finding[], mode: string) {
  if (mode === 'json') return JSON.stringify({ findings }, null, 2);
  if (mode === 'sarif') return JSON.stringify({
    version: '2.1.0', $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    runs: [{ tool: { driver: { name: 'PGSec', version: '1.0.0', rules: ids.map(id => ({
      id, shortDescription: { text: rules[id].title }, help: { text: rules[id].detail },
      properties: { tags: ['security', 'postgresql', 'CIS'], 'security-severity': ({ medium: '5.0', high: '8.0', critical: '9.5' })[rules[id].severity] }
    })) } }, results: findings.map(f => ({ ruleId: f.ruleId, level: f.severity === 'medium' ? 'warning' : 'error',
      message: { text: `${f.title}. ${rules[f.ruleId].detail}\nFix: ${f.fix}` },
      locations: [{ physicalLocation: { artifactLocation: { uri: f.path.split(/[\\/]/).map(encodeURIComponent).join('/') }, region: { startLine: f.line } } }]
    })) }]
  }, null, 2);
  if (mode === 'github') {
    const escape = (s: string) => s.replaceAll('%', '%25').replaceAll('\r', '%0D').replaceAll('\n', '%0A');
    return findings.map(f => `::${f.severity === 'medium' ? 'warning' : 'error'} file=${escape(f.path).replaceAll(',', '%2C').replaceAll(':', '%3A')},line=${f.line},title=${f.ruleId} ${f.severity.toUpperCase()}::${escape(f.title + '. Fix: ' + f.fix)}`).join('\n');
  }
  const summary = `PGSec · ${findings.length} findings · CIS PostgreSQL checks`;
  if (mode === 'markdown') {
    const code = (s: string) => '<code>' + s.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;').replaceAll('|', '&#124;').replace(/[\r\n]+/g, ' ') + '</code>';
    return `## ${summary}\n\nSeverity | Rule | Location | Suggested change\n---|---|---|---\n` + findings.map(f => `${f.severity.toUpperCase()} | ${f.ruleId} ${f.title} | ${code(f.path + ':' + f.line)} | ${code(f.fix)}`).join('\n');
  }
  return [summary, ...findings.map(f => `${f.path}:${f.line} ${f.severity.toUpperCase()} ${f.ruleId} ${f.title}\n  ${f.fix}`)].join('\n');
}
