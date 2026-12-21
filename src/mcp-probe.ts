import { explainRule, fingerprint, scanContent, summarize, type Finding, type ScanResult } from './core/index.ts'
import { complianceForRule } from './core/compliance.ts'
import { readMcpToolLock } from './mcp-lock.ts'
import { probeTools, type Tool } from './mcp-transport.ts'
import { canonical, sha256 } from './vendor/mcpguard/index.ts'

const reportFile = 'live-mcp-tools.json'
const probeEngines = ['MCPGuard', 'LLMGate'] as const

async function lockDrift(name: string, tools: readonly Tool[], pins: ReadonlyMap<string, string>): Promise<Finding[]> {
  const rule = explainRule('MG007', 'MCPGuard')!
  const compliance = complianceForRule('MCPGuard', 'MG013')
  const findings: Finding[] = []
  const seen = new Set<string>()
  function finding(tool: string, change: 'added' | 'changed' | 'removed', line: number) {
    findings.push({
      engine: 'MCPGuard', tool: 'MCPGuard', ruleId: 'MG007', file: reportFile, line, severity: 'critical',
      title: 'MCP tool lock drift', message: `MCP tool ${change} since the lock was generated.`,
      fix: 'Review the tool changes before updating the MCP lock.', url: rule.url, category: rule.category, compliance,
      fingerprint: fingerprint('MCPGuard', 'MG007', reportFile, `${name}\0${tool}\0${change}`),
    })
  }
  const hashes = await Promise.all(tools.map(tool => pins.has(tool.name) ? sha256(canonical(tool)) : undefined))
  for (const [index, tool] of tools.entries()) {
    seen.add(tool.name)
    const previous = pins.get(tool.name)
    if (previous === undefined) finding(tool.name, 'added', index + 2)
    else if (previous !== hashes[index]) finding(tool.name, 'changed', index + 2)
  }
  for (const tool of pins.keys()) if (!seen.has(tool)) finding(tool, 'removed', 1)
  return findings
}

export async function probeMcp(options: { stdio?: string; url?: string; allowLocal?: boolean; timeout?: string; lock?: string }): Promise<ScanResult> {
  const pins = options.lock === undefined ? undefined : readMcpToolLock(options.lock)
  const { name, tools } = await probeTools(options)
  const lines = tools.map(tool => JSON.stringify(tool, (_, value) => {
    if (typeof value === 'number' && !Number.isFinite(value)) throw new Error('Invalid MCP protocol response.')
    return value
  }))
  const content = `{"mcpServers":{${JSON.stringify(name)}:{"tools":[\n${lines.join(',\n')}\n]}}}`
  const report = scanContent(reportFile, content, { only: probeEngines })
  if (report.parseError) throw new Error('Cannot scan MCP tool metadata within the scan limits.')
  if (!pins) return report
  const drift = await lockDrift(name, tools, pins(name))
  return drift.length ? { ...report, ...summarize([...report.findings, ...drift], report.coverage) } : report
}
