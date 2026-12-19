import { lstatSync, readFileSync, readdirSync } from 'node:fs'
import { basename, join, relative, resolve, sep } from 'node:path'
import type { Detector, Finding, Tool } from './rules.ts'
import { workflow, kubernetes } from './detectors/yaml.ts'
import { terraform } from './detectors/terraform.ts'
import { plan, manifest } from './detectors/json.ts'
import { sql, nginx, cron, env, certificate } from './detectors/config.ts'

const ignored = ['node_modules', '.git', 'dist', 'build', '.next']
const routes: [RegExp, Detector, ...Tool[]][] = [
  [/^.+\.tf$/, terraform, 'SGBrake', 'S3Guard', 'IAMLeast'],
  [/tfplan.*\.json$/, plan, 'PlanBrake'],
  [/^(?:mcp|.*(?:claude_desktop_config|tools).*)\.json$/, manifest, 'MCPGuard'],
  [/\.ya?ml$/, kubernetes, 'KubeGate', 'RBACLint'],
  [/\.sql$/, sql, 'DDLWatch'],
  [/^nginx.*\.conf$/, nginx, 'NginxSec'],
  [/\.(?:crt|pem)$/, certificate, 'CertLint'],
  [/^\.env\.(example|template)$/, env, 'EnvGuard'],
  [/cron/i, cron, 'CronLint'],
]

export function scan(path = '.', only?: Set<Tool>): Finding[] {
  const findings: Finding[] = []
  function visit(absolute: string) {
    const name = basename(absolute)
    const file = relative(process.cwd(), absolute).split(sep).join('/')
    const isWorkflow = /(?:^|\/)\.github\/workflows\/[^/]+\.ya?ml$/.test(absolute.split(sep).join('/'))
    const route = routes.find(([pattern]) => pattern.test(name))
    if (!route || (only && !(isWorkflow ? only.has('GHALint') : route.slice(2).some(t => only.has(t as Tool))))) return
    const detect = isWorkflow ? workflow : route[1]
    const source = readFileSync(absolute, 'utf8')
    try {
      detect(source, (tool, ruleId, line, severity, message, fix) => {
        if (!only || only.has(tool)) findings.push({ tool, ruleId, file, line, severity, message, fix })
      })
    } catch (error) {
      // JSON parser diagnostics can include plan values or credentials.
      if (error instanceof SyntaxError) throw Error(`Invalid JSON: ${file}`)
      throw error
    }
  }
  function walk(dir: string) {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      if (entry.isDirectory() && !ignored.includes(entry.name)) walk(join(dir, entry.name))
      else if (entry.isFile()) visit(join(dir, entry.name))
    }
  }
  const root = resolve(path)
  const stat = lstatSync(root)
  if (stat.isDirectory()) walk(root)
  else if (stat.isFile()) visit(root)
  else throw Error('Choose a regular file or directory.')
  return findings.sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line)
}
