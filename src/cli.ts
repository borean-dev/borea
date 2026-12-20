#!/usr/bin/env node
import { readFileSync, writeFileSync } from 'node:fs'
import { parseArgs } from 'node:util'
import { writeBaseline } from './baseline.ts'
import { checkDomain } from './check-domain.ts'
import { diffSpecs, engineNames, explainRule, fails, formatReport, listRules, parseEngineList, parseThreshold, reportFormats, severities, VERSION } from './core/index.ts'
import type { ReportFormat } from './core/index.ts'
import { inspectPaths, scanPaths, type RepositoryOptions } from './fs-scanner.ts'
import { runMcp } from './mcp.ts'

const usage = `Borea DevSecOps ${VERSION}
Usage: borea <command> [options]

  scan [paths...]              Scan files and directories (default: .)
  fix [paths...]               Apply safe fixes; --dry-run prints a patch
  diff <old-file> <new-file>    Compare OpenAPI or Protobuf contracts
  init                         Write .borea.toml for this repository
  baseline [paths...]          Snapshot active findings; --output sets the path
  rules                        List rules; --engine, --severity, --json
  explain <RULE_ID>            Explain a rule; Engine/RULE_ID disambiguates
  check <domain>               Check public DNS, TLS, HTTP headers and HTML SRI
  mcp                          Serve Borea tools over JSON-RPC stdio

Scan options:
  --only <engines>  --exclude <engines>  Comma-separated engine names
  --fail-on <level>                      ${severities.join('|')}|none (default: high)
  --format <format>                      ${reportFormats.join('|')} (default: text)
  --changed-only [ref]                   Scan tracked changes and new files (default ref: HEAD)
  --config <path>  --baseline <path>  --no-baseline
  --fix  --dry-run  --no-color  --quiet

Exit codes: 0 pass, 1 input/operational error, 2 findings reached the threshold.`

const options = {
  format: { type: 'string' }, 'fail-on': { type: 'string' }, only: { type: 'string' }, exclude: { type: 'string' },
  'changed-only': { type: 'string' }, config: { type: 'string' }, baseline: { type: 'string' }, 'no-baseline': { type: 'boolean' },
  fix: { type: 'boolean' }, 'dry-run': { type: 'boolean' }, 'no-color': { type: 'boolean' }, quiet: { type: 'boolean' },
  output: { type: 'string' }, engine: { type: 'string' }, severity: { type: 'string' }, json: { type: 'boolean' },
  help: { type: 'boolean', short: 'h' }, version: { type: 'boolean', short: 'v' },
} as const
const repositoryFlags = ['only', 'exclude', 'changed-only', 'config', 'baseline', 'no-baseline']
const outputFlags = ['format', 'fail-on', 'no-color', 'quiet']
const commands: Readonly<Record<string, readonly string[]>> = {
  scan: [...repositoryFlags, ...outputFlags, 'fix', 'dry-run'],
  fix: [...repositoryFlags, 'dry-run', 'quiet'],
  diff: outputFlags, check: outputFlags,
  init: [], baseline: [...repositoryFlags.filter(flag => flag !== 'baseline' && flag !== 'no-baseline'), 'output'],
  rules: ['engine', 'severity', 'json'], explain: [], mcp: [],
}

function optionalRef(args: readonly string[]): string[] {
  const out: string[] = []
  for (let i = 0; i < args.length; i++) {
    const arg = args[i]
    if (arg === '--') return out.concat(args.slice(i))
    if (arg !== '--changed-only') out.push(arg)
    else if (args[i + 1] && !args[i + 1].startsWith('-')) out.push(`--changed-only=${args[++i]}`)
    else out.push('--changed-only=')
  }
  return out
}

function checkArity(paths: string[], count: number, command: string) {
  if (paths.length !== count) throw Error(`Expected ${count} argument${count === 1 ? '' : 's'} for borea ${command}. See borea --help.`)
}

async function main() {
  const { positionals: [command, ...paths], values } = parseArgs({ args: optionalRef(process.argv.slice(2)), allowPositionals: true, options })
  if (values.version) { console.log(VERSION); return }
  if (values.help || !command) { console.log(usage); return }
  if (!Object.hasOwn(commands, command)) throw Error(`Unknown command: ${command}. See borea --help.`)
  for (const option of Object.keys(values)) {
    if (!commands[command].includes(option)) throw Error(`--${option} is not an option for borea ${command}.`)
  }
  if (values.baseline && values['no-baseline']) throw Error('Choose --baseline or --no-baseline, not both.')
  const format = (values.format ?? 'text') as ReportFormat
  if (!reportFormats.includes(format)) throw Error(`Choose --format ${reportFormats.join('|')}.`)
  const threshold = values['fail-on'] === undefined ? undefined : parseThreshold(values['fail-on'])
  const color = !values['no-color'] && !Object.hasOwn(process.env, 'NO_COLOR') && process.stdout.isTTY === true
  const repo: RepositoryOptions = {
    only: values.only === undefined ? undefined : parseEngineList(values.only),
    exclude: values.exclude === undefined ? undefined : parseEngineList(values.exclude),
    configPath: values.config, baselinePath: values.baseline, noBaseline: values['no-baseline'],
    changedOnly: values['changed-only'] === '' ? true : values['changed-only'], dryRun: values['dry-run'],
  }

  switch (command) {
    case 'scan': case 'fix': {
      if (command === 'scan' && values['dry-run'] && !values.fix) throw Error('Use --dry-run with borea scan --fix or borea fix.')
      const report = scanPaths(paths, { ...repo, fix: command === 'fix' || values.fix,
        captureSources: command === 'scan' && format === 'text' && !values.quiet })
      if (report.parseError) throw Error(report.parseError)
      if (!values.quiet) {
        const showFixes = command === 'fix' ? console.log : console.error
        if (command === 'fix' || values.fix) {
          if (values['dry-run']) {
            if (report.fixes.length) (command === 'fix' ? process.stdout : process.stderr).write(report.fixes.map(f => f.diff).join(''))
            else showFixes('No safe fixes available.')
          } else if (report.fixes.length) {
            for (const fix of report.fixes) showFixes(`${fix.file}: applied ${fix.appliedRules.join(', ')}`)
          } else showFixes('No safe fixes available.')
        }
        if (command === 'scan') console.log(formatReport(report, format, { color, sources: report.sources }))
      }
      if (command === 'scan' && fails(report, threshold ?? report.failOn ?? 'high')) process.exitCode = 2
      return
    }
    case 'diff': {
      checkArity(paths, 2, command)
      const report = diffSpecs(paths[0], readFileSync(paths[0], 'utf8'), paths[1], readFileSync(paths[1], 'utf8'))
      if (!values.quiet) console.log(formatReport(report, format, { color }))
      if (fails(report, threshold ?? 'high')) process.exitCode = 2
      return
    }
    case 'check': {
      checkArity(paths, 1, command)
      const report = await checkDomain(paths[0])
      if (!values.quiet) console.log(formatReport(report, format, { color }))
      if (fails(report, threshold ?? 'high')) process.exitCode = 2
      return
    }
    case 'baseline': {
      const report = scanPaths(paths, { ...repo, noBaseline: true })
      if (report.parseError) throw Error(report.parseError)
      const output = values.output ?? '.borea-baseline.json'
      writeBaseline(output, report.findings)
      console.log(`Saved ${report.summary.total} active findings to ${output}.`)
      return
    }
    case 'init': {
      checkArity(paths, 0, command)
      const found = inspectPaths([], { noConfig: true, noBaseline: true })
      const suggested = found.length ? found : engineNames
      const text = ['# Borea DevSecOps repository policy', 'fail_on = "high"', '',
        `# ${found.length ? 'Detected engines' : 'Available engines'}. Uncomment to restrict coverage.`,
        `# only = ${JSON.stringify(suggested)}`, '# exclude_engines = []', '# disable_rules = []',
        '# ignore_paths = ["vendor/**"]', '# baseline = ".borea-baseline.json"', '',
        '# [severity_overrides]', '# "GHALint/GA001" = "medium"', ''].join('\n')
      writeFileSync('.borea.toml', text, { flag: 'wx' })
      console.log('Created .borea.toml.')
      return
    }
    case 'rules': {
      checkArity(paths, 0, command)
      const engines = values.engine === undefined ? undefined : parseEngineList(values.engine)
      if (engines && engines.length !== 1) throw Error('Choose exactly one --engine.')
      const severity = values.severity === undefined ? undefined : parseThreshold(values.severity)
      if (severity === 'none') throw Error('--severity requires a finding severity, not none.')
      const rules = listRules({ engine: engines?.[0], severity })
      console.log(values.json ? JSON.stringify(rules, null, 2) : rules.map(r => `${r.engine}/${r.id}\t${r.severity}\t${r.title}`).join('\n'))
      return
    }
    case 'explain': {
      checkArity(paths, 1, command)
      const rule = explainRule(paths[0])
      if (!rule) throw Error(`Unknown rule: ${paths[0]}. See borea rules.`)
      console.log(`${rule.engine}/${rule.id} [${rule.severity}] ${rule.title}\n\n${rule.summary}\n\nFix: ${rule.fix}\n${rule.url}`)
      return
    }
    case 'mcp':
      checkArity(paths, 0, command)
      await runMcp()
  }
}

try { await main() }
catch (error) {
  const message = error instanceof Error ? error.message : 'Operation failed.'
  console.error('borea:', message.replace(/[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/g, ' '))
  process.exitCode = 1
}
