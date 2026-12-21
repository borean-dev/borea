#!/usr/bin/env node
import { spawnSync } from 'node:child_process'
import { readFileSync, writeFileSync } from 'node:fs'
import { parseArgs } from 'node:util'
import { writeBaseline } from './baseline.ts'
import { benchFormats, formatBenchmark, runBenchmark, type BenchFormat } from './bench/runner.ts'
import { checkDomain } from './check-domain.ts'
import { buildAiBom, diffSpecs, explainRule, fails, formatAiBomText, formatReport, listRules, parseComplianceFrameworks, parseEngineList, parseProfile, parseThreshold, profileNames, reportFormats, severities, VERSION } from './core/index.ts'
import { formatPatchPreview, formatRuleCatalog, ruleCatalogFormats } from './core/formatters.ts'
import type { ReportFormat } from './core/index.ts'
import { scanPaths, type RepositoryOptions } from './fs-scanner.ts'
import { init } from './init.ts'
import { pullPolicy, pushScan } from './governance-client.ts'
import { checkHook, installHooks } from './hooks.ts'
import { generateMcpLock, verifyMcpLock } from './mcp-lock.ts'
import { probeMcp } from './mcp-probe.ts'
import { runMcp } from './mcp.ts'

const usage = `Borea DevSecOps ${VERSION}
Usage: borea <command> [options]

  scan [paths...]              Scan files and directories (default: .)
  fix [paths...]               Apply safe fixes; --dry-run prints a patch
  aibom [paths...]             CycloneDX 1.6 AI inventory; --format json|text, --output <path>
  diff <old-file> <new-file>    Compare OpenAPI or Protobuf contracts
  init                         Write .borea.toml (add --ci for workflow, baseline & agent hooks)
                               --pr [--dry-run] prepares a local setup branch; --warn-only for nonblocking CI
  baseline [paths...]          Snapshot active findings; --output sets the path
  rules                        List rules; --engine, --severity, --json, --compliance
  explain <RULE_ID>            Explain a rule; Engine/RULE_ID disambiguates
  check <domain>               Check public DNS, TLS, HTTP headers and HTML SRI
  mcp                          Serve Borea tools over JSON-RPC stdio
  hook install                 Add agent and Git guardrails; --target, --dir, --profile, --fail-on
  hook check                   Check proposed Claude Code changes from stdin; --profile, --fail-on
  mcp-probe                    Inspect live MCP tool metadata; --stdio <command> or --url <URL>
                               --allow-local, --timeout <ms>, --lock <file>, --format, --fail-on
  mcp-lock generate [paths...] Lock MCP servers and tools; --output
  mcp-lock verify [paths...]   Check MCP lock drift; --lock
  push [paths...]              Scan and send a report; --url, --repo, --token, --fail-on
  policy pull                  Fetch a policy; --url, --token, --output, --trust-key <secret-or-env:VAR>
  bench                        Run the canonical benchmark; add --buffs for mutated cases
                               --format text|json|markdown, --output

Scan options:
  --only <engines>  --exclude <engines>  Comma-separated engine names
  --profile <name>                       ${profileNames.join('|')}
  --fail-on <level>                      ${severities.join('|')}|none (default: high)
  --format <format>                      ${reportFormats.join('|')} (default: text)
  --changed-only [ref]                   Scan tracked changes and new files (default ref: HEAD)
  --config <path>  --baseline <path>  --no-baseline  --include-tests
  --fix  --dry-run  --no-color  --quiet
  --compliance <frameworks>              soc2, iso27001, hipaa, pci, owasp-llm, mitre-atlas, avid, or all
  --push <url>                           Send scan results to governance; --repo, --token

Exit codes: 0 pass, 1 input/operational error, 2 threshold reached, drift, or benchmark mismatch.`

const options = {
  format: { type: 'string' }, 'fail-on': { type: 'string' }, only: { type: 'string' }, exclude: { type: 'string' },
  'changed-only': { type: 'string' }, config: { type: 'string' }, baseline: { type: 'string' }, 'no-baseline': { type: 'boolean' },
  fix: { type: 'boolean' }, 'dry-run': { type: 'boolean' }, 'no-color': { type: 'boolean' }, quiet: { type: 'boolean' },
  output: { type: 'string' }, engine: { type: 'string' }, severity: { type: 'string' }, json: { type: 'boolean' },
  compliance: { type: 'string' }, target: { type: 'string' }, dir: { type: 'string' }, lock: { type: 'string' },
  profile: { type: 'string' }, buffs: { type: 'boolean' }, stdio: { type: 'string' }, timeout: { type: 'string' },
  'allow-local': { type: 'boolean' }, 'include-tests': { type: 'boolean' }, ci: { type: 'boolean' },
  pr: { type: 'boolean' }, 'warn-only': { type: 'boolean' }, 'trust-key': { type: 'string' },
  url: { type: 'string' }, repo: { type: 'string' }, token: { type: 'string' }, push: { type: 'string' },
  help: { type: 'boolean', short: 'h' }, version: { type: 'boolean', short: 'v' },
} as const
const repositoryFlags = ['only', 'exclude', 'changed-only', 'config', 'baseline', 'no-baseline', 'include-tests']
const outputFlags = ['format', 'fail-on', 'no-color', 'quiet']
const commands: Readonly<Record<string, readonly string[]>> = {
  scan: [...repositoryFlags, ...outputFlags, 'fix', 'dry-run', 'compliance', 'profile', 'push', 'repo', 'token'],
  fix: [...repositoryFlags, 'dry-run', 'quiet', 'format'],
  aibom: [...repositoryFlags, 'output', 'format'],
  diff: outputFlags, check: outputFlags,
  init: ['ci', 'pr', 'dry-run', 'warn-only', 'fail-on'], baseline: [...repositoryFlags.filter(flag => flag !== 'baseline' && flag !== 'no-baseline'), 'output'],
  rules: ['engine', 'severity', 'json', 'format', 'compliance'], explain: [], mcp: [],
  'hook install': ['target', 'dir', 'fail-on', 'profile'], 'hook check': ['fail-on', 'profile'],
  'mcp-lock generate': ['output'], 'mcp-lock verify': ['lock'],
  'mcp-probe': [...outputFlags, 'stdio', 'url', 'timeout', 'allow-local', 'lock'],
  push: [...repositoryFlags, 'url', 'repo', 'token', 'fail-on'], 'policy pull': ['url', 'token', 'output', 'trust-key'],
  bench: ['format', 'output', 'buffs'],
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

function governanceRepository(repo?: string): string {
  if (repo) return repo
  if (process.env.GITHUB_REPOSITORY) return process.env.GITHUB_REPOSITORY
  const origin = spawnSync('git', ['config', '--get', 'remote.origin.url'], { encoding: 'utf8', timeout: 2000, maxBuffer: 8192 }).stdout?.trim()
  const path = origin && (URL.parse(origin)?.pathname || /^[^\s/]+:([^:\s]+)$/.exec(origin)?.[1])
  const name = path?.replace(/^\/|\/$/g, '').replace(/\.git$/, '')
  if (!name || !/^[\w.-]+\/[\w.-]+$/.test(name)) throw Error('Pass --repo <owner/repo> or configure a Git origin.')
  return name
}

async function main() {
  const { positionals: [verb, ...paths], values } = parseArgs({ args: optionalRef(process.argv.slice(2)), allowPositionals: true, options })
  const command = verb === 'hook' || verb === 'mcp-lock' || verb === 'policy' ? `${verb} ${paths.shift() ?? ''}`.trimEnd() : verb
  if (values.version) { console.log(VERSION); return }
  if (values.help || !command) { console.log(usage); return }
  if (!Object.hasOwn(commands, command)) throw Error(`Unknown command: ${command}. See borea --help.`)
  for (const option of Object.keys(values)) {
    if (!commands[command].includes(option)) throw Error(`--${option} is not an option for borea ${command}.`)
  }
  if (values.baseline && values['no-baseline']) throw Error('Choose --baseline or --no-baseline, not both.')
  const format = (values.format ?? (command === 'aibom' ? 'json' : 'text')) as ReportFormat
  if (!reportFormats.includes(format)) throw Error(`Choose --format ${reportFormats.join('|')}.`)
  if (format === 'aibom' && command !== 'scan') throw Error('Use --format aibom with borea scan.')
  const profile = values.profile === undefined ? undefined : parseProfile(values.profile)
  const threshold = values['fail-on'] === undefined ? profile?.threshold : parseThreshold(values['fail-on'])
  const compliance = values.compliance === undefined ? profile?.compliance : parseComplianceFrameworks(values.compliance)
  const color = !values['no-color'] && !Object.hasOwn(process.env, 'NO_COLOR') && process.stdout.isTTY === true
  const repo: RepositoryOptions = {
    only: values.only === undefined ? profile?.only : parseEngineList(values.only),
    exclude: values.exclude === undefined ? undefined : parseEngineList(values.exclude),
    configPath: values.config, baselinePath: values.baseline, noBaseline: values['no-baseline'],
    changedOnly: values['changed-only'] === '' ? true : values['changed-only'], dryRun: values['dry-run'],
    includeTests: values['include-tests'],
  }

  switch (command) {
    case 'scan': case 'fix': {
      if (command === 'fix' && !['text', 'json', 'agent'].includes(format)) throw Error('Choose --format text|json|agent for borea fix.')
      if (command === 'scan' && values['dry-run'] && !values.fix) throw Error('Use --dry-run with borea scan --fix or borea fix.')
      if (values.push === undefined && (values.repo !== undefined || values.token !== undefined)) throw Error('Use --repo and --token with borea scan --push.')
      const report = scanPaths(paths, { ...repo, fix: command === 'fix' || values.fix,
        inventory: format === 'aibom' && !values.quiet, captureSources: command === 'scan' && format === 'text' && !values.quiet })
      if (report.parseError && !['agent', 'avid', 'json', 'markdown', 'aibom'].includes(format)) throw Error(report.parseError)
      if (values.push !== undefined && !report.parseError) {
        const response = await pushScan(values.push, governanceRepository(values.repo), report, values.token)
        if (!values.quiet && format !== 'agent') console.error(JSON.stringify(response, null, 2) ?? 'Scan sent.')
      }
      if (!values.quiet) {
        if ((command === 'fix' || values.fix) && format === 'text') {
          const output = command === 'fix' ? process.stdout : process.stderr
          if (!report.fixes.length) output.write('No safe fixes available.\n')
          for (const fix of report.fixes) {
            const label = fix.applied ? 'applied' : values['dry-run'] ? 'preview' : 'not applied'
            output.write(`[${fix.status}] ${JSON.stringify(fix.file)}: ${label} ${fix.fixId}\n`)
          }
          for (const patch of report.patches) output.write(formatPatchPreview(patch))
        }
        if (command === 'scan' || format !== 'text') console.log(formatReport(report, format, { color, compliance, sources: report.sources }))
      }
      if (report.parseError) process.exitCode = 1
      else if (command === 'scan' && fails(report, threshold ?? report.failOn ?? 'high')) process.exitCode = 2
      return
    }
    case 'aibom': {
      if (format !== 'json' && format !== 'text') throw Error('Choose --format json|text for borea aibom.')
      const report = scanPaths(paths, { ...repo, inventory: true })
      const bom = buildAiBom(report.sources!, report.coverage)
      const output = format === 'json' ? JSON.stringify(bom, null, 2) : formatAiBomText(bom)
      if (values.output !== undefined) writeFileSync(values.output, `${output}\n`)
      else console.log(output)
      if (report.parseError) process.exitCode = 1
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
      if (values['warn-only'] && threshold && threshold !== 'none') throw Error('Choose either --warn-only or a blocking --fail-on threshold.')
      init({ ci: values.ci, pr: values.pr, dryRun: values['dry-run'], threshold: values['warn-only'] ? 'none' : threshold })
      return
    }
    case 'rules': {
      checkArity(paths, 0, command)
      const engines = values.engine === undefined ? undefined : parseEngineList(values.engine)
      if (engines && engines.length !== 1) throw Error('Choose exactly one --engine.')
      const severity = values.severity === undefined ? undefined : parseThreshold(values.severity)
      if (severity === 'none') throw Error('--severity requires a finding severity, not none.')
      const rules = listRules({ engine: engines?.[0], severity })
      const catalogFormat = values.json ? 'json' : format
      if (!ruleCatalogFormats.includes(catalogFormat)) throw Error(`Choose --format ${ruleCatalogFormats.join('|')} for borea rules.`)
      console.log(formatRuleCatalog(rules, catalogFormat, compliance))
      return
    }
    case 'explain': {
      checkArity(paths, 1, command)
      const rule = explainRule(paths[0])
      if (!rule) throw Error(`Unknown rule: ${paths[0]}. See borea rules.`)
      console.log(`${rule.engine}/${rule.id} [${rule.severity}] ${rule.title}\n\n${rule.summary}\n\nFix: ${rule.fix}\n${rule.url}`)
      return
    }
    case 'hook install': {
      checkArity(paths, 0, command)
      const installed = installHooks({ directory: values.dir, targets: values.target, threshold, profile: values.profile })
      if (installed.length) console.log(`Borea guardrails: ${installed.join(', ')}`)
      return
    }
    case 'hook check': {
      checkArity(paths, 0, command)
      if (process.stdin.isTTY) return
      const report = checkHook(readFileSync(0, 'utf8'), threshold ?? 'high', undefined, values.profile)
      if (fails(report, threshold ?? 'high')) {
        console.error(formatReport(report, 'agent'))
        process.exitCode = 2
      }
      return
    }
    case 'mcp-probe': {
      checkArity(paths, 0, command)
      if (!(['text', 'json', 'agent', 'sarif', 'avid'] as const).some(value => value === format)) {
        throw Error('Choose --format text|json|agent|sarif|avid for borea mcp-probe.')
      }
      const report = await probeMcp({ stdio: values.stdio, url: values.url, timeout: values.timeout, allowLocal: values['allow-local'], lock: values.lock })
      if (!values.quiet) console.log(formatReport(report, format, { color }))
      if (fails(report, threshold ?? 'high')) process.exitCode = 2
      return
    }
    case 'mcp-lock generate': {
      const output = await generateMcpLock(paths, values.output)
      console.log(`Saved MCP lock to ${output}.`)
      return
    }
    case 'mcp-lock verify': {
      const result = await verifyMcpLock(paths, values.lock)
      if (result.ok) console.log('MCP lock verified.')
      else {
        for (const change of result.changes) console.error(change)
        process.exitCode = 2
      }
      return
    }
    case 'push': {
      if (!values.url) throw Error('Pass --url <governance URL>.')
      if (!values.repo) throw Error('Pass --repo <owner/repo>.')
      const report = scanPaths(paths, repo)
      if (report.parseError) throw Error(report.parseError)
      console.log(JSON.stringify(await pushScan(values.url, values.repo, report, values.token), null, 2) ?? 'Scan sent.')
      if (fails(report, threshold ?? report.failOn ?? 'high')) process.exitCode = 2
      return
    }
    case 'policy pull':
      checkArity(paths, 0, command)
      if (!values.url) throw Error('Pass --url <governance URL>.')
      await pullPolicy(values.url, values.output, values.token, values['trust-key'])
      console.log(`Saved policy to ${values.output ?? '.borea.toml'}.`)
      return
    case 'bench': {
      checkArity(paths, 0, command)
      if (!benchFormats.includes(format as BenchFormat)) throw Error(`Choose --format ${benchFormats.join('|')} for borea bench.`)
      const result = runBenchmark(values.buffs)
      const output = formatBenchmark(result, format as BenchFormat)
      if (values.output !== undefined) writeFileSync(values.output, `${output}\n`)
      else console.log(output)
      if (result.falseNegatives || result.falsePositives) process.exitCode = 2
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
