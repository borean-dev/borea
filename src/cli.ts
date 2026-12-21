#!/usr/bin/env node
import { spawnSync } from 'node:child_process'
import { readFileSync, writeFileSync, writeSync } from 'node:fs'
import { resolve } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { parseArgs } from 'node:util'
import { writeBaseline, writeFileAtomically } from './baseline.ts'
import { benchFormats, formatBenchmark, runBenchmark, type BenchFormat } from './bench/runner.ts'
import { checkDomain } from './check-domain.ts'
import { buildAiBom, diffSpecs, explainRule, fails, formatAiBomText, formatReport, listRules, parseComplianceFrameworks, parseEngineList, parseProfile, parseThreshold, profileNames, reportFormats, severities, VERSION } from './core/index.ts'
import { formatPatchPreview, formatRuleCatalog, ruleCatalogFormats } from './core/formatters.ts'
import { ingestReports, mergeReports } from './core/ingest.ts'
import type { ReportFormat } from './core/index.ts'
import { createDeploymentReceipt, verifyClosure } from './deploy-receipt.ts'
import { scanCommit, scanPaths, type RepositoryOptions } from './fs-scanner.ts'
import { parseStrictJson, verifyEvidence } from './verify-evidence.ts'
import { init } from './init.ts'
import { pullPolicy, pushDeployment, pushScan } from './governance-client.ts'
import { checkHook, installHooks } from './hooks.ts'
import { generateMcpLock, verifyMcpLock } from './mcp-lock.ts'
import { probeMcp } from './mcp-probe.ts'
import { runMcp } from './mcp.ts'
import { runMcpProxy } from './mcp-proxy.ts'
import { verifyReceipts } from './receipts.ts'
import { redactSecrets } from './core/adapters/secret.ts'

const usage = `Borea DevSecOps ${VERSION}
Usage: borea <command> [options]

  scan [paths...]              Scan files and directories (default: .)
  import <files...>            Review SARIF 2.1.0 and CycloneDX 1.4–1.6 JSON reports
                               --format text|json|sarif|markdown|html|agent|avid|oscal, --fail-on, --push
  oscal [paths...]             OSCAL 1.1.2 assessment results and POA&M
                               --output <file>, --system-name <name>, --profile <name>, --import <paths>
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
  mcp-proxy                    Mediate MCP stdio; --stdio <command> or --url <URL> [--allow-local]
                               --lock <file>, --mode block|quarantine|audit, --timeout <ms>
                               --receipts <file.jsonl>, --receipt-key <secret-or-env:VAR>
                               --push-receipts <governance URL>, --token <token>
  verify-receipts <file.jsonl> Verify signed actions; --receipt-key <secret-or-env:VAR>
  verify-evidence <path>       Verify an auditor bundle or directory offline
                               --trust-key <secret-or-env:VAR>, --format text|json
  deploy-receipt               --repo <owner/repo> --commit <sha> --artifact <digest> --env <environment>
                               --status rolled_out|partial|rolled_back, --replicas-updated <n>, --replicas-total <n>
                               --receipt-key <secret-or-env:VAR>, --output <file>, --push <url>, --token, --oidc
  verify-closure               --scan <scan.json> --receipt <receipt.json> [--receipt-key <secret-or-env:VAR>]
  push [paths...]              Scan and send a report; --url, --repo, --token, --oidc, --fail-on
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
  --import <paths>                       Merge comma-separated report paths with native checks
  --output <file>                        Write a scan or import report instead of stdout
  --system-name <name>                   Name the assessed system in OSCAL reports
  --push <url>                           Send scan/import to governance; --repo, --token or --oidc

Exit codes: 0 pass, 1 input/operational error, 2 threshold reached, drift, verification failure or benchmark mismatch.`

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
  import: { type: 'string' }, oidc: { type: 'boolean' },
  'system-name': { type: 'string' }, commit: { type: 'string' }, artifact: { type: 'string' }, env: { type: 'string' },
  status: { type: 'string' }, 'replicas-updated': { type: 'string' }, 'replicas-total': { type: 'string' },
  scan: { type: 'string' }, receipt: { type: 'string' },
  mode: { type: 'string' }, receipts: { type: 'string' }, 'receipt-key': { type: 'string' }, 'push-receipts': { type: 'string' },
  help: { type: 'boolean', short: 'h' }, version: { type: 'boolean', short: 'v' },
} as const
const repositoryFlags = ['only', 'exclude', 'changed-only', 'config', 'baseline', 'no-baseline', 'include-tests']
const outputFlags = ['format', 'fail-on', 'no-color', 'quiet']
const reviewFlags = [...outputFlags, 'push', 'repo', 'token', 'oidc', 'output', 'system-name']
const commands: Readonly<Record<string, readonly string[]>> = {
  scan: [...repositoryFlags, ...reviewFlags, 'fix', 'dry-run', 'compliance', 'profile', 'import'],
  import: reviewFlags,
  oscal: [...repositoryFlags, 'output', 'system-name', 'compliance', 'profile', 'import', 'fail-on'],
  'verify-evidence': ['trust-key', 'format'],
  'deploy-receipt': ['repo', 'commit', 'artifact', 'env', 'status', 'replicas-updated', 'replicas-total', 'receipt-key', 'output', 'push', 'token', 'oidc'],
  'verify-closure': ['scan', 'receipt', 'receipt-key'],
  fix: [...repositoryFlags, 'dry-run', 'quiet', 'format'],
  aibom: [...repositoryFlags, 'output', 'format'],
  diff: outputFlags, check: outputFlags,
  init: ['ci', 'pr', 'dry-run', 'warn-only', 'fail-on'], baseline: [...repositoryFlags.filter(flag => flag !== 'baseline' && flag !== 'no-baseline'), 'output'],
  rules: ['engine', 'severity', 'json', 'format', 'compliance'], explain: [], mcp: [],
  'hook install': ['target', 'dir', 'fail-on', 'profile'], 'hook check': ['fail-on', 'profile'],
  'mcp-lock generate': ['output'], 'mcp-lock verify': ['lock'],
  'mcp-probe': [...outputFlags, 'stdio', 'url', 'timeout', 'allow-local', 'lock'],
  'mcp-proxy': ['stdio', 'url', 'timeout', 'allow-local', 'lock', 'mode', 'receipts', 'receipt-key', 'push-receipts', 'token'],
  'verify-receipts': ['receipt-key'],
  push: [...repositoryFlags, 'url', 'repo', 'token', 'oidc', 'fail-on'], 'policy pull': ['url', 'token', 'output', 'trust-key'],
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

// Bun's console may still have buffered data when a compiled command exits.
// Advance by bytes actually written, including on nonblocking pipes.
async function output(text: string, fd = 1) {
  const bytes = Buffer.from(text)
  for (let offset = 0; offset < bytes.length;) {
    try { offset += writeSync(fd, bytes, offset, bytes.length - offset) }
    catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'EAGAIN') throw error
      await delay(1)
    }
  }
}

async function emitReport(text: string, file?: string) {
  if (file === undefined) return output(text + '\n')
  try { writeFileAtomically(resolve(file), text + '\n', 0o600) }
  catch { throw Error('Cannot write report; expected a writable regular file.') }
}

function* reportDocuments(files: ReadonlySet<string>) {
  for (const path of files) {
    let content: string
    try { content = readFileSync(path, 'utf8') }
    catch { throw Error('Cannot read imported report.') }
    yield content
  }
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
  const format = (values.format ?? (command === 'oscal' ? 'oscal' : command === 'aibom' ? 'json' : 'text')) as ReportFormat
  if (!reportFormats.includes(format)) throw Error(`Choose --format ${reportFormats.join('|')}.`)
  if (format === 'aibom' && command !== 'scan') throw Error('Use --format aibom with borea scan.')
  if (format === 'oscal' && !['oscal', 'scan', 'import'].includes(command)) throw Error('Use --format oscal with scan or import.')
  if (values['system-name'] !== undefined && format !== 'oscal') throw Error('Use --system-name with OSCAL output.')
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
    case 'scan': case 'fix': case 'import': case 'oscal': {
      if (command === 'fix' && !['text', 'json', 'agent'].includes(format)) throw Error('Choose --format text|json|agent for borea fix.')
      if (command === 'scan' && values['dry-run'] && !values.fix) throw Error('Use --dry-run with borea scan --fix or borea fix.')
      if (values.push === undefined && (values.repo !== undefined || values.token !== undefined || values.oidc)) {
        throw Error(`Use --repo, --token and --oidc with borea ${command} --push.`)
      }
      const files = command === 'import' ? paths : values.import?.split(',').map(path => path.trim())
      if (files && (!files.length || files.includes(''))) throw Error('Provide at least one non-empty report path.')
      if (files && !['text', 'json', 'sarif', 'markdown', 'html', 'agent', 'avid', 'oscal'].includes(format)) {
        throw Error('Choose --format text|json|sarif|markdown|html|agent|avid|oscal for imported reports.')
      }
      const importedPaths = files && new Set(files.map(path => resolve(path)))
      const imported = importedPaths && ingestReports(reportDocuments(importedPaths))
      const render = !values.quiet || values.output !== undefined
      const head = render && command !== 'import' && command !== 'fix' && (format === 'json' || format === 'oscal')
        ? scanCommit(paths) : undefined
      const native = command === 'import' ? undefined : scanPaths(paths, { ...repo, importedPaths, fix: command === 'fix' || values.fix,
        inventory: format === 'aibom' && render, captureSources: command === 'scan' && format === 'text' && render })
      const report = native ? (imported ? mergeReports(native, imported) : native) : imported!
      const commit = head && scanCommit(paths) === head ? head : undefined
      const failOn = threshold ?? native?.failOn ?? 'high'
      if (report.parseError && !['agent', 'avid', 'json', 'markdown', 'aibom', 'oscal'].includes(format)) throw Error(report.parseError)
      if (values.push !== undefined && !report.parseError) {
        const response = await pushScan(values.push, governanceRepository(values.repo), report, values.token, values.oidc)
        if (!values.quiet && format !== 'agent') console.error(redactSecrets(JSON.stringify(response, null, 2) ?? 'Scan sent.'))
      }
      if (render) {
        if (!values.quiet && native && (command === 'fix' || values.fix) && format === 'text') {
          const fd = command === 'fix' ? 1 : 2
          if (!native.fixes.length) await output('No safe fixes available.\n', fd)
          for (const fix of native.fixes) {
            const label = fix.applied ? 'applied' : values['dry-run'] ? 'preview' : 'not applied'
            await output(`[${fix.status}] ${JSON.stringify(redactSecrets(fix.file))}: ${label} ${fix.fixId}\n`, fd)
          }
          for (const patch of native.patches) await output(formatPatchPreview(patch), fd)
        }
        if (command !== 'fix' || format !== 'text') await emitReport(formatReport(report, format, {
          color: color && values.output === undefined, compliance, sources: native?.sources, systemName: values['system-name'],
          commit, failOn: command === 'scan' ? failOn : undefined,
        }), values.output)
      }
      if (report.parseError) process.exitCode = 1
      else if (command !== 'fix' && fails(report, failOn)) process.exitCode = 2
      return
    }
    case 'aibom': {
      if (format !== 'json' && format !== 'text') throw Error('Choose --format json|text for borea aibom.')
      const report = scanPaths(paths, { ...repo, inventory: true })
      const bom = buildAiBom(report.sources!, report.coverage)
      const text = format === 'json' ? JSON.stringify(bom, null, 2) : formatAiBomText(bom)
      if (values.output !== undefined) writeFileSync(values.output, `${text}\n`)
      else await output(text + '\n')
      if (report.parseError) process.exitCode = 1
      return
    }
    case 'diff': {
      checkArity(paths, 2, command)
      const report = diffSpecs(paths[0], readFileSync(paths[0], 'utf8'), paths[1], readFileSync(paths[1], 'utf8'))
      if (!values.quiet) await output(formatReport(report, format, { color }) + '\n')
      if (fails(report, threshold ?? 'high')) process.exitCode = 2
      return
    }
    case 'check': {
      checkArity(paths, 1, command)
      const report = await checkDomain(paths[0])
      if (!values.quiet) await output(formatReport(report, format, { color }) + '\n')
      if (fails(report, threshold ?? 'high')) process.exitCode = 2
      return
    }
    case 'baseline': {
      const report = scanPaths(paths, { ...repo, noBaseline: true })
      if (report.parseError) throw Error(report.parseError)
      const output = values.output ?? '.borea-baseline.json'
      writeBaseline(output, report.findings)
      console.log(`Saved ${report.summary.total} active findings to ${redactSecrets(output)}.`)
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
      await output(formatRuleCatalog(rules, catalogFormat, compliance) + '\n')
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
    case 'mcp-proxy':
      checkArity(paths, 0, command)
      await runMcpProxy({ stdio: values.stdio, url: values.url, timeout: values.timeout, allowLocal: values['allow-local'],
        lock: values.lock, mode: values.mode, receipts: values.receipts, receiptKey: values['receipt-key'],
        pushReceipts: values['push-receipts'], token: values.token })
      return
    case 'verify-evidence': {
      checkArity(paths, 1, command)
      if (format !== 'text' && format !== 'json') throw Error('Choose --format text|json for borea verify-evidence.')
      const result = verifyEvidence(paths[0], values['trust-key'])
      const text = result.ok
        ? `Evidence verified: ${result.artifacts} artifacts, ${result.receipts} receipts; manifest ${result.signed ? 'authenticated' : 'unsigned'}.`
        : 'Evidence verification failed.'
      await output((format === 'json' ? JSON.stringify(result) : text) + '\n')
      if (!result.ok) process.exitCode = 2
      return
    }
    case 'deploy-receipt': {
      checkArity(paths, 0, command)
      if (values.push === undefined && (values.token !== undefined || values.oidc)) throw Error('Use --token or --oidc with --push.')
      const receipt = createDeploymentReceipt({ repo: values.repo, commit: values.commit, artifact: values.artifact,
        env: values.env, status: values.status, replicasUpdated: values['replicas-updated'], replicasTotal: values['replicas-total'],
        receiptKey: values['receipt-key'] })
      if (values.push !== undefined) await pushDeployment(values.push, receipt, values.token, values.oidc)
      await emitReport(JSON.stringify(receipt, null, 2), values.output)
      return
    }
    case 'verify-closure': {
      checkArity(paths, 0, command)
      if (!values.scan || !values.receipt) throw Error('Provide --scan <scan.json> and --receipt <receipt.json>.')
      let state
      try {
        const decoder = new TextDecoder('utf-8', { fatal: true })
        const scan = parseStrictJson(decoder.decode(readFileSync(values.scan)))
        const receipt = parseStrictJson(decoder.decode(readFileSync(values.receipt)))
        state = verifyClosure(scan, receipt, values['receipt-key'])
      } catch { state = 'unverified' }
      await output(state + '\n')
      if (state !== 'verified_in_production') process.exitCode = 2
      return
    }
    case 'verify-receipts':
      checkArity(paths, 1, command)
      if (await verifyReceipts(paths[0], values['receipt-key'])) console.log('All receipts verified.')
      else {
        console.error('Receipt verification failed.')
        process.exitCode = 2
      }
      return
    case 'mcp-probe': {
      checkArity(paths, 0, command)
      if (!(['text', 'json', 'agent', 'sarif', 'avid'] as const).some(value => value === format)) {
        throw Error('Choose --format text|json|agent|sarif|avid for borea mcp-probe.')
      }
      const report = await probeMcp({ stdio: values.stdio, url: values.url, timeout: values.timeout, allowLocal: values['allow-local'], lock: values.lock })
      if (!values.quiet) await output(formatReport(report, format, { color }) + '\n')
      if (fails(report, threshold ?? 'high')) process.exitCode = 2
      return
    }
    case 'mcp-lock generate': {
      const output = await generateMcpLock(paths, values.output)
      console.log(`Saved MCP lock to ${redactSecrets(output)}.`)
      return
    }
    case 'mcp-lock verify': {
      const result = await verifyMcpLock(paths, values.lock)
      if (result.ok) console.log('MCP lock verified.')
      else {
        for (const change of result.changes) console.error(redactSecrets(change))
        process.exitCode = 2
      }
      return
    }
    case 'push': {
      if (!values.url) throw Error('Pass --url <governance URL>.')
      if (!values.repo) throw Error('Pass --repo <owner/repo>.')
      const report = scanPaths(paths, repo)
      if (report.parseError) throw Error(report.parseError)
      await output(redactSecrets(JSON.stringify(await pushScan(values.url, values.repo, report, values.token, values.oidc), null, 2) ?? 'Scan sent.') + '\n')
      if (fails(report, threshold ?? report.failOn ?? 'high')) process.exitCode = 2
      return
    }
    case 'policy pull':
      checkArity(paths, 0, command)
      if (!values.url) throw Error('Pass --url <governance URL>.')
      await pullPolicy(values.url, values.output, values.token, values['trust-key'])
      console.log(`Saved policy to ${redactSecrets(values.output ?? '.borea.toml')}.`)
      return
    case 'bench': {
      checkArity(paths, 0, command)
      if (!benchFormats.includes(format as BenchFormat)) throw Error(`Choose --format ${benchFormats.join('|')} for borea bench.`)
      const result = runBenchmark(values.buffs)
      const text = formatBenchmark(result, format as BenchFormat)
      if (values.output !== undefined) writeFileSync(values.output, `${text}\n`)
      else await output(text + '\n')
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
  console.error('borea:', redactSecrets(message).replace(/[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/g, ' '))
  process.exitCode = 1
}
