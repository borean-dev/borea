import { appendFileSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { fails, formatReport, parseEngineList, parseProfile, parseThreshold } from './src/core/index.ts'
import { scanPaths } from './src/fs-scanner.ts'
import { pushScan } from './src/governance-client.ts'

async function run() {
  const env = process.env
  const event = env.GITHUB_EVENT_PATH ? JSON.parse(readFileSync(env.GITHUB_EVENT_PATH, 'utf8')) : {}
  const pr = event.pull_request
  const commit = env.BOREA_CHANGED === 'true' ? (pr?.base?.sha ?? 'HEAD^') : env.BOREA_CHANGED
  const profile = env.BOREA_PROFILE ? parseProfile(env.BOREA_PROFILE) : undefined
  const threshold = env.BOREA_FAIL ? parseThreshold(env.BOREA_FAIL) : profile?.threshold
  const report = scanPaths([env.BOREA_PATH || '.'], {
    configPath: env.BOREA_CONFIG || undefined, baselinePath: env.BOREA_BASELINE || undefined,
    only: env.BOREA_ONLY ? parseEngineList(env.BOREA_ONLY) : profile?.only,
    exclude: env.BOREA_EXCLUDE ? parseEngineList(env.BOREA_EXCLUDE) : undefined,
    changedOnly: commit && commit !== 'false' ? commit : undefined,
    reviewBase: pr?.base?.sha, dryRun: true,
  })

  const sarif = join(mkdtempSync(join(env.RUNNER_TEMP!, 'borea-')), 'report.sarif')
  writeFileSync(sarif, formatReport(report, 'sarif', { compliance: profile?.compliance }))
  appendFileSync(env.GITHUB_OUTPUT!, `count=${report.summary.total}\nsarif=${sarif}\n`)
  const annotations = formatReport(report, 'github')
  if (annotations) console.log(annotations)
  console.log(`Borea: ${report.summary.total} active findings, ${report.suppressedCount} suppressed. SARIF: ${sarif}`)
  const body = formatReport(report, 'markdown', { compliance: profile?.compliance, pr: true, before: report.before })
  appendFileSync(env.GITHUB_STEP_SUMMARY!, `${body}\n`)

  const repo = env.GITHUB_REPOSITORY
  if (env.BOREA_COMMENT === 'true' && pr?.head?.repo?.full_name === repo && Number.isSafeInteger(pr?.number)) {
    const limit = 64000
    const text = body.length <= limit ? body : `${body.slice(0, Math.max(0, body.lastIndexOf('\n', limit)))}\n\nSee the SARIF report for the full list.`
    const response = await fetch(`${env.GITHUB_API_URL}/repos/${repo}/issues/${pr.number}/comments`, {
      method: 'POST', headers: { Authorization: `Bearer ${env.GH_TOKEN}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ body: text }), signal: AbortSignal.timeout(10000),
    })
    if (!response.ok) throw Error(`Could not post PR comment (HTTP ${response.status}). Check pull-requests: write.`)
  }
  if (report.parseError) throw Error(report.parseError)
  const oidc = env.BOREA_GOVERNANCE_OIDC === 'true'
  if (oidc && !env.BOREA_GOVERNANCE_URL) throw Error('governance-oidc requires governance-url.')
  if (env.BOREA_GOVERNANCE_URL) {
    if (!repo) throw Error('GITHUB_REPOSITORY is required to push a governance scan.')
    await pushScan(env.BOREA_GOVERNANCE_URL, repo, report, env.BOREA_GOVERNANCE_TOKEN || undefined, oidc)
  }
  if (fails(report, threshold ?? report.failOn ?? 'high')) process.exitCode = 2
}

try { await run() }
catch (error) {
  console.error('borea:', (error instanceof Error ? error.message : 'Action failed.').replace(/[\u0000-\u001f\u007f-\u009f]/g, ' '))
  process.exitCode = 1
}
