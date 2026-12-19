import { appendFileSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { format } from './src/formatters.ts'
import { scan } from './src/scanner.ts'
import { fails, parseOnly } from './src/rules.ts'

const env = process.env
const results = scan(env.BOREA_PATH, env.BOREA_ONLY ? parseOnly(env.BOREA_ONLY) : undefined)
const sarif = join(mkdtempSync(join(env.RUNNER_TEMP!, 'borea-')), 'report.sarif')
writeFileSync(sarif, format(results, 'sarif'))
appendFileSync(env.GITHUB_OUTPUT!, `count=${results.length}\nsarif=${sarif}\n`)
const blocked = fails(results, env.BOREA_FAIL ?? 'high')
console.log(`Borea: ${results.length} findings. SARIF: ${sarif}`)
const repo = env.GITHUB_REPOSITORY
const event = JSON.parse(readFileSync(env.GITHUB_EVENT_PATH!, 'utf8'))
const pr = event.pull_request
const ref = pr?.head.sha ?? env.GITHUB_SHA
const body = format(results, 'pr-comment', `${env.GITHUB_SERVER_URL}/${repo}/blob/${ref}`)
appendFileSync(env.GITHUB_STEP_SUMMARY!, body + '\n')
if (env.BOREA_COMMENT === 'true' && pr && pr.head.repo?.full_name === repo) {
  const limit = 65000
  const comment = body.length <= limit ? body : body.slice(0, body.lastIndexOf('\n', limit)) + '\n\nSee the SARIF report for the full list.'
  const response = await fetch(`${env.GITHUB_API_URL}/repos/${repo}/issues/${pr.number}/comments`, {
    method: 'POST', headers: { Authorization: `Bearer ${env.GH_TOKEN}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ body: comment }),
  })
  if (!response.ok) throw Error(`Could not post PR comment (HTTP ${response.status}). Check pull-requests: write.`)
}
if (blocked) process.exitCode = 2
