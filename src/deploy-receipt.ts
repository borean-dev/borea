import { redactSecrets } from './core/adapters/secret.ts'
import { severities, type Severity } from './core/types.ts'
import { VERSION } from './core/version.ts'
import { hmac, resolveKey, verifyHmac } from './signatures.ts'
import { object } from './vendor/mcpguard/source.ts'

export interface DeploymentReceipt {
  version: string
  timestamp: string
  repo: string
  commit: string
  artifact: string
  env: string
  status: 'rolled_out' | 'partial' | 'rolled_back'
  replicasUpdated: number
  replicasTotal: number
  signature?: string
}

interface DeploymentOptions {
  repo?: string
  commit?: string
  artifact?: string
  env?: string
  status?: string
  replicasUpdated?: string | number
  replicasTotal?: string | number
  receiptKey?: string
}

function repository(value: unknown): value is string {
  return typeof value === 'string' && /^[\w-][\w.-]{0,99}\/\.?[\w-][\w.-]{0,99}$/.test(value) && redactSecrets(value) === value
}

function commitSha(value: unknown): value is string {
  return typeof value === 'string' && /^[a-f0-9]{40}(?:[a-f0-9]{24})?$/i.test(value) && !/^0+$/.test(value)
}

function artifactDigest(value: unknown) {
  if (typeof value !== 'string') return
  const match = /^(?:sha256:)?([a-f0-9]{64})$/i.exec(value)
  if (match) return `sha256:${match[1].toLowerCase()}`
}

function environment(value: unknown): value is string {
  return typeof value === 'string' && /^[a-z0-9][a-z0-9._-]{0,99}$/.test(value) && redactSecrets(value) === value
}

function rollout(value: unknown): value is DeploymentReceipt['status'] {
  return value === 'rolled_out' || value === 'partial' || value === 'rolled_back'
}

function validCounts(updated: unknown, total: unknown) {
  return typeof updated === 'number' && Number.isSafeInteger(updated) && updated >= 0 &&
    typeof total === 'number' && Number.isSafeInteger(total) && total > 0 && updated <= total
}

function count(value: string | number | undefined) {
  if (typeof value === 'number') return value
  return typeof value === 'string' && /^(?:0|[1-9]\d*)$/.test(value) ? Number(value) : NaN
}

export function createDeploymentReceipt(options: DeploymentOptions): DeploymentReceipt {
  const { repo, commit, env, status = 'rolled_out', receiptKey = process.env.BOREA_RECEIPT_KEY } = options
  const artifact = artifactDigest(options.artifact)
  if (!repository(repo)) throw Error('Provide --repo in owner/repo form.')
  if (!commitSha(commit)) throw Error('Provide a full commit SHA with --commit.')
  if (!artifact) throw Error('Provide a SHA-256 digest with --artifact.')
  if (!environment(env)) throw Error('Provide a lowercase environment name with --env.')
  if (!rollout(status)) throw Error('Choose --status rolled_out, partial or rolled_back.')

  const implicit = options.replicasUpdated === undefined && options.replicasTotal === undefined
  const replicasUpdated = implicit ? (status === 'rolled_out' ? 1 : 0) : count(options.replicasUpdated)
  const replicasTotal = implicit ? 1 : count(options.replicasTotal)
  if (!validCounts(replicasUpdated, replicasTotal)) {
    throw Error('Provide both replica counts as integers: total must be positive and updated between zero and total.')
  }
  const key = resolveKey(receiptKey, 'receipt key')
  const record: DeploymentReceipt = { version: VERSION, timestamp: new Date().toISOString(), repo, commit: commit.toLowerCase(),
    artifact, env, status: status === 'rolled_out' && replicasUpdated < replicasTotal ? 'partial' : status,
    replicasUpdated, replicasTotal }
  if (key !== undefined) {
    // A signing key can itself be a syntactically valid slug, SHA or digest.
    if (repo.includes(key) || env.includes(key) || record.commit.includes(key) || artifact.indexOf(key, 7) !== -1) {
      throw Error('Deployment identifiers must not contain the receipt key.')
    }
    record.signature = hmac(record, key)
  }
  return record
}

function validReceipt(value: unknown, key: string | undefined): value is DeploymentReceipt {
  if (!object(value)) return false
  const { signature, ...record } = value
  if (Object.keys(record).length !== 9 || record.version !== VERSION || typeof record.timestamp !== 'string' ||
      !repository(record.repo) || !commitSha(record.commit) || typeof record.artifact !== 'string' ||
      artifactDigest(record.artifact) !== record.artifact || !environment(record.env) || !rollout(record.status) ||
      !validCounts(record.replicasUpdated, record.replicasTotal)) return false
  const time = Date.parse(record.timestamp)
  if (!Number.isFinite(time) || time > Date.now() || new Date(time).toISOString() !== record.timestamp) return false
  return key === undefined ? !('signature' in value) : verifyHmac(record, signature, key)
}

function severity(value: unknown): value is Severity {
  return severities.some(level => level === value)
}

// Re-evaluate waivers at verification time, not just at the time of the scan.
function clean(scan: Record<string, unknown>) {
  const { failOn = 'high', findings, summary, suppressedCount } = scan
  if (!Array.isArray(findings) || (failOn !== 'none' && !severity(failOn))) return false
  // A permissive CI exit policy cannot waive high or critical findings for closure.
  const threshold = severities.indexOf(failOn === 'none' || failOn === 'critical' ? 'high' : failOn)
  const today = new Date().toISOString().slice(0, 10)
  const active = { total: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0 }
  for (const finding of findings) {
    if (!object(finding) || !severity(finding.severity)) return false
    const waiver = finding.suppressed
    if (waiver !== undefined) {
      if (!object(waiver) || typeof waiver.reason !== 'string' || !waiver.reason.trim() ||
          (waiver.expired !== undefined && typeof waiver.expired !== 'boolean')) return false
      const { expires } = waiver
      if (expires !== undefined) {
        if (typeof expires !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(expires)) return false
        const date = new Date(expires)
        if (!Number.isFinite(date.valueOf()) || date.toISOString().slice(0, 10) !== expires) return false
      }
      if (!waiver.expired && (expires === undefined || expires >= today)) continue
    }
    if (severities.indexOf(finding.severity) <= threshold) return false
    active.total++
    active[finding.severity]++
  }
  if (suppressedCount !== undefined && suppressedCount !== findings.length - active.total) return false
  if (summary !== undefined) {
    if (!object(summary)) return false
    for (const [name, count] of Object.entries(active)) if (name in summary && summary[name] !== count) return false
  }
  return true
}

export function verifyClosure(scan: unknown, receipt: unknown, receiptKey = process.env.BOREA_RECEIPT_KEY): string {
  let key: string | undefined
  try { key = resolveKey(receiptKey, 'receipt key') } catch { return 'unverified' }
  if (!validReceipt(receipt, key) || !object(scan) || !commitSha(scan.commit) || scan.commit.toLowerCase() !== receipt.commit ||
      (scan.repo !== undefined && (!repository(scan.repo) || scan.repo.toLowerCase() !== receipt.repo.toLowerCase())) ||
      (scan.artifact !== undefined && artifactDigest(scan.artifact) !== receipt.artifact)) return 'unverified'

  const { coverage } = scan
  if (!object(coverage) || coverage.status !== 'complete' || scan.parseError !== undefined ||
      (coverage.scannedFiles !== undefined && (typeof coverage.scannedFiles !== 'number' || !Number.isSafeInteger(coverage.scannedFiles) || coverage.scannedFiles <= 0)) ||
      (coverage.skippedFiles !== undefined && coverage.skippedFiles !== 0) ||
      [coverage.skippedEngines, coverage.reasons].some(list => list !== undefined && (!Array.isArray(list) || list.length))) return 'incomplete_coverage'
  if (!clean(scan)) return 'unverified'
  if (receipt.status === 'rolled_back' || receipt.env !== 'production') return 'verified_in_code_only'
  if (receipt.status === 'partial' || receipt.replicasUpdated !== receipt.replicasTotal) return 'partial_rollout'
  return 'verified_in_production'
}
