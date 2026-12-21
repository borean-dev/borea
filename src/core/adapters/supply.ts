import { auditHtml } from '../../vendor/srihash/audit.ts'
import { sriHash } from '../../vendor/srihash/hash.ts'
import { getAttr, isExecutableScript, isStylesheetLink, parseHtml } from '../../vendor/srihash/parser.ts'
import { RULES as sriRules } from '../../vendor/srihash/rules.ts'
import { audit as auditSbom, rules as sbomRules } from '../../vendor/sbomvuln/index.ts'
import { files as licenseFiles } from '../../vendor/licguard/locks.ts'
import { scan as scanLicenses } from '../../vendor/licguard/scan.ts'
import { explain as explainLicense, policy as licensePolicy } from '../../vendor/licguard/spdx.ts'
import { auditPem, ruleList as certRules } from '../../vendor/certlint/rules.ts'
import { analyze as analyzeCron, extractSchedules, rules as cronRules } from '../../vendor/cronlint/index.ts'
import { ruleList as envRules, rules as envRuleById, validateEnvContract } from '../../vendor/envguard/rules.ts'
import { audit as auditDns, rules as dnsRules } from '../../vendor/dmarclint/index.ts'
import type { Adapter, AdapterContext, Finding, RawFinding } from '../types.ts'
import { rulesFor } from './shared.ts'

function fixIntegrity({ content, options }: AdapterContext, active: readonly Finding[]): string | undefined {
  const assets = options.sriAssets
  if (!assets) return
  const missing = new Set(active.filter(f => f.ruleId === 'SR001' || f.ruleId === 'SR002').map(f => `${f.line}:${f.ruleId}`))
  if (!missing.size) return
  const parts: string[] = [], digests = new Map<string, string>()
  let cursor = 0
  // Take only the integrity insertion from the upstream hardening pass. Do not
  // rewrite URLs, credentials modes, inline scripts, or the page's CSP.
  for (const tag of parseHtml(content).tags) {
    const script = tag.name === 'script' && isExecutableScript(tag) && tag.hasClosing
    if (!script && !isStylesheetLink(tag)) continue
    if (!missing.has(`${tag.line}:${script ? 'SR001' : 'SR002'}`)) continue
    const url = getAttr(tag, script ? 'src' : 'href')
    if (!url || url !== tag.url || !/^https:\/\//i.test(url) || !Object.hasOwn(assets, url)) continue
    const parsed = URL.parse(url)
    if (!parsed || parsed.username || parsed.password || getAttr(tag, 'integrity') !== undefined) continue
    const cors = getAttr(tag, 'crossorigin')
    if (cors !== undefined && cors.toLowerCase() !== 'anonymous') continue
    const end = tag.openEnd - (tag.selfClosing ? 2 : 1)
    if (!/^(?:[^'">]|"[^"]*"|'[^']*')*>$/.test(content.slice(tag.start, tag.openEnd))) continue
    let pin = digests.get(url)
    if (pin === undefined) {
      pin = sriHash(assets[url])
      digests.set(url, pin)
    }
    parts.push(content.slice(cursor, end), ` integrity="${pin}"${cors === undefined ? ' crossorigin="anonymous"' : ''}`)
    cursor = end
  }
  if (parts.length) {
    parts.push(content.slice(cursor))
    return parts.join('')
  }
}

function sbomLocations(source: string, targets: readonly string[]): Map<string, number> {
  const wanted = new Set(targets)
  wanted.delete('document')
  const positions = new Map<string, number>()
  if (!wanted.size) return positions
  let line = 0
  for (const row of source.split(/\r?\n/)) {
    line++
    for (const [token] of row.matchAll(/"(?:[^"\\]|\\.)*"/g)) {
      const value = token.includes('\\') ? JSON.parse(token) as string : token.slice(1, -1)
      if (wanted.delete(value)) positions.set(value, line)
    }
    if (!wanted.size) break
  }
  return positions
}

// The vendor's license-policy identifier is also used in its SARIF output.
const licenseRule = 'license-policy'
const licenseFix = 'Verify license metadata against the upstream release; choose a policy-compatible dependency or obtain approval.'

interface InventoryEntry { name: string; version: string; line: number; license?: string }

function additionalInventory(filename: string, source: string): InventoryEntry[] {
  if (source.length > 5_000_000) throw new Error('License inventory exceeds the size limit.')
  const entries: InventoryEntry[] = []
  if (filename === 'composer.lock') {
    const doc = JSON.parse(source)
    if (!Array.isArray(doc?.packages)) throw new Error('Expected a Composer package list.')
    for (const rows of [doc.packages, doc['packages-dev']]) {
      if (rows === undefined) continue
      if (!Array.isArray(rows)) throw new Error('Expected a Composer package list.')
      for (const row of rows) {
        if (typeof row?.name !== 'string' || typeof row.version !== 'string') throw new Error('Expected a Composer package name and version.')
        const license = typeof row.license === 'string' ? row.license
          : Array.isArray(row.license) && row.license.every((item: unknown) => typeof item === 'string')
            ? row.license.map((item: string) => `(${item})`).join(' OR ') : undefined
        entries.push({ name: row.name, version: row.version, license, line: 1 })
      }
    }
    return entries
  }
  let line = 0, inPackage = false, inGems = false, inSpecs = false
  let pending: Partial<InventoryEntry> = {}
  const seen = new Set<string>()
  for (const row of source.split(/\r?\n/)) {
    line++
    if (filename === 'go.sum') {
      if (!row.trim()) continue
      const entry = /^(\S+)[ \t]+(v\S+?)(?:\/go\.mod)?[ \t]+h1:[A-Za-z0-9+/]+=*[ \t]*$/.exec(row)
      if (!entry) throw new Error('Invalid go.sum record.')
      const [, name, version] = entry
      const key = `${name}@${version}`
      if (!seen.has(key)) {
        entries.push({ name, version, line })
        seen.add(key)
      }
    } else if (filename === 'poetry.lock') {
      if (/^\s*\[/.test(row)) {
        if (inPackage) throw new Error('Expected a Poetry package name and version.')
        inPackage = /^\s*\[\[package\]\]\s*(?:#.*)?$/.test(row)
        pending = {}
      }
      if (!inPackage) continue
      const field = /^\s*(name|version)\s*=\s*(?:"([^"\\]+)"|'([^']+)')\s*(?:#.*)?$/.exec(row)
      if (!field) continue
      if (field[1] === 'name') {
        pending.name = field[2] ?? field[3]
        pending.line = line
      } else pending.version = field[2] ?? field[3]
      if (pending.name && pending.version) {
        entries.push({ name: pending.name, version: pending.version, line: pending.line! })
        inPackage = false
      }
    } else if (filename === 'gemfile.lock') {
      if (/^\S/.test(row)) {
        inGems = /^(?:GEM|GIT|PATH|PLUGIN SOURCE)\s*$/.test(row)
        inSpecs = false
      } else if (inGems && /^  specs:\s*$/.test(row)) inSpecs = true
      else if (inSpecs) {
        const gem = /^    ([\w.-]+) \(([^)]+)\)\s*$/.exec(row)
        if (gem) entries.push({ name: gem[1], version: gem[2], line })
      }
    }
  }
  if (inPackage) throw new Error('Expected a Poetry package name and version.')
  return entries
}

function licenseFindings({ file, content, options, now }: AdapterContext): RawFinding[] {
  const basename = file.replaceAll('\\', '/').split('/').at(-1)!.toLowerCase()
  const filename = licenseFiles.find(name => name.toLowerCase() === basename)
  const metadata = options.licenseMetadata
  const strictMissing = Boolean(options.direct || metadata || options.only?.includes('LicGuard'))
  if (filename) {
    const report = scanLicenses(filename, content, undefined, metadata, now?.getTime())
    const violations = strictMissing
      ? report.violations
      : report.violations.filter(i => report.packages[i].license !== 'NOASSERTION')
    const names = new Map<string, number>()
    const pending = new Set(violations.map(index => report.packages[index].name))
    let line = 0
    for (const row of pending.size ? content.split(/\r?\n/) : []) {
      line++
      for (const [word] of row.matchAll(/[\w@./-]+/g)) {
        const suffix = word.split('node_modules/').at(-1)!
        const at = suffix.lastIndexOf('@')
        const key = at > 0 ? suffix.slice(0, at) : suffix
        if (pending.delete(key)) names.set(key, line)
      }
      if (!pending.size) break
    }
    return violations.map(i => {
      const pkg = report.packages[i]
      return { ruleId: licenseRule, line: names.get(pkg.name), message: `${pkg.path.join(' → ')}: ${pkg.license}: ${pkg.reason}`, evidence: `${pkg.name}@${pkg.version}` }
    })
  }
  // These lock formats identify releases but have no native vendor graph parser.
  // Apply the same SPDX policy to their package inventory without inferring edges.
  const policy = licensePolicy()
  return additionalInventory(basename, content).flatMap(({ name, version, license, line }) => {
    const key = `${name}@${version}`
    const expression = license || (metadata && Object.hasOwn(metadata, key) ? metadata[key] : undefined) || 'NOASSERTION'
    if (!strictMissing && expression === 'NOASSERTION') return []
    const decision = explainLicense(expression, policy)
    return decision.allowed ? [] : [{ ruleId: licenseRule, line, message: `${key}: ${expression}: ${decision.reason}`, evidence: key }]
  })
}

const cronKinds = { cron: 'cron', timer: 'systemd', cronjob: 'kubernetes', 'workflow-cron': 'github' } as const

function fixWorkflowZone({ content, kind }: AdapterContext, active: readonly Finding[]): string | undefined {
  if (kind !== 'workflow-cron') return
  const missing = new Set(active.filter(f => f.ruleId === 'CL011').map(f => f.line))
  if (!missing.size) return
  const rows = content.split(/(?<=\n)/)
  let inOn = false, eventIndent: number | undefined, scheduleIndent: number | undefined, itemIndent: number | undefined
  let changed = false
  for (let i = 0; i < rows.length; i++) {
    const row = rows[i]
    if (/^\s*(?:#.*)?$/.test(row)) continue
    const indent = row.search(/\S/)
    if (indent === 0) {
      inOn = /^(?:on|'on'|"on"):[ \t]*(?:#.*)?\r?\n?$/.test(row)
      eventIndent = scheduleIndent = itemIndent = undefined
      continue
    }
    if (!inOn) continue
    eventIndent ??= indent
    if (indent === eventIndent && /^ +(?:schedule|'schedule'|"schedule"):[ \t]*(?:#.*)?\r?\n?$/.test(row)) {
      scheduleIndent = indent
      itemIndent = undefined
      continue
    }
    const item = /^( +)- +(?!\s)/.exec(row)
    if (scheduleIndent === undefined) continue
    if (indent < scheduleIndent || (indent === scheduleIndent && !item)) {
      scheduleIndent = itemIndent = undefined
      continue
    }
    if (!item) continue
    itemIndent ??= indent
    if (indent !== itemIndent || !missing.has(i + 1)) continue
    const match = /^( +)(- +)(?:cron|'cron'|"cron"):[ \t]*(['"])[^'"\r\n]+\3[ \t]*(?:#.*)?(\r?\n)?$/.exec(row)
    if (!match) continue
    let following = i + 1
    while (following < rows.length && /^\s*(?:#.*)?$/.test(rows[following])) following++
    if (following < rows.length && rows[following].search(/\S/) > indent) continue
    // GitHub already runs an unspecified schedule in UTC. Other schedulers may
    // inherit a host/controller zone, so pinning those would change run times.
    const eol = match[4] ?? ''
    rows[i] = `${row}${eol ? '' : '\n'}${match[1]}${' '.repeat(match[2].length)}timezone: 'UTC'${eol}`
    changed = true
  }
  if (changed) return rows.join('')
}

export const supplyAdapters = {
  SRIHash: {
    rules: rulesFor('SRIHash', sriRules.map(({ id, title, severity, summary, remediation, cwe }) => ({ id, title, severity, summary, fix: remediation, cwe }))),
    scan({ content, options }) {
      const allowedHosts = options.sriAllowedHosts ? [...options.sriAllowedHosts] : undefined
      return auditHtml(content, { allowedHosts }).findings.map(({ ruleId, title, severity, line, message, evidence, remediation, cwe }) => ({
        ruleId, title, severity, line, message, evidence, fix: remediation, cwe,
      }))
    },
    fix: fixIntegrity,
    fixRules: ['SR001', 'SR002'],
  },
  SBOMVuln: {
    rules: rulesFor('SBOMVuln', sbomRules.map(([id, , severity, title, fix]) => ({ id, severity, title, summary: title, fix }))),
    scan({ content }) {
      const { findings } = auditSbom(content.replace(/^\uFEFF/, ''))
      const lines = sbomLocations(content, findings.map(f => f.target))
      return findings.map(({ rule, target, severity, message, fix }) => ({ ruleId: rule, line: lines.get(target), severity, message, fix, evidence: target }))
    },
  },
  LicGuard: {
    rules: rulesFor('LicGuard', [{ id: licenseRule, severity: 'error', title: 'License policy violation', summary: 'A dependency has missing, unrecognized, or policy-blocked license metadata.', fix: licenseFix }]),
    scan: licenseFindings,
  },
  CertLint: {
    rules: rulesFor('CertLint', certRules.map(({ id, title, severity, summary, fix }) => ({ id, title, severity, summary, fix }))),
    scan({ file, content, now }) {
      const { findings, errors } = auditPem(content, { filename: file, now: now?.getTime() })
      if (errors.length && !findings.length) throw new Error('Invalid or unsupported PEM bundle.')
      return findings.map(({ ruleId, title, line, severity, message }) => ({ ruleId, title, line, severity, message }))
    },
  },
  CronLint: {
    rules: rulesFor('CronLint', Object.entries(cronRules).map(([id, [title, fix]]) => ({ id, title, severity: id === 'CL001' ? 'error' : 'warning', summary: title, fix }))),
    scan({ file, content, kind, now }) {
      const sourceKind = cronKinds[kind as keyof typeof cronKinds]
      const schedules = extractSchedules(content, file).filter(item => item.kind === sourceKind)
      if (!schedules.length) return []
      return analyzeCron(schedules, now?.getTime() ?? Date.now()).findings.map(({ code, severity, message, job }) => ({
        ruleId: code, line: schedules[job].line, severity, message, evidence: schedules[job].cron,
      }))
    },
    fix: fixWorkflowZone,
    fixRules: ['CL011'],
  },
  EnvGuard: {
    rules: rulesFor('EnvGuard', envRules.map(({ id, title, severity, summary, fix }) => ({ id, title, severity, summary, fix }))),
    scan({ file, content, kind, options }) {
      const report = validateEnvContract(kind === 'dotenv' ? content : '', options.envContract, {
        filename: file,
        ...(kind === 'compose' && { compose: content, composeName: file }),
        ...(kind === 'kube-env' && { kubernetes: content, kubernetesName: file }),
      })
      return report.findings.filter(f => f.file === file).map(({ rule, key, line, severity, message }) => ({
        ruleId: rule, line, severity, message, fix: envRuleById[rule].fix, evidence: key,
      }))
    },
  },
  DMARCLint: {
    rules: rulesFor('DMARCLint', dnsRules.map(({ id, title, severity, detail, fix }) => ({ id, title, severity, summary: detail, fix }))),
    scan({ content }) {
      return auditDns(content).findings.map(({ id, severity, line, owner, message, fix }) => ({
        ruleId: id, line, severity, message, fix, evidence: owner,
      }))
    },
  },
} satisfies Record<'SRIHash' | 'SBOMVuln' | 'LicGuard' | 'CertLint' | 'CronLint' | 'EnvGuard' | 'DMARCLint', Adapter>
