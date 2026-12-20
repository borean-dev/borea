import { parseZone, mailbox, type Policy } from './parse.ts'
import { rsaBits } from './key.ts'
import { levels, rules, type Severity } from './rules.ts'
export { generate } from './generate.ts'
export { parseZone, levels, rules }
export type Finding = { id: string; severity: Severity; line: number; owner: string; message: string; fix: string }
export interface Report {
  domain: string
  lookups: number
  spf: { owner: string; line: number; lookups: number }[]
  keys: { owner: string; bits: number | null; algorithm: string }[]
  records: Policy[]
  findings: Finding[]
  bimi: string[]
}

export function audit(source: string, domain?: string): Report {
  const { records, domain: apex } = parseZone(source, domain)
  const findings: Finding[] = []
  function flag(num: number, r?: Policy, context?: string) {
    const { id, severity, title, fix } = rules[num - 1]
    findings.push({ id, severity, line: r?.line ?? 1, owner: r?.owner ?? apex, message: context ? `${title}: ${context}` : title, fix })
  }
  const spfs = new Map<string, Policy[]>()
  const terms = new Map<Policy, string[]>()
  for (const r of records) if (r.kind === 'SPF') {
    if (!spfs.has(r.owner)) spfs.set(r.owner, [])
    spfs.get(r.owner)!.push(r)
    terms.set(r, r.value.toLowerCase().split(/\s+/).slice(1).map(t => t.replace(/^[+?~-]/, '')))
  }
  // Post-order traversal avoids recursion on untrusted input. A cyclic path
  // necessarily consumes the full budget; stop it at the first forbidden term.
  const costs = new Map<Policy, number>()
  const links = new Map<Policy, Policy[]>()
  for (const [r, parts] of terms) {
    const children: Policy[] = []
    let count = 0
    for (const term of parts) {
      if (/^(?:(?:a|mx|ptr)(?:[:/]|$)|include:|exists:|redirect=)/.test(term)) count++
      const target = /^(?:include:|redirect=)(.+)$/.exec(term)?.[1].replace(/\.$/, '')
      const linked = target && spfs.get(target)
      if (linked && linked.length === 1) children.push(linked[0])
    }
    links.set(r, children)
    costs.set(r, count)
  }
  const visiting = new Set<Policy>()
  function cost(root: Policy) {
    const stack = [root]
    while (stack.length) {
      const r = stack[stack.length - 1]
      visiting.add(r)
      const children = links.get(r)!
      const child = children.at(-1)
      if (!child) {
        visiting.delete(r)
        stack.pop()
      } else if (!visiting.has(child) && links.get(child)!.length) {
        stack.push(child)
      } else {
        children.pop()
        const total = costs.get(r)! + (visiting.has(child) ? 10 : costs.get(child)!)
        costs.set(r, Math.min(total, Number.MAX_SAFE_INTEGER))
      }
    }
    return costs.get(root)!
  }
  const spf: Report['spf'] = []
  for (const [owner, group] of spfs) {
    if (group.length > 1) flag(5, group[1])
    for (const r of group) {
      const lookups = cost(r)
      spf.push({ owner, line: r.line, lookups })
      const all = r.value.toLowerCase().split(/\s+/).find(t => /^[+?~-]?all$/.test(t))
      const parts = terms.get(r)!
      if (all === '+all' || all === 'all') flag(1, r)
      if (all === '?all' || (!all && !parts.some(t => t.startsWith('redirect=')))) flag(2, r)
      if (lookups > 10) flag(3, r, `${lookups} lookup terms (limit 10)`)
      if (parts.some(t => /^ptr(?::|$)/.test(t))) flag(4, r)
      if (r.chunks.some(s => new TextEncoder().encode(s).length > 255)) flag(6, r)
    }
  }
  let dmarc = false, sts = false, tls = false
  const keys: Report['keys'] = []
  for (const r of records) {
    if (r.kind === 'SPF') continue
    const tags: Record<string, string> = Object.create(null)
    for (const part of r.value.split(';')) {
      const i = part.indexOf('=')
      if (i > 0) tags[part.slice(0, i).trim().toLowerCase()] = part.slice(i + 1).trim()
    }
    if (r.kind === 'DMARC') {
      if (r.owner === `_dmarc.${apex}`) dmarc = true
      if (!/^(reject|quarantine)$/i.test(tags.p)) flag(7, r, tags.p ? `p=${tags.p}` : 'no p= tag')
      if (tags.sp?.toLowerCase() === 'none') flag(8, r)
      if (tags.pct !== undefined && Number(tags.pct) < 100) flag(9, r, `${tags.pct}%`)
      if (!tags.rua || !tags.rua.split(',').every(uri => {
        const dest = /^mailto:([^!]+)(?:!\d+[kmgt]?)?$/i.exec(uri.trim())
        return dest && mailbox(dest[1])
      })) flag(10, r)
      if ([tags.adkim, tags.aspf].some(v => v?.toLowerCase() === 'r')) flag(11, r)
    }
    if (r.kind === 'DKIM') {
      const algorithm = tags.k?.toLowerCase() || 'rsa'
      const bits = algorithm === 'rsa' && tags.p ? rsaBits(tags.p) : undefined
      keys.push({ owner: r.owner, bits: bits ?? null, algorithm })
      if (bits !== undefined && bits < 2048) flag(12, r, `${bits}-bit modulus`)
      if (tags.t?.split(':').some(f => f.trim().toLowerCase() === 'y')) flag(13, r)
    }
    if (r.kind === 'MTA-STS' && r.owner === `_mta-sts.${apex}` && tags.id) sts = true
    if (r.kind === 'TLS-RPT' && r.owner === `_smtp._tls.${apex}` && tags.rua) tls = true
  }
  if (!dmarc) flag(7, undefined, 'no _dmarc TXT')
  if (!sts || !tls) flag(14, undefined, `missing ${[!sts && 'MTA-STS', !tls && 'TLS-RPT'].filter(Boolean).join(' and ')}`)
  findings.sort((a, b) => levels.indexOf(b.severity) - levels.indexOf(a.severity) || a.line - b.line)
  const lookups = spf.reduce((max, item) => Math.max(max, item.lookups), 0)
  return { domain: apex, lookups, spf, keys, records, findings, bimi: records.filter(r => r.kind === 'BIMI').map(r => r.value) }
}
