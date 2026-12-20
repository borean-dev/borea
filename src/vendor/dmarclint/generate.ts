import { validDomain, mailbox } from './parse.ts'
export type Generation = { domain: string; email?: string; includes?: string[]; logo?: string }
export function generate({ domain, email = `dmarc@${domain}`, includes = [], logo }: Generation) {
  if (!validDomain(domain) || typeof email !== 'string' || !mailbox(email) || !Array.isArray(includes) || !includes.every(validDomain) || includes.length > 10) throw new Error('Use a valid domain, reporting mailbox and at most ten approved include domains.')
  const spf = ['v=spf1', ...new Set(includes.map(d => `include:${d}`)), '-all'].join(' ')
  const dmarc = `v=DMARC1; p=reject; sp=reject; pct=100; rua=mailto:${email}; adkim=s; aspf=s`
  const entries = [[domain, spf], [`_dmarc.${domain}`, dmarc]]
  if (logo) {
    if (typeof logo !== 'string' || !/^https:\/\/[\w.\/-]+\.svg$/i.test(logo) || !validDomain(new URL(logo).hostname)) throw new Error('Use an HTTPS SVG logo URL.')
    entries.push([`default._bimi.${domain}`, `v=BIMI1; l=${logo};`])
  }
  const zone = entries.map(([owner, value]) => `${owner}. 300 IN TXT ${value.match(/.{1,255}/g)!.map(s => `"${s}"`).join(' ')}`).join('\n')
  const terraform = entries.map(([owner, value], i) => `resource "aws_route53_record" "${['spf','dmarc','bimi'][i]}" {\n  zone_id = var.zone_id\n  name    = "${owner}"\n  type    = "TXT"\n  ttl     = 300\n  records = [${JSON.stringify(value.match(/.{1,255}/g)!.join('""'))}]\n}`).join('\n\n')
  return { spf, dmarc, zone, terraform, warning: 'Replace existing policies, do not append. Merge unrelated TXT values at the same owner. Empty includes deny all sending. Verify nested lookup costs, reporting access and strict alignment before enforcing reject.' }
}
