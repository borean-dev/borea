import { Resolver } from 'node:dns/promises'
import { request } from 'node:http'
import { BlockList, isIP } from 'node:net'
import { checkServerIdentity, connect, type DetailedPeerCertificate, type TLSSocket } from 'node:tls'
import { domainToASCII } from 'node:url'
import { complianceForRule, explainRule, fingerprint, scanContent, summarize } from './core/index.ts'
import { engineInfo, engineUrl } from './core/engines.ts'
import type { EngineName, Finding, ScanResult, Severity } from './core/types.ts'

const DNS_TIMEOUT = 4_000
const TLS_TIMEOUT = 3_000
const HTTP_TIMEOUT = 5_000
const HTML_LIMIT = 512 * 1024
const POLICY_LIMIT = 64 * 1024
const reservedNames = /(?:^|\.)(?:localhost|localdomain|local|internal|lan|home|corp|private|intranet|test|invalid|example|onion|alt|home\.arpa)$/

export class DomainInputError extends Error {}

export function normalizeDomain(input: string): string {
  const invalid = () => new DomainInputError('Expected a public DNS hostname, not a URL, IP address, or local name.')
  if (typeof input !== 'string' || !/^[\p{L}\p{M}\p{N}.-]{1,253}$/u.test(input)) throw invalid()
  const domain = domainToASCII(input).toLowerCase().replace(/\.$/, '')
  if (!domain || domain.length > 253 || isIP(domain) || reservedNames.test(domain) || !/\.[a-z][a-z0-9-]*$/.test(domain) ||
    !domain.split('.').every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))) throw invalid()
  return domain
}

const denied = new BlockList()
for (const [network, prefix] of [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16],
  ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.0.2.0', 24], ['192.31.196.0', 24], ['192.52.193.0', 24],
  ['192.88.99.0', 24], ['192.168.0.0', 16], ['192.175.48.0', 24],
  ['198.18.0.0', 15], ['198.51.100.0', 24], ['203.0.113.0', 24], ['224.0.0.0', 4], ['240.0.0.0', 4],
  ['168.63.129.16', 32], // Azure WireServer platform address
] as const) denied.addSubnet(network, prefix, 'ipv4')
const globalV6 = new BlockList()
globalV6.addSubnet('2000::', 3, 'ipv6')
for (const [network, prefix] of [
  ['2001::', 23], ['2001:db8::', 32], ['2002::', 16], ['3fff::', 20],
] as const) denied.addSubnet(network, prefix, 'ipv6')

type Address = { ip: string; family: 4 | 6 }
type Addresses = { addresses: Address[] } | { reason: 'unsafe' | 'missing' | 'failed' }
type TxtRecords = string[][] | undefined

/** Fail closed on a mixed answer. No network operation may consume an unchecked address. */
export function publicAddresses(v4: readonly string[], v6: readonly string[]): Addresses {
  if (v4.some(ip => isIP(ip) !== 4 || denied.check(ip, 'ipv4')) ||
    v6.some(ip => isIP(ip) !== 6 || ip.includes('%') || !globalV6.check(ip, 'ipv6') || denied.check(ip, 'ipv6'))) return { reason: 'unsafe' }
  if (!v4.length && !v6.length) return { reason: 'missing' }
  const a = [...new Set(v4)].sort()
  const aaaa = [...new Set(v6)].sort()
  const addresses: Address[] = []
  // A small deterministic IPv4/IPv6 failover list, independent of resolver answer order.
  for (let i = 0; i < 2; i++) {
    if (a[i]) addresses.push({ ip: a[i], family: 4 })
    if (aaaa[i]) addresses.push({ ip: aaaa[i], family: 6 })
  }
  return { addresses }
}

async function resolveRecords<T>(lookup: Promise<T[]>): Promise<T[] | undefined> {
  try {
    return await lookup
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code
    return code === 'ENODATA' || code === 'ENOTFOUND' ? [] : undefined
  }
}

async function lookupAddresses(resolver: Resolver, host: string): Promise<Addresses> {
  const [v4, v6] = await Promise.all([
    resolveRecords(resolver.resolve4(`${host}.`)), resolveRecords(resolver.resolve6(`${host}.`)),
  ])
  return v4 && v6 ? publicAddresses(v4, v6) : { reason: 'failed' }
}

async function inDnsWindow<T>(lookups: (resolver: Resolver) => Promise<T>): Promise<T> {
  const resolver = new Resolver({ timeout: 1_200, tries: 2 })
  const deadline = setTimeout(() => resolver.cancel(), DNS_TIMEOUT)
  try {
    return await lookups(resolver)
  } finally {
    clearTimeout(deadline)
  }
}

const txtQueries = [
  { prefix: '', version: /^v=spf1(?=\s|$)/i, name: 'SPF' },
  { prefix: '_dmarc.', version: /^v=dmarc1(?=\s|;|$)/i, name: 'DMARC' },
  { prefix: '_mta-sts.', version: /^v=stsv1(?=\s|;|$)/i, name: 'MTA-STS' },
  { prefix: '_smtp._tls.', version: /^v=tlsrptv1(?=\s|;|$)/i, name: 'TLS-RPT' },
] as const

async function lookupPolicies(resolver: Resolver, domain: string): Promise<TxtRecords[]> {
  return Promise.all(txtQueries.map(async ({ prefix, version }) => {
    const rows = await resolveRecords(resolver.resolveTxt(`${prefix}${domain}.`))
    return rows?.filter(chunks => version.test(chunks.join(''))).sort((a, b) => {
      for (let i = 0; i < Math.min(a.length, b.length); i++) {
        if (a[i] !== b[i]) return a[i] < b[i] ? -1 : 1
      }
      return a.length - b.length
    })
  }))
}

function quoteTxt(chunk: string): string {
  return '"' + chunk.replace(/["\\\x00-\x1f\x7f]/g, ch => ch === '"' || ch === '\\' ? `\\${ch}` : `\\${String(ch.charCodeAt(0)).padStart(3, '0')}`) + '"'
}

function diagnostic(engine: EngineName, file: string, id: string, severity: Severity, title: string, message: string, fix: string): Finding {
  return { engine, tool: engine, ruleId: id, title, file, line: 1, severity, message, fix, category: engineInfo[engine][1],
    url: engineUrl(engine), fingerprint: fingerprint(engine, id, file, title), compliance: complianceForRule(engine, id) }
}

function publicFindings(file: string, source: string, engine: EngineName, site?: string): Finding[] {
  const counts = new Map<string, number>()
  // Remote text is not authorized to waive findings. Do not disclose nonces,
  // URL query strings, or other remote values that engine diagnostics may quote.
  const result = scanContent(file, source.replace(/borea-ignore:/gi, 'borea-ignored:'), {
    direct: true, only: [engine], ...(site && { sriAllowedHosts: [site] }),
  })
  return result.findings.map(finding => {
    const rule = explainRule(finding.ruleId, engine)
    const occurrence = (counts.get(finding.ruleId) ?? 0) + 1
    counts.set(finding.ruleId, occurrence)
    return { ...finding, title: rule?.title ?? 'Security policy finding', message: rule?.summary ?? 'Review the indicated policy.', fix: rule?.fix ?? 'Review the indicated policy.', fingerprint: fingerprint(engine, finding.ruleId, file, String(occurrence)) }
  })
}

function dnsFindings(domain: string, records: TxtRecords[]): { findings: Finding[]; fetchSts: boolean } {
  const file = `${domain}.zone`
  const zone = [`$ORIGIN ${domain}.`]
  const findings: Finding[] = []
  for (const [index, { prefix, name }] of txtQueries.entries()) {
    const rows = records[index]
    if (rows === undefined) {
      findings.push(diagnostic('DMARCLint', `${prefix}${file}`, 'BOREA_DOMAIN_DNS_LOOKUP', 'low', 'DNS lookup incomplete', `The ${name} TXT query did not complete.`, 'Check the DNS resolver and retry.'))
    } else {
      for (const chunks of rows) zone.push(`${prefix}${domain}. IN TXT ${chunks.map(quoteTxt).join(' ')}`)
    }
  }
  findings.push(...publicFindings(file, zone.join('\n'), 'DMARCLint').filter(finding =>
    !(finding.ruleId === 'DM007' && records[1] === undefined) && !(finding.ruleId === 'DM014' && (records[2] === undefined || records[3] === undefined))))
  if (records[0]?.length === 0) findings.push(diagnostic('DMARCLint', file, 'BOREA_DOMAIN_SPF_MISSING', 'low', 'No SPF policy published', 'No SPF TXT policy was found at this hostname.', 'Publish one SPF policy with approved senders, or v=spf1 -all for a domain that sends no mail.'))
  if ((records[1]?.length ?? 0) > 1) findings.push(diagnostic('DMARCLint', file, 'BOREA_DOMAIN_DMARC_DUPLICATE', 'high', 'Multiple DMARC policies published', 'Receivers cannot select a policy when multiple DMARC records are published at the same name.', 'Publish exactly one DMARC TXT policy.'))
  const sts = records[2]
  const fetchSts = sts?.length === 1 && validStsRecord(sts[0].join(''))
  if (sts?.length && !fetchSts) findings.push(diagnostic('DMARCLint', file, 'BOREA_DOMAIN_STS_RECORD', 'medium', 'Invalid MTA-STS DNS record', 'Expected one STSv1 TXT record with a valid policy ID.', 'Publish one _mta-sts TXT record with v=STSv1 and a 1–32 character alphanumeric id.'))
  return { findings, fetchSts: !!fetchSts }
}

function validStsRecord(value: string): boolean {
  if (!/^[\x20-\x7e\t]+$/.test(value)) return false
  const [version, ...parts] = value.split(';').map(part => part.trim())
  if (version !== 'v=STSv1') return false
  let id = false
  for (const [index, part] of parts.entries()) {
    if (!part && index === parts.length - 1) continue
    const tag = /^([A-Za-z][\w-]*)\s*=\s*(\S(?:.*\S)?)$/.exec(part)
    if (!tag) return false
    if (tag[1] !== 'id') continue
    if (id || !/^[A-Za-z0-9]{1,32}$/.test(tag[2])) return false
    id = true
  }
  return id
}

function certBundle(peer: DetailedPeerCertificate): string {
  const certs: string[] = []
  const seen = new Set<DetailedPeerCertificate>()
  let size = 0
  for (let cert = peer; cert?.raw && !seen.has(cert); cert = cert.issuerCertificate) {
    size += cert.raw.length
    if (size > 128 * 1024 || seen.size >= 16) break
    seen.add(cert)
    const lines = cert.raw.toString('base64').match(/.{1,64}/g)
    certs.push(`-----BEGIN CERTIFICATE-----\n${lines?.join('\n') ?? ''}\n-----END CERTIFICATE-----`)
  }
  return certs.join('\n')
}

type Peer = { bundle: string; socket?: TLSSocket; failure?: string }

function inspectTls(host: string, address: Address): Promise<Peer | undefined> {
  const { promise, resolve } = Promise.withResolvers<Peer | undefined>()
  const socket = connect({
    host: address.ip, family: address.family, port: 443, servername: host, minVersion: 'TLSv1.2',
    ALPNProtocols: ['http/1.1'], rejectUnauthorized: false,
    checkServerIdentity: (_, cert) => checkServerIdentity(host, cert),
  })
  let finished = false
  function finish(peer?: Peer) {
    if (finished) return
    finished = true
    clearTimeout(deadline)
    if (!peer?.socket) socket.destroy()
    resolve(peer)
  }
  const deadline = setTimeout(finish, TLS_TIMEOUT)
  socket.once('error', () => finish())
  socket.once('close', () => finish())
  socket.once('secureConnect', () => {
    const bundle = certBundle(socket.getPeerCertificate(true))
    const problem: unknown = socket.authorizationError
    // Retain a socket for HTTP only after Node has verified the trust chain
    // and the requested hostname. On failure we still audit the received PEM.
    if (socket.authorized) {
      socket.disableRenegotiation()
      finish({ bundle, socket })
    } else {
      finish({ bundle, failure: typeof problem === 'string' ? problem : problem instanceof Error ? problem.message : undefined })
    }
  })
  return promise
}

const securityHeader = /^(?:content-security-policy(?:-report-only)?|strict-transport-security|x-content-type-options|x-frame-options|referrer-policy|permissions-policy|cross-origin-(?:opener|embedder)-policy|access-control-[a-z-]+|vary)$/i

type Response = {
  status: number; hasCors: boolean; observations: string; body?: Buffer;
  bodyProblem?: 'too-large' | 'encoded' | 'incomplete'
}

function getHttps(host: string, socket: TLSSocket, policy: boolean): Promise<Response | undefined> {
  const cap = policy ? POLICY_LIMIT : HTML_LIMIT
  const { promise, resolve } = Promise.withResolvers<Response | undefined>()
  let observed: Response | undefined
  let done = false
  const req = request({
    // The HTTP parser uses the already authenticated, pinned TLS socket.
    // No agent, DNS resolution, proxy configuration, or redirect is involved.
    createConnection: () => socket,
    method: 'GET', path: policy ? '/.well-known/mta-sts.txt' : '/', maxHeaderSize: 16 * 1024,
    headers: { Host: host, Connection: 'close', 'Accept-Encoding': 'identity', Accept: policy ? 'text/plain' : 'text/html, application/xhtml+xml' },
  }, response => {
    const { headers } = response
    const status = response.statusCode ?? 0
    const type = headers['content-type']?.split(';', 1)[0]?.trim().toLowerCase()
    const html = type === 'text/html' || type === 'application/xhtml+xml'
    const plainText = type === 'text/plain' && response.headersDistinct['content-type']?.length === 1
    const lines: string[] = []
    for (let i = 0; i < response.rawHeaders.length; i += 2) {
      if (securityHeader.test(response.rawHeaders[i])) lines.push(`${response.rawHeaders[i]}: ${response.rawHeaders[i + 1]}`)
    }
    const hasCors = Object.keys(headers).some(name => name.startsWith('access-control-'))
    const snapshot: Response = { status, hasCors, observations: lines.length ? `HTTP/1.1 ${status}\n${lines.join('\n')}` : '' }
    observed = snapshot
    if (status !== 200 || (policy ? !plainText : !html)) { finish(); return }
    if (headers['content-encoding'] && headers['content-encoding'].trim().toLowerCase() !== 'identity') { finish('encoded'); return }
    if (Number(headers['content-length']) > cap) { finish('too-large'); return }
    const chunks: Buffer[] = []
    let size = 0
    response.on('data', (chunk: Buffer) => {
      size += chunk.length
      if (size > cap) { finish('too-large'); return }
      chunks.push(chunk)
    })
    response.once('error', () => finish('incomplete'))
    response.once('end', () => {
      snapshot.body = chunks.length === 1 ? chunks[0] : Buffer.concat(chunks, size)
      finish()
    })
  })
  const deadline = setTimeout(() => finish('incomplete'), HTTP_TIMEOUT)
  function finish(problem?: Response['bodyProblem']) {
    if (done) return
    done = true
    clearTimeout(deadline)
    if (problem && observed) observed.bodyProblem = problem
    req.destroy()
    resolve(observed)
  }
  req.once('error', () => finish('incomplete'))
  req.end()
  return promise
}

type StsMode = 'enforce' | 'testing' | 'none'

function stsMode(body: Buffer): StsMode | undefined {
  const text = body.toString('utf8')
  if (!/^[\x20-\x7e\t\r\n]+$/.test(text) || /\r(?!\n)/.test(text)) return
  const [version, ...fields] = text.replace(/\r?\n$/, '').split(/\r?\n/)
  if (!/^version:[ \t]*STSv1[ \t]*$/.test(version)) return
  let mode: StsMode | undefined
  let age: number | undefined
  let mx = 0
  for (const field of fields) {
    const match = /^([a-z][a-z0-9_-]*):[ \t]*(\S(?:.*\S)?)[ \t]*$/.exec(field)
    if (!match) return
    const [, key, value] = match
    if (key === 'version') return
    if (key === 'mode') {
      if (mode || (value !== 'enforce' && value !== 'testing' && value !== 'none')) return
      mode = value
    } else if (key === 'max_age') {
      if (age !== undefined || !/^\d{1,10}$/.test(value) || Number(value) > 31_557_600) return
      age = Number(value)
    } else if (key === 'mx') {
      const pattern = value.replace(/^\*\./, '')
      try { if (normalizeDomain(pattern) !== pattern.toLowerCase()) return } catch { return }
      mx++
    }
  }
  return age !== undefined && (mode === 'none' || mx > 0) ? mode : undefined
}

async function endpointFindings(host: string, target: Addresses, policy = false): Promise<Finding[]> {
  const file = `${host}/site.pem`
  if ('reason' in target) {
    const message = {
      unsafe: 'DNS returned a non-public or special-use address. No connection was attempted.',
      missing: 'No A or AAAA address records were found.',
      failed: 'The address lookup did not complete. No connection was attempted.',
    }[target.reason]
    return [diagnostic('CertLint', file, 'BOREA_DOMAIN_ADDRESS', policy ? 'medium' : 'low', 'HTTPS endpoint not checked', message, 'Verify the public DNS records for this hostname, then retry.')]
  }
  let peer: Peer | undefined
  for (const candidate of target.addresses) {
    peer = await inspectTls(host, candidate)
    if (peer) break
  }
  if (!peer) return [diagnostic('CertLint', file, 'BOREA_DOMAIN_TLS_UNAVAILABLE', policy ? 'medium' : 'low', 'TLS handshake incomplete', 'A TLS handshake on port 443 did not complete.', 'Check that port 443 is reachable and that the server supports TLS 1.2 or later.')]
  const findings = peer.bundle ? publicFindings(file, peer.bundle, 'CertLint') : []
  if (!peer.socket) {
    const reason = peer.failure === 'ERR_TLS_CERT_ALTNAME_INVALID' ? 'The TLS certificate does not match the hostname.' :
      peer.failure === 'CERT_HAS_EXPIRED' ? 'The TLS certificate chain has expired.' :
      peer.failure === 'CERT_NOT_YET_VALID' ? 'The TLS certificate chain is not yet valid.' : 'The TLS certificate chain did not pass verification.'
    findings.push(diagnostic('CertLint', file, 'BOREA_DOMAIN_TLS_UNTRUSTED', 'high', 'Server certificate failed authentication', `${reason} No HTTP request was sent.`, 'Serve a current, trusted certificate for the hostname and its intermediate chain.'))
    return findings
  }
  const response = await getHttps(host, peer.socket, policy)
  if (policy) {
    const mode = response?.body && stsMode(response.body)
    const policyFile = `${host}/.well-known/mta-sts.txt`
    if (!mode) findings.push(diagnostic('DMARCLint', policyFile, 'BOREA_DOMAIN_STS_POLICY', 'medium', 'MTA-STS policy unavailable or invalid', 'The published record did not lead to a valid HTTPS text policy. Redirects are not followed.', 'Serve a valid text/plain STSv1 policy at /.well-known/mta-sts.txt over authenticated HTTPS.'))
    else if (mode !== 'enforce') findings.push(diagnostic('DMARCLint', policyFile, 'BOREA_DOMAIN_STS_MODE', 'medium', 'MTA-STS is not enforced', `The MTA-STS policy is in ${mode} mode.`, 'Validate delivery in testing mode, then switch to enforce.'))
    return findings
  }
  const cspFile = `${host}/site.csp`
  if (!response) {
    findings.push(diagnostic('CSPForge', cspFile, 'BOREA_DOMAIN_HTTPS_UNAVAILABLE', 'low', 'HTTPS response not received', 'The authenticated HTTPS request did not yield a response.', 'Verify the HTTPS endpoint is reachable and presenting a trusted certificate.'))
    return findings
  }
  findings.push(...publicFindings(cspFile, response.observations, 'CSPForge'))
  if (response.hasCors) findings.push(...publicFindings(`${host}/site.cors`, response.observations, 'CORSGate'))
  const htmlFile = `${host}/index.html`
  if (response.status >= 300 && response.status < 400) {
    findings.push(diagnostic('SRIHash', htmlFile, 'BOREA_DOMAIN_HTTPS_REDIRECT', 'info', 'Redirect not followed', 'This hostname returned a redirect. Only its first response headers were audited.', 'Run the check on the public destination hostname separately.'))
  } else if (response.bodyProblem) {
    findings.push(diagnostic('SRIHash', htmlFile, 'BOREA_DOMAIN_HTML_INCOMPLETE', 'info', 'HTML audit incomplete', 'The HTML response was too large, encoded, or incomplete and was not scanned.', 'Serve an uncompressed HTML response under 512 KiB for this check.'))
  } else if (response.body) {
    findings.push(...publicFindings(htmlFile, response.body.toString('utf8'), 'SRIHash', host))
  } else {
    findings.push(diagnostic('SRIHash', htmlFile, 'BOREA_DOMAIN_HTML_UNAVAILABLE', 'info', 'No HTML response audited', 'The root request did not return an HTTP 200 HTML document.', 'If this hostname serves a site, confirm the root provides the expected HTML response.'))
  }
  return findings
}

export async function checkDomain(domain: string): Promise<ScanResult> {
  const host = normalizeDomain(domain)
  const [records, target] = await inDnsWindow(resolver => Promise.all([lookupPolicies(resolver, host), lookupAddresses(resolver, host)]))
  const { findings, fetchSts } = dnsFindings(host, records)
  const website = endpointFindings(host, target)
  if (!fetchSts) return summarize([...findings, ...await website])
  const stsHost = `mta-sts.${host}`
  const [site, sts] = await Promise.all([
    website,
    inDnsWindow(resolver => lookupAddresses(resolver, stsHost)).then(addresses => endpointFindings(stsHost, addresses, true)),
  ])
  return summarize([...findings, ...site, ...sts])
}
