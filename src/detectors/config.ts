import { X509Certificate } from 'node:crypto'
import { linesOf, type Detector } from '../rules.ts'

export const sql: Detector = (source, report) => {
  const line = linesOf(source)
  const text = source.replace(/--[^\n]*|\/\*[\s\S]*?\*\/|\$(\w*)\$[\s\S]*?\$\1\$|'(?:''|[^'])*'/g,
    s => /^'\s*\d+\s*(?:ms|s|min|h)?\s*'$/i.test(s) ? s : ' '.repeat(s.length))
  let bounded = false, local = false
  for (const statement of text.matchAll(/[^;]+/g)) {
    const s = statement[0].trim()
    const start = statement.index + statement[0].search(/\S/)
    if (/^SET\s+(?:(LOCAL|SESSION)\s+)?lock_timeout\b/i.test(s)) {
      bounded = /(?:=|\bTO)\s*'?\s*[1-9]\d*/i.test(s)
      local = /^SET\s+LOCAL/i.test(s)
    }
    if (/^RESET\s+(?:ALL|lock_timeout)/i.test(s) || (local && /^(COMMIT|ROLLBACK|END)\b/i.test(s))) bounded = false
    if (/^CREATE\s+(?:UNIQUE\s+)?INDEX\b(?!\s+CONCURRENTLY\b)/i.test(s))
      report('DDLWatch', 'DW001', line(start), 'high', 'Index build blocks writes.', 'Use CREATE INDEX CONCURRENTLY outside a transaction.')
    if (!bounded && /^ALTER\s+TABLE\b/i.test(s)) {
      for (const m of s.matchAll(/\bALTER\s+(?:COLUMN\s+)?(?:"[^"]+"|[\w.]+)\s+(SET\s+NOT\s+NULL|(?:SET\s+DATA\s+)?TYPE)\b/gi)) {
        const required = /NULL$/i.test(m[1])
        report('DDLWatch', required ? 'DW006' : 'DW004', line(start + m.index), 'high', required ? 'NOT NULL can scan the table under an exclusive lock.' : 'Type change can rewrite the table under an exclusive lock.', required ? 'Set lock_timeout and validate a CHECK constraint first.' : 'Set lock_timeout and backfill a new column in batches.')
      }
    }
  }
}

export const nginx: Detector = (source, report) => {
  const line = linesOf(source)
  const text = source.replace(/#.*/g, s => ' '.repeat(s.length))
  type Context = { location?: string; server?: number; tls: boolean; hsts: boolean }
  const stack: Context[] = [{ tls: false, hsts: false }]
  for (const m of text.matchAll(/[^;{}]*[;{}]/g)) {
    const s = m[0].trim()
    const n = line(m.index + m[0].search(/\S/))
    const ctx = stack.at(-1)!
    if (s.endsWith('{')) {
      stack.push({ location: /^location\s+(?:\^~\s+)?(\/[^\s{]*)/.exec(s)?.[1], server: /^server\s*\{/.test(s) ? n : undefined, tls: false, hsts: ctx.hsts })
    } else if (s.endsWith('}')) {
      if (ctx.server && ctx.tls && !ctx.hsts) report('NginxSec', 'NG015', ctx.server, 'medium', 'TLS server sends no HSTS header.', 'After verifying HTTPS, add_header Strict-Transport-Security "max-age=31536000" always;')
      if (stack.length > 1) stack.pop()
    } else if (/^listen\s+.*\b(?:443|ssl)\b|^ssl_certificate\s/.test(s)) ctx.tls = true
    else if (/^add_header\s+['"]?Strict-Transport-Security\b/i.test(s) && !/max-age=0\b/.test(s)) ctx.hsts = true
    else if (ctx.location && !ctx.location.endsWith('/') && /^alias\s+.*\/['"]?\s*;/.test(s)) report('NginxSec', 'NG001', n, 'critical', 'Alias can expose sibling directories.', 'End the location prefix with a slash.')
    else if (/^server_tokens\s+(?!off\b)\S+/.test(s)) report('NginxSec', 'NG007', n, 'low', 'Server discloses its version.', 'Set server_tokens off;')
    else if (/^ssl_protocols\s+.*\b(?:SSLv[23]|TLSv1(?:\.[01])?)(?=[\s;])/.test(s)) report('NginxSec', 'NG005', n, 'high', 'Server accepts an obsolete TLS protocol.', 'Set ssl_protocols TLSv1.2 TLSv1.3;')
  }
}

export const cron: Detector = (source, report) => {
  let utc = false
  for (const [i, row] of source.split('\n').entries()) {
    const s = row.trim()
    if (/^(?:CRON_)?TZ=/.test(s)) utc = /=(?:Etc\/)?(?:GMT|UTC)$/.test(s)
    const fields = s.split(/\s+/)
    if (fields.length < 5 || !/^[\d*,/-]+$/.test(fields[0])) continue
    const [minute, hour, day, month, weekday] = fields
    if (/^(?:30|31)(?:[-,]31)?$/.test(day) && /^(?:0?2|feb)$/i.test(month) && weekday === '*')
      report('CronLint', 'CL001', i + 1, 'high', 'February has no matching day.', 'Choose a valid day or check for month end in the job.')
    if (!utc && /^(?:0?2)(?:,|$)/.test(hour)) report('CronLint', 'CL002', i + 1, 'medium', 'The 02:00 hour can disappear at a DST change.', 'Use CRON_TZ=UTC or schedule outside the skipped hour.')
    if (/^\*(?:\/1)?$/.test(minute) && hour === '*' && day === '*' && month === '*' && weekday === '*' && !/\bflock\b/.test(s)) report('CronLint', 'CL008', i + 1, 'medium', 'A one-minute schedule can overlap a slow run.', 'Use flock -n or increase the interval.')
  }
}

export const env: Detector = (source, report) => {
  for (const [i, row] of source.split('\n').entries()) {
    if (/^\s*(?:export\s+)?[\w.-]+\s*=/.test(row) && /\b(?:(?:AKIA|ASIA)[A-Z0-9]{10,}|gh[pousr]_[\w]{8,}|github_pat_[\w]{8,}|sk_live_[\w]{4,}|polar_oat_[\w]{4,}|sk-proj-[\w-]{16,}|xox[baprs]-[\w-]{10,})\b|-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----/.test(row))
      report('EnvGuard', 'EG006', i + 1, 'critical', 'Template contains a credential pattern.', 'Rotate the credential and leave the example value empty.')
  }
}

const weakSignatures = ['06092a864886f70d010104', '06092a864886f70d010105', '06072a8648ce3d0401'].map(hex => Buffer.from(hex, 'hex'))
export const certificate: Detector = (source, report) => {
  const line = linesOf(source)
  for (const m of source.matchAll(/-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----|-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g)) {
    const n = line(m.index)
    if (m[0].includes('PRIVATE KEY')) {
      report('CertLint', 'CL001', n, 'critical', 'PEM contains a private key.', 'Rotate the key, purge it from history and load it from a secret store.')
      continue
    }
    const cert = new X509Certificate(m[0])
    if (Date.parse(cert.validTo) <= Date.now()) report('CertLint', 'CL002', n, 'critical', 'Certificate has expired.', 'Renew and deploy the certificate chain.')
    const key = cert.publicKey
    if ((key.asymmetricKeyDetails?.modulusLength ?? Infinity) < 2048) report('CertLint', 'CL005', n, 'high', 'RSA key has fewer than 2048 bits.', 'Issue a new certificate with a stronger key.')
    // DER algorithm identifiers for MD5/RSA, SHA-1/RSA and SHA-1/ECDSA.
    if (weakSignatures.some(oid => cert.raw.includes(oid))) report('CertLint', 'CL006', n, 'high', 'Certificate uses a weak signature hash.', 'Reissue with SHA-256 or stronger.')
  }
}
