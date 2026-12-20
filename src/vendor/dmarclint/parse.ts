const versions = { spf1: 'SPF', dmarc1: 'DMARC', dkim1: 'DKIM', stsv1: 'MTA-STS', tlsrptv1: 'TLS-RPT', bimi1: 'BIMI' } as const
type Kind = typeof versions[keyof typeof versions]
const labels: Record<Kind, string> = { SPF: '', DMARC: '_dmarc', DKIM: 'default._domainkey', 'MTA-STS': '_mta-sts', 'TLS-RPT': '_smtp._tls', BIMI: 'default._bimi' }
export type Policy = { kind: Kind; owner: string; value: string; line: number; chunks: string[] }
export function validDomain(s: string) {
  return typeof s === 'string' && s.length <= 253 && s.includes('.') && s.split('.').every(part => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(part))
}
export function mailbox(s: string) {
  const parts = s.split('@')
  return parts.length === 2 && /^[\w.+%-]+$/.test(parts[0]) && !/^\.|\.$|\.\./.test(parts[0]) && validDomain(parts[1])
}
function clean(s: string) { return s.trim().toLowerCase().replace(/\.$/, '') }
function unquote(s: string) { return s.slice(1, -1).replace(/\\(\d{3}|.)/g, (_, ch) => ch.length === 3 ? String.fromCharCode(Number(ch)) : ch) }
const quoted = /^"(?:[^"\\]|\\.)*"$/

// HCL literal attributes, including records lists and provider-escaped TXT chunks.
function terraform(source: string, add: (name: string, chunks: string[], line: number, zone: string) => void) {
  let name = '', zone = '', field = '', list = false, line = 1
  const values: [string, number][] = []
  function finish() {
    for (const [v, n] of values) {
      const chunks = v.match(/"(?:[^"\\]|\\.)*"/g)
      add(name, chunks && v.startsWith('"') ? chunks.map(unquote) : v.split('""'), n, zone)
    }
    values.length = 0
    name = zone = field = ''
    list = false
  }
  for (const [t] of source.matchAll(/"(?:[^"\\\n]|\\.)*"|#[^\n]*|\/\/[^\n]*|\/\*[\s\S]*?\*\/|[\w-]+|\n|[{}=\[\]]/g)) {
    if (t === '\n' || t.startsWith('/*')) { line += t.split('\n').length - 1; continue }
    if (t === 'resource' || t === '}') { finish(); continue }
    if (t === '[') list = true
    else if (t === ']') { list = false; field = '' }
    else if (t.startsWith('"')) {
      const v = unquote(t)
      if (['name','hostname','host','record_name','fqdn'].includes(field)) name = v
      if (['zone','domain','zone_name'].includes(field)) zone = clean(v)
      if (['value','content','data','records','record','rrdatas','values','text','strings'].includes(field)) values.push([v, line])
      if (!list) field = ''
    } else if (/^\w/.test(t)) field = t
  }
  finish()
}

export function parseZone(source: string, domain?: string) {
  const records: Policy[] = []
  let origin = '', firstOrigin = ''
  function add(name: string, chunks: string[], line: number, zone = origin) {
    const value = chunks.join('').trim()
    const version = /^v=(spf1|dmarc1|dkim1|stsv1|tlsrptv1|bimi1)(?=[;\s]|$)/i.exec(value)?.[1].toLowerCase()
    const kind = versions[version as keyof typeof versions]
    if (!kind) return
    const relative = !name.endsWith('.')
    let owner = clean(name || labels[kind] || '@')
    if (zone && relative && owner !== zone && !owner.endsWith('.' + zone)) owner = owner === '@' ? zone : `${owner}.${zone}`
    records.push({ kind, owner, value, line, chunks })
  }
  if (/^\s*(?:resource\s+"|(?:dns_record|record)\s*\{|(?:content|value|records|rrdatas)\s*=)/m.test(source)) terraform(source, add)
  else {
    let previous = '@', start = 1, depth = 0, words: string[] = [], indented = false
    const lines = source.split(/\r?\n/)
    for (let i = 0; i < lines.length; i++) {
      const raw = lines[i]
      if (!words.length) { start = i + 1; indented = /^\s/.test(raw) }
      for (const [t] of raw.matchAll(/"(?:[^"\\]|\\.)*"|[()]|[^\s()"]+/g)) {
        if (t.startsWith('#') || t.startsWith('//') || (t.startsWith(';') && !words.some(w => /^v=/i.test(w)))) break
        if (t === '(') depth++
        else if (t === ')') depth = Math.max(0, depth - 1)
        else words.push(t)
      }
      if (!words.length || (depth && i < lines.length - 1)) continue
      const row = words
      words = []
      if (row[0].toUpperCase() === '$ORIGIN') { origin = clean(row[1] || ''); firstOrigin ||= origin; continue }
      const txt = row.findIndex(w => /^txt$/i.test(w))
      const val = txt >= 0 ? txt + 1 : row.findIndex(w => /^"?v=/i.test(w))
      if (val < 0 || val >= row.length) continue
      const omitted = val === 0 || txt === 0 || /^(?:in|\d+[smhdw]?)$/i.test(row[0])
      const owner = omitted ? (indented && txt >= 0 ? previous : '') : row[0]
      if (owner) previous = owner
      const parts = row.slice(val)
      add(owner, quoted.test(parts[0]) ? parts.filter(w => quoted.test(w)).map(unquote) : [parts.join(' ')], start)
    }
  }
  const inferred = records.find(r => r.kind === 'DMARC' && r.owner.startsWith('_dmarc.'))?.owner.slice(7)
    || records.find(r => r.kind === 'SPF' && validDomain(r.owner))?.owner
    || records.map(r => r.owner.replace(/^(?:[^.]+\._(?:domainkey|bimi)|_mta-sts|_smtp\._tls)\./, '')).find(validDomain)
  const apex = clean(domain || firstOrigin || inferred || 'example.com')
  for (const record of records) {
    const n = record.owner
    if (n === '@') record.owner = apex
    else if (!n.includes('.') || /\._(?:domainkey|bimi)$/.test(n) || n === '_smtp._tls') record.owner += '.' + apex
  }
  return { domain: apex, records }
}
