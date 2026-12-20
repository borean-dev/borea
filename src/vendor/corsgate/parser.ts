import { expression, type Check } from './origins.ts'

export type Policy = {
  line: number; origins: string[]; checks: Check[]; headers: string[]; expose: string[]; methods: string[];
  vary: string[]; acao: string[]; credentials: boolean; reflect: boolean; internal: boolean; privateNetwork: boolean;
  maxAge: number; dynamic: boolean
}
const names = new Map<string, string>()
for (const [key, aliases] of Object.entries({
  origin: 'origin origins allowedOrigins allowOrigins allowOrigin allowedOrigin allowedOriginPatterns accessControlAllowOrigins',
  acao: 'accessControlAllowOrigin ACAO', credentials: 'accessControlAllowCredentials ACAC credentials allowCredentials supportsCredentials',
  headers: 'accessControlAllowHeaders allowedHeaders allowHeaders allowedHeader headers',
  expose: 'accessControlExposeHeaders exposedHeaders exposeHeaders exposeHeader responseHeader',
  methods: 'accessControlAllowMethods allowedMethods allowMethods allowedMethod methods method',
  vary: 'vary', maxAge: 'accessControlMaxAge maxAge maxAgeSeconds maxAgeSec',
  privateNetwork: 'accessControlAllowPrivateNetwork allowPrivateNetwork',
  internal: 'internal privateNetwork internalTarget', target: 'target targetUrl url',
  regex: 'originRegex allowOriginRegex allowedOriginRegex originPattern'
})) for (const alias of aliases.split(' ')) names.set(alias.toLowerCase(), key)
function localTarget(target: string) {
  const host = URL.canParse(target) ? new URL(target).hostname : target.split(':')[0]
  return /^(?:localhost|127\.\d+\.\d+\.\d+|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+|169\.254\.\d+\.\d+|\[?(?:::1|f[cd][0-9a-f:]*|fe[89ab][0-9a-f:]*)\]?)$|\.(internal|local|localhost)$/i.test(host)
}
function policy(text: string, line: number, data?: unknown): Policy {
  const p: Policy = { line, origins: [], checks: [], headers: [], expose: [], methods: [], vary: [], acao: [], credentials: false, reflect: false, internal: false, privateNetwork: false, maxAge: 0, dynamic: false }
  let recognized = false
  function add(name: string, raw: unknown) {
    const key = names.get(name.toLowerCase().replace(/[-_]/g, ''))
    if (!key) return
    if (Array.isArray(raw)) { for (const item of raw) add(name, item); return }
    if (raw && typeof raw === 'object') return
    const value = String(raw).trim()
    const yes = value.toLowerCase() === 'true'
    if (key !== 'target' && key !== 'internal') recognized = true
    switch (key) {
      case 'internal': p.internal ||= yes; break
      case 'target': p.internal ||= localTarget(value); break
      case 'credentials': case 'privateNetwork': p[key] ||= yes; break
      case 'maxAge': p.maxAge = Math.max(p.maxAge, Number(value) || 0); break
      case 'regex': p.checks.push(expression(value)); break
      case 'acao': case 'origin':
        for (const origin of value.split(',').map(s => s.trim())) {
          if (key === 'acao') p.acao.push(origin)
          if (yes || /^(?:\$http_origin|(?:req(?:uest)?\.)?headers(?:\.origin|\[['"]origin['"]\])|(?:req(?:uest)?\.)?(?:get|header)\(\s*['"]origin['"]\s*\)?|origin|\{http\.request\.header\.Origin\})(?:\s*\|\|\s*['"]\*['"])?$/i.test(origin)) p.reflect = true
          else if (origin.startsWith('/') || origin.startsWith('^')) p.checks.push(expression(origin))
          else if (origin.includes('$')) p.dynamic = true
          else p.origins.push(origin)
        }
        break
      case 'headers': case 'expose': case 'methods': case 'vary':
        p[key].push(...value.toLowerCase().split(/[\s,]+/).filter(Boolean)); break
    }
  }
  function visit(obj: unknown, depth = 0) {
    if (depth > 24) throw Error('Policy nesting exceeds 24 levels')
    if (!obj || typeof obj !== 'object') return
    for (const [k, v] of Object.entries(obj)) {
      // CloudFront wraps list-valued headers in { Items, Quantity }.
      if (typeof v === 'object' && v !== null && 'Items' in v && Array.isArray(v.Items)) add(k, v.Items)
      else if (typeof v === 'object' && v !== null && !Array.isArray(v)) visit(v, depth + 1)
      else if (Array.isArray(v) && v.some(x => x && typeof x === 'object')) visit(v, depth + 1)
      else add(k, v)
    }
  }
  if (data !== undefined) visit(data)
  else {
    const source = text.replace(/^\s*(?:#|\/\/).*$/gm, '')
    // Raw responses, nginx add_header, Caddy header and Node header setters.
    for (const m of source.matchAll(/(?:^|[;{\n]|\b(?:add_header|more_set_headers|header|setHeader|set)\s*\(?)\s*['"]?((?:access-control-[\w-]+|vary|acao|acac|target))['"]?\s*(?:[:,=]\s*|\s+)['"]?((?:req(?:uest)?\.(?:get|header)\([^)]*\)|[^;\n)}])+)/gim)) {
      add(m[1], m[2].trim().replace(/\s+always$/i, '').replace(/['"`,]+$/, ''))
    }
    for (const m of source.matchAll(/(?:^|[{,\n])\s*['"]?([\w-]+)['"]?\s*[:=]\s*(\[[^\]]*\]|\/(?:\\.|[^/\n\\])+\/[ig]*|"[^"\n]*"|'[^'\n]*'|[\w.*$-]+)/gm)) {
      if (/^(?:access-control-|acao|acac|vary$|target$)/i.test(m[1])) continue
      const raw = m[2]
      if (raw.startsWith('[')) {
        for (const item of raw.slice(1, -1).matchAll(/['"]([^'"]*)['"]|\/(?:\\.|[^/\n\\])+\/[ig]*/g)) add(m[1], item[1] ?? item[0])
      } else add(m[1], raw.replace(/^['"]|['"]$/g, ''))
    }
    for (const m of source.matchAll(/\b\w+\s*\.\s*(startsWith|endsWith)\s*\(\s*['"`]((?:https?:\/\/|\.)[^'"`]+|[^'"`]+)['"`]/gi)) {
      if (/\b(?:origin|http_origin|o|req)\b/i.test(m[0]) || /^https?:\/\//i.test(m[2])) {
        p.checks.push({ kind: m[1].toLowerCase() === 'startswith' ? 'startsWith' : 'endsWith', value: m[2] })
      }
    }
    for (const m of source.matchAll(/(\/(?:\\.|[^/\n\\])+\/[ig]*)\s*\.test\s*\(\s*(?:req\.headers\.)?origin\b|\borigin\.match\(\s*(\/(?:\\.|[^/\n\\])+\/[ig]*)/gi)) p.checks.push(expression(m[1] || m[2]))
    for (const m of source.matchAll(/(?:\$http_origin\s+|(?:^|[;{\n])\s*['"]?)(~\*?)\s*['"]?([^\s"';]+?)(?=['";\s]|$)/gm)) p.checks.push({ ...expression(m[2].replace(/\)$/, '')), insensitive: m[1] === '~*' })
    if (/\bcb\(\s*null\s*,\s*true\s*\)|\bcallback\(\s*null\s*,\s*true\s*\)/i.test(source)) p.reflect = true
    if (!recognized && !p.checks.length && !p.reflect && /^(?:\^|\/|[\w-]+(?:\\?\.[\w-]+)+\$?$)/.test(source.trim())) p.checks.push(expression(source.trim()))
  }
  if (!recognized && !p.checks.length && !p.reflect) throw Error(`No supported CORS directives in policy at line ${line}`)
  if (p.checks.length > 20) throw Error('Too many origin expressions')
  p.dynamic ||= p.reflect || !!p.checks.length || (p.origins.length > 1 && !p.acao.length) || p.origins.some(o => o.includes('*.'))
  return p
}

export function parse(input: string, target?: string): Policy[] {
  if (typeof input !== 'string' || !input.trim() || input.length > 65536) throw Error('Enter 1–65536 characters of CORS policy')
  const blocks = input.replace(/\r\n?/g, '\n').split(/^---[ \t]*$|\n(?=HTTP\/\d)/m)
  if (blocks.length > 32) throw Error('Limit the audit to 32 policies')
  let line = 1
  const policies = blocks.flatMap(block => {
    const start = line + (block.match(/^\s*/)?.[0].split('\n').length ?? 1) - 1
    line += block.split('\n').length - 1
    let data
    if (/^\s*[{[]/.test(block)) {
      try { data = JSON.parse(block) } catch { /* JavaScript object literal */ }
    }
    // Each cloud rule is a distinct response policy. Never combine a public
    // resource's wildcard with another resource's credential setting.
    if (data && !Array.isArray(data)) {
      const config = data.CORSConfiguration ?? data.CorsConfiguration ?? data
      const list = config.CORSRules ?? config.CorsRules ?? config.corsRules ?? config.cors
      if (Array.isArray(list) && list.every(x => x && typeof x === 'object')) data = list
    }
    if (Array.isArray(data)) {
      if (!data.length || data.length > 32) throw Error('Expected 1–32 policies')
      return data.map(d => policy('', start, d))
    }
    return [policy(block, start, data)]
  })
  if (target && localTarget(target)) for (const p of policies) p.internal = true
  return policies
}
