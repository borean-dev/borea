import { parse } from './parser.ts'
import { testOrigins } from './origins.ts'
import { rules, levels, type Severity } from './rules.ts'
export { demo, rules, levels } from './rules.ts'
export { expression, testOrigins } from './origins.ts'
export type Finding = { id: string; title: string; severity: Severity; reason: string; fix: string; origin: string; matched: boolean; line: number }
export type Options = { allowedOrigins?: string[]; waivers?: string[]; target?: string }
export interface Report {
  findings: Finding[]
  waived: Finding[]
  highest: Severity | 'none'
  rewrites: { nginx: string; express: string; caddy: string }
}

export function audit(input: string, options: Options = {}): Report {
  const findings: Finding[] = [], waived: Finding[] = []
  const allowlist = new Set(options.allowedOrigins)
  const policies = parse(input, options.target)
  for (const p of policies) {
    const seen = new Set<string>()
    function flag(number: number, origin?: string, matched = false) {
      const rule = rules[number - 1]
      const { id, title, severity, reason, fix } = rule
      if (seen.has(id)) return
      seen.add(id)
      const list = options.waivers?.includes(id) ? waived : findings
      list.push({ id, title, severity, reason, fix, origin: origin || rule.probe, matched, line: p.line })
    }
    const wildcard = p.origins.includes('*')
    if (wildcard && p.credentials) flag(1)
    if (p.reflect) flag(2, undefined, true)
    if (p.credentials && p.origins.includes('null')) flag(3, 'null', true)
    for (const check of p.checks) {
      const { probes } = testOrigins(check)
      const bypass = probes.find(probe => probe.matches && !allowlist.has(probe.origin))?.origin
      if (p.credentials && probes.some(x => x.matches && x.origin === 'null')) flag(3, 'null', true)
      if (check.kind !== 'regex') flag(5, bypass, !!bypass)
      else {
        const raw = check.value
        const broadSubdomains = /(?:\.\*|\.\+|\]\+|\]\*)\\\./.test(raw)
        if (p.credentials && broadSubdomains) flag(7, probes.find(x => x.matches && x.origin.startsWith('https://sub.'))?.origin)
        if (!raw.startsWith('^') || !raw.endsWith('$') || /(?:^|[^\\])\.(?![*+])/.test(raw.replace(/\[[^\]]*\]/g, '')) || (bypass && !broadSubdomains)) flag(4, bypass, !!bypass)
      }
      const http = probes.find(probe => probe.matches && probe.origin.startsWith('http:'))
      if (p.credentials && http) flag(6, http.origin, true)
    }
    for (const origin of p.origins) {
      if (p.credentials && /^http:\/\//i.test(origin)) flag(6, origin, true)
      if (p.credentials && origin.includes('*.')) flag(7, (origin.includes('://') ? '' : 'https://') + origin.replace('*.', 'sub.'), !p.acao.includes(origin))
      if (allowlist.size && /^https?:\/\//.test(origin) && !origin.includes('*') && !allowlist.has(origin)) {
        const id = 'ORG'
        if (!seen.has(id)) {
          seen.add(id)
          findings.push({ id, title: 'Outside organization allowlist', severity: 'high', reason: 'A configured origin is not approved by this workspace.', fix: 'Remove it or review the organization allowlist.', origin, matched: false, line: p.line })
        }
      }
    }
    if (p.dynamic && !p.vary.includes('origin') && !p.vary.includes('*')) flag(8)
    if ((wildcard || p.reflect || p.methods.includes('*')) && p.methods.some(m => ['put','patch','delete','*'].includes(m))) flag(9)
    if (p.headers.includes('*')) flag(10)
    if (p.expose.some(h => ['authorization','set-cookie','x-api-key'].includes(h))) flag(11)
    if (p.maxAge > 86400) flag(12)
    if (p.internal && (!p.privateNetwork || wildcard || p.reflect)) flag(13)
    if (p.acao.length > 1) flag(14)
  }
  findings.sort((a, b) => levels.indexOf(b.severity) - levels.indexOf(a.severity) || a.line - b.line || a.id.localeCompare(b.id))
  return { findings, waived, highest: findings[0]?.severity ?? 'none', rewrites: rewrites(allowlist.values().next().value || 'https://app.example.com') }
}

function rewrites(origin: string) {
  return {
    nginx: `# In http {}: substitute your verified client origin.
map $http_origin $cors_origin {
    default "";
    "${origin}" $http_origin;
}
# In the API server block:
location /api/ {
    add_header Vary Origin always;
    add_header Access-Control-Allow-Origin $cors_origin always;
    add_header Access-Control-Allow-Credentials true always;
    add_header Access-Control-Allow-Methods "GET, POST" always;
    add_header Access-Control-Allow-Headers Content-Type always;
    add_header Access-Control-Max-Age 600 always;
    if ($request_method = OPTIONS) { return 204; }
    proxy_hide_header Access-Control-Allow-Origin;
    proxy_pass http://backend;
}`,
    express: `const allowed = new Set(["${origin}"]);
app.use('/api', (req, res, next) => {
  res.vary('Origin');
  const origin = req.get('Origin');
  if (!origin) return next();
  if (!allowed.has(origin)) return res.sendStatus(403);
  res.set({
    'Access-Control-Allow-Origin': origin,
    'Access-Control-Allow-Credentials': 'true',
    'Access-Control-Allow-Methods': 'GET, POST',
    'Access-Control-Allow-Headers': 'Content-Type',
    'Access-Control-Max-Age': '600'
  });
  if (req.method === 'OPTIONS') return res.sendStatus(204);
  next();
});`,
    caddy: `handle /api/* {
    header +Vary Origin
    @trusted header Origin ${origin}
    header @trusted {
        Access-Control-Allow-Origin ${origin}
        Access-Control-Allow-Credentials true
        Access-Control-Allow-Methods "GET, POST"
        Access-Control-Allow-Headers Content-Type
        Access-Control-Max-Age 600
    }
    @preflight method OPTIONS
    respond @preflight 204
    reverse_proxy localhost:8080 {
        header_down -Access-Control-Allow-Origin
    }
}`
  }
}
