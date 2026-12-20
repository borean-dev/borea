import { parse, type Directive, type Token } from './parser.ts'
import { rules, severities, type Severity } from './rules.ts'
export { parse, rules, severities }
export type { Severity }

export interface Finding {
  id: string
  severity: Severity
  title: string
  line: number
  description: string
  fix: string
  request: string
  evidence: string
  suggestion: string
}
export interface Report {
  file: string
  findings: Finding[]
  hardened: string
}
const security =
  /^(strict-transport-security|content-security-policy(-report-only)?|x-content-type-options|x-frame-options|referrer-policy|permissions-policy|cross-origin-(opener|resource|embedder)-policy|x-xss-protection)$/i
const decoded = /(?<!\\)\$(?:\{(?:uri|document_uri)\}|(?:uri|document_uri)\b)/g
const arg = (node?: Directive, index = 0) => node?.args[index]?.value ?? ''
const headerName = (node: Directive) => arg(node).toLowerCase()
const zoneName = (node: Directive) =>
  node.args
    .find((a) => a.value.startsWith('zone='))
    ?.value.slice(5)
    .split(':')[0]
interface Scope {
  http?: Directive
  location?: Directive
  headers: Directive[]
  merge: string
  proxy: Directive[]
  hidden: Directive[]
  tokens: boolean
  size: boolean
  limits: Directive[]
}

export function audit(source: string, file = 'nginx.conf'): Report {
  const nodes = parse(source)
  const findings: Finding[] = [],
    changes: { start: number; end: number; text: string }[] = []
  const inserts = new Map<Directive | undefined, Set<string>>()
  const zones = new Set<string>()
  for (const n of nodes) {
    for (const z of n.value === 'http' ? (n.children ?? []) : [n]) {
      if (z.value === 'limit_req_zone' && zoneName(z)) zones.add(zoneName(z)!)
    }
  }
  const raw = (n: Token) => source.slice(n.start, n.end)
  const replace = (n: Token, text: string) => {
    changes.push({ start: n.start, end: n.end, text })
    const finding = findings.at(-1)!
    if (!finding.suggestion) {
      const line = source
        .slice(Math.max(0, n.start - 240), n.start)
        .split('\n')
        .at(-1)!
      const tail = source.slice(n.end, n.end + 240).split('\n', 1)[0]
      finding.suggestion = (line + text + tail).trim()
    }
  }
  function add(parent: Directive | undefined, text: string) {
    if (!inserts.has(parent)) inserts.set(parent, new Set())
    inserts.get(parent)!.add(text)
    const finding = findings.at(-1)!
    finding.suggestion += (finding.suggestion ? '\n' : '') + text
  }
  function walk(list: Directive[], parent: Directive | undefined, inherited: Scope) {
    const all = (key: string) => list.filter((n) => n.value === key)
    const own = (key: string) => list.find((n) => n.value === key)
    const here = parent?.value,
      server = here === 'server',
      location = here === 'location'
    const scope = { ...inherited }
    if (here === 'http') scope.http = parent
    if (location) scope.location = parent
    const path = scope.location?.args.at(-1)?.value ?? '/'
    function report(number: number, node: Directive, detail = '') {
      const rule = rules[number - 1]
      const target = /^\/[\w./-]*$/.test(path) ? path : '/'
      const probe = number === 1 ? `${target}/index.html` : target
      findings.push({
        id: rule.id,
        severity: rule.severity,
        title: rule.title,
        line: node.line,
        description: rule.description + detail,
        fix: rule.remedy,
        suggestion: '',
        request: `GET ${probe} HTTP/1.1\r\nHost: localhost\r\n\r\n`,
        evidence: source.slice(node.start, Math.min(node.open + 1, node.start + 280)),
      })
    }
    const defaults = server || (here === 'http' && !own('server'))
    for (const [name, number, value, key] of [
      ['server_tokens', 7, 'off', 'tokens'],
      ['client_max_body_size', 12, '1m', 'size'],
    ] as const) {
      if (own(name)) scope[key] = true
      else if (defaults && !scope[key]) {
        report(number, parent!)
        add(parent, `${name} ${value};`)
        scope[key] = true
      }
    }
    const headers = all('add_header')
    scope.merge = arg(own('add_header_inherit')) || inherited.merge
    if (scope.merge === 'merge') scope.headers = [...inherited.headers, ...headers]
    else if (headers.length || scope.merge === 'off') {
      const names = new Set(headers.map(headerName))
      const lost = inherited.headers.filter((h) => security.test(arg(h)) && !names.has(headerName(h)))
      if (lost.length) {
        report(
          2,
          headers[0] ?? own('add_header_inherit') ?? parent!,
          ` Missing: ${lost.map((h) => arg(h)).join(', ')}.`,
        )
        for (const h of lost) add(parent, raw(h))
      }
      scope.headers = [...headers, ...lost]
    }
    if (own('proxy_set_header')) scope.proxy = all('proxy_set_header')
    if (own('proxy_hide_header')) scope.hidden = all('proxy_hide_header')
    if (own('limit_req')) scope.limits = all('limit_req')
    if (
      location &&
      /(?:^|\/)(?:api|auth|login|signin|sign-in|oauth2?|token|session|password)(?:\b|_)/i.test(path)
    ) {
      const valid = scope.limits.some((n) => zones.has(zoneName(n) ?? ''))
      if (!valid) {
        report(14, parent!)
        const zone = zones.values().next().value ?? 'nginxsec'
        if (!zones.size) add(scope.http, 'limit_req_zone $binary_remote_addr zone=nginxsec:10m rate=10r/s;')
        const limit = `limit_req zone=${zone} burst=20 nodelay;`
        const old = all('limit_req')
        if (!old.length) add(parent, limit)
        else old.forEach((n, i) => replace(n, i ? '' : limit))
      }
    }
    for (const n of list) {
      const name = n.value,
        first = arg(n)
      if (n.children) {
        if (
          name === 'if' &&
          scope.location &&
          n.children.some((d) => ['proxy_pass', 'try_files'].includes(d.value))
        ) {
          report(13, n)
          replace(n, `${source.slice(n.start, n.open)}{ return 403; }`)
        }
        if (!['stream', 'mail', 'upstream', 'map', 'types', 'events', 'geo'].includes(name))
          walk(n.children, n, scope)
        continue
      }
      if (
        name === 'alias' &&
        location &&
        first.endsWith('/') &&
        path.startsWith('/') &&
        !path.endsWith('/') &&
        (parent!.args.length === 1 || arg(parent) === '^~')
      ) {
        report(1, n)
        replace(parent!.args.at(-1)!, /\s/.test(path) ? `"${path}/"` : `${path}/`)
      }
      if (['return', 'rewrite', 'add_header'].includes(name)) {
        const value = n.args[name === 'return' && !/^\d+$/.test(first) ? 0 : 1]
        if (value && value.value.search(decoded) !== -1) {
          report(3, n)
          const escaped = raw(value)
            .replace(/\$is_args\$args|\?\$args/g, '')
            .replace(decoded, '$request_uri')
          replace(
            value,
            name === 'rewrite' && !escaped.includes('?') ? escaped.replace(/(['"]?)$/, '?$1') : escaped,
          )
        }
      }
      if (name === 'proxy_pass') {
        const withoutScheme = first.replace(/^https?:\/\//i, '')
        const authority = withoutScheme.replace(/^([a-z0-9.-]+(?::\d+)?)\$\{?(?:request_uri|uri)\b\}?.*/i, '$1').split(/[/?#]/)[0]
        if (/\$\{?[a-z_]\w*/i.test(authority)) {
          report(4, n)
          replace(n, 'proxy_pass http://127.0.0.1:8080;')
        }
        if (!scope.proxy.some((h) => headerName(h) === 'x-real-ip')) {
          report(10, n, ' Missing X-Real-IP overwrite.')
          if (!own('proxy_set_header')) for (const h of scope.proxy) add(parent, safeProxy(h))
          add(parent, 'proxy_set_header X-Real-IP $remote_addr;')
        }
        if (
          !scope.hidden.some((h) => headerName(h) === 'x-powered-by') &&
          !all('proxy_pass_header').some((h) => headerName(h) === 'x-powered-by')
        ) {
          report(11, n)
          if (!own('proxy_hide_header')) for (const h of scope.hidden) add(parent, raw(h))
          add(parent, 'proxy_hide_header X-Powered-By;')
        }
      }
      function safeProxy(h: Directive) {
        const value = arg(h, 1)
        return (headerName(h) === 'x-real-ip' && !/^\$(?:remote_addr|\{remote_addr\})$/.test(value)) ||
          /\$\{?http_x_forwarded_for\b/i.test(value)
          ? `proxy_set_header ${arg(h)} $remote_addr;`
          : raw(h)
      }
      if (name === 'proxy_set_header' && safeProxy(n) !== raw(n)) {
        report(10, n)
        replace(n, safeProxy(n))
      }
      if (
        name === 'valid_referers' &&
        n.args.some((a) => /^(none|blocked|\*|~\.\*|~\^\.\*\$)$/i.test(a.value))
      ) {
        report(10, n, ' Weak Referer policy.')
        replace(n, 'valid_referers server_names;')
      }
      if (name === 'proxy_pass_header' && headerName(n) === 'x-powered-by') {
        report(11, n)
        replace(n, 'proxy_hide_header X-Powered-By;')
      }
      if (name === 'ssl_protocols' && n.args.some((a) => /^(?:SSLv[23]|TLSv1(?:\.[01])?)$/i.test(a.value))) {
        report(5, n)
        replace(n, 'ssl_protocols TLSv1.2 TLSv1.3;')
      }
      if (
        name === 'ssl_ciphers' &&
        first
          .split(/[,:\s]+/)
          .some((v) => !/^[!-]/.test(v) && /(?:RC4|MD5|DES|EXP(?:ORT|\d|$)|NULL)/i.test(v))
      ) {
        report(6, n)
        replace(n, 'ssl_ciphers ECDHE+AESGCM:ECDHE+CHACHA20;')
      }
      if (name === 'server_tokens' && first !== 'off') {
        report(7, n)
        replace(n, 'server_tokens off;')
      }
      if (name === 'autoindex' && first === 'on') {
        report(8, n)
        replace(n, 'autoindex off;')
      }
      if (name === 'merge_slashes' && first === 'off') {
        report(9, n)
        replace(n, 'merge_slashes on;')
      }
      if (name === 'client_max_body_size' && /^0+[kmg]?$/i.test(first)) {
        report(12, n)
        replace(n, 'client_max_body_size 1m;')
      }
    }
  }
  walk(nodes, undefined, {
    headers: [],
    merge: 'on',
    proxy: [],
    hidden: [],
    tokens: false,
    size: false,
    limits: [],
  })
  for (const [parent, values] of inserts) {
    const pos = parent ? parent.open + 1 : 0
    const indent = parent
      ? /^\s*/.exec(
          source
            .slice(Math.max(0, parent.start - 120), parent.start)
            .split('\n')
            .at(-1)!,
        )![0] + '    '
      : ''
    const text = [...values].map((v) => `${indent}${v}`).join('\n')
    changes.push({
      start: pos,
      end: pos,
      text: parent ? '\n' + text + (source[pos] === '\n' ? '' : '\n' + indent) : text + '\n',
    })
  }
  let cursor = 0,
    hardened = ''
  for (const edit of changes.sort((a, b) => a.start - b.start || a.end - b.end)) {
    if (edit.start < cursor) continue // An entire conditional branch was replaced.
    hardened += source.slice(cursor, edit.start) + edit.text
    cursor = edit.end
  }
  findings.sort((a, b) => severities.indexOf(a.severity) - severities.indexOf(b.severity) || a.line - b.line)
  return { file, findings, hardened: hardened + source.slice(cursor) }
}
