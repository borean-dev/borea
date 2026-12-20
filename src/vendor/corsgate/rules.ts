export const demo = `HTTP/1.1 200 OK
Access-Control-Allow-Origin: *
Access-Control-Allow-Credentials: true
Access-Control-Allow-Methods: GET, PUT, DELETE
Access-Control-Expose-Headers: Authorization

---
// Express origin callback
cors({
  origin: (origin, cb) => cb(null,
    origin.startsWith("https://app.example.com")),
  credentials: true
})
---
Access-Control-Allow-Origin: null
Access-Control-Allow-Credentials: true
---
add_header Access-Control-Allow-Origin $http_origin;
add_header Access-Control-Allow-Credentials true;`

export const levels = ['low', 'medium', 'high', 'critical'] as const
export type Severity = typeof levels[number]
export type Rule = { id: string; slug: string; title: string; severity: Severity; reason: string; fix: string; sample: string; probe: string }
const any = 'Access-Control-Allow-Origin: *\n'
const credentials = 'Access-Control-Allow-Credentials: true'
const evil = 'https://evil.test'
const definitions: [string, string, Severity, string, string, string, string][] = [
  ['credentialed-wildcard', 'Wildcard with credentials', 'critical', 'Browsers block credentialed reads with a literal wildcard. Switching to unchecked reflection would expose data.', 'Use exact HTTPS origins or remove credentials for a public resource.', any + credentials, evil],
  ['origin-reflection', 'Unchecked origin reflection', 'critical', 'Echoing the request Origin lets an arbitrary site pass the origin check. Credentialed responses are particularly sensitive.', 'Compare the entire serialized origin to an allowlist before returning it.', 'add_header Access-Control-Allow-Origin $http_origin;\nadd_header Access-Control-Allow-Credentials true;', evil],
  ['null-origin', 'Credentialed null origin', 'critical', 'Unrelated opaque origins, including sandboxed documents, can serialize to null.', 'Reject the literal null origin. Give trusted clients a dedicated HTTPS origin.', 'Access-Control-Allow-Origin: null\n' + credentials, 'null'],
  ['origin-regex', 'Unsafe origin expression', 'high', 'Missing anchors, alternatives or wildcard dots can admit hosts outside the intended boundary.', 'Prefer exact matches. Otherwise anchor both ends, group alternatives and escape literal dots.', String.raw`cors({ origin: /https:\/\/app.example.com/, credentials: true })`, 'https://app.example.com.evil.test'],
  ['partial-origin', 'Partial origin comparison', 'high', 'Checking a string prefix or suffix does not establish scheme, host and port equality.', 'Replace startsWith or endsWith with exact Set membership.', 'cors({ origin: (origin, cb) => cb(null, origin.startsWith("https://app.example.com")), credentials: true })', 'https://app.example.com.evil.test'],
  ['insecure-http', 'HTTP origin with credentials', 'high', 'A network attacker can alter an HTTP client and inherit its access.', 'Allow HTTPS only. Keep local development origins out of production.', '{"origin":"http://trusted.com","credentials":true}', 'http://trusted.com'],
  ['subdomain-trust', 'Credentialed subdomain trust', 'high', 'An abandoned DNS record or delegated tenant can inherit API access. This is not evidence of a takeover.', 'Inventory DNS ownership and list only the exact hosts that need credentials.', '{"origin":"https://*.example.com","credentials":true}', 'https://sub.example.com'],
  ['vary-origin', 'Missing Vary: Origin', 'high', 'A shared cache may reuse a response selected for a different Origin, causing incorrect access decisions or blocked clients.', 'Merge Origin into Vary on allowed and denied variants. Check the final proxy response.', 'Access-Control-Allow-Origin: $http_origin', evil],
  ['wildcard-methods', 'Broad preflight methods', 'medium', 'A wildcard policy advertises write methods to untrusted callers. CORS is not authorization.', 'List the methods needed on this route and authorize writes independently.', any + 'Access-Control-Allow-Methods: GET, PUT, PATCH, DELETE', evil],
  ['wildcard-headers', 'Wildcard request headers', 'medium', 'A wildcard expands noncredentialed preflight permission. Authorization still requires explicit permission.', 'Name only required request headers, for example Content-Type.', any + 'Access-Control-Allow-Headers: *', evil],
  ['exposed-headers', 'Sensitive headers exposed', 'high', 'Readable token headers can disclose secrets. Set-Cookie is forbidden to browser scripts even when listed.', 'Expose only non-sensitive response metadata. Remove authentication material.', any + 'Access-Control-Expose-Headers: Authorization, X-Api-Key', evil],
  ['preflight-cache', 'Excessive preflight lifetime', 'low', 'Values above 86400 seconds delay policy changes where supported. Browsers may apply lower caps.', 'Use a short lifetime such as 600 seconds and enforce authorization on each request.', any + 'Access-Control-Max-Age: 172800', evil],
  ['private-network', 'Private network policy gap', 'high', 'An internal target needs explicit origin and network controls. An absent opt-in normally blocks a private-network preflight; it is not a grant.', 'Deny public origins. Only opt in to private network requests after validating origin and access.', '{"target":"http://192.168.1.5","origin":"*"}', evil],
  ['duplicate-origin', 'Conflicting allow-origin values', 'medium', 'Browsers reject multiple allow-origin values. Middleware and proxies may both be setting the header.', 'Choose one layer to emit a single validated origin per response.', any + 'Access-Control-Allow-Origin: https://app.example.com', evil]
]
export const rules: Rule[] = definitions.map(([name, title, severity, reason, fix, sample, probe], i) => {
  const id = `CG${String(i + 1).padStart(3, '0')}`
  return { id, slug: `${id.toLowerCase()}-${name}`, title, severity, reason, fix, sample, probe }
})
