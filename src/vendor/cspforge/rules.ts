import type { RuleMetadata, Severity } from './types.ts';

export const DEMO_CSP =
  "default-src *; script-src 'self' 'unsafe-inline' 'unsafe-eval' https://cdn.jsdelivr.net https://*.googleapis.com data:; style-src 'unsafe-inline';";

export const DEMO_HEADER_BLOCK = `Content-Security-Policy: ${DEMO_CSP}`;

export const STRICT_HEADER_EXAMPLE = `Content-Security-Policy: default-src 'none'; script-src 'nonce-Rk9SR0VfRklYRURfTk9OQ0VfMTIzNDU2Nzg' 'strict-dynamic'; style-src 'self' 'nonce-Rk9SR0VfRklYRURfTk9OQ0VfMTIzNDU2Nzg'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; upgrade-insecure-requests
Strict-Transport-Security: max-age=31536000; includeSubDomains
X-Content-Type-Options: nosniff
X-Frame-Options: DENY
Referrer-Policy: strict-origin-when-cross-origin
Permissions-Policy: camera=(), microphone=(), geolocation=()
Cross-Origin-Opener-Policy: same-origin
Cross-Origin-Embedder-Policy: require-corp`;

export const RULES: RuleMetadata[] = [
  {
    id: 'CS001',
    code: 'CS001',
    slug: 'cs001-unsafe-inline-script-src',
    title: "'unsafe-inline' in script-src",
    severity: 'high',
    category: 'script-execution',
    summary:
      "Allowing 'unsafe-inline' in script-src lets any injected inline <script> block, event handler, or javascript: URL execute, which defeats the primary XSS protection of CSP.",
    remediation:
      "Remove 'unsafe-inline' from the indicated directive. Use addEventListener for handlers and per-response nonces or hashes for inline scripts.",
    cwe: 'CWE-79',
    reference: 'https://www.w3.org/TR/CSP3/#unsafe-inline-grammar',
  },
  {
    id: 'CS002',
    code: 'CS002',
    slug: 'cs002-unsafe-eval-script-src',
    title: "'unsafe-eval' in script-src",
    severity: 'high',
    category: 'script-execution',
    summary:
      "Allowing 'unsafe-eval' permits eval(), new Function(), and string-to-code sinks. An HTML injection or DOM-XSS bug can turn a string into executable script.",
    remediation:
      "Remove 'unsafe-eval' from script-src or its default-src fallback and refactor runtime code generation.",
    cwe: 'CWE-95',
    reference: 'https://www.w3.org/TR/CSP3/#unsafe-eval-grammar',
  },
  {
    id: 'CS003',
    code: 'CS003',
    slug: 'cs003-wildcard-script-src',
    title: 'Wildcard or broad scheme source in script-src/default-src',
    severity: 'high',
    category: 'source-list',
    summary:
      "A wildcard (*) or an https:/http: scheme source in script-src (or default-src fallback) allows scripts from virtually any host, including attacker-controlled origins and open redirects.",
    remediation:
      "Replace wildcard and scheme-wide sources with a short self-hosted script-src, a nonce plus 'strict-dynamic', and hashes for inline bootstrap code.",
    cwe: 'CWE-79',
    reference: 'https://www.w3.org/TR/CSP3/#match-url-to-source-expression',
  },
  {
    id: 'CS004',
    code: 'CS004',
    slug: 'cs004-data-uri-script-object',
    title: 'data: URI allowed in script-src or object-src',
    severity: 'high',
    category: 'source-list',
    summary:
      "data: URIs let an attacker embed a complete script or plugin document inside a URL. Allowing data: in script-src or object-src turns an injection point into script execution.",
    remediation:
      "Remove data: from script-src and object-src. Keep object-src 'none'; data: is only reasonable for img-src or font-src where parsers do not execute HTML/JS.",
    cwe: 'CWE-79',
    reference: 'https://www.w3.org/TR/CSP3/#source-list-guid-matching',
  },
  {
    id: 'CS005',
    code: 'CS005',
    slug: 'cs005-jsonp-cdn-bypass',
    title: 'Known JSONP / AngularJS / CDN bypass host in script-src',
    severity: 'high',
    category: 'bypass-gadget',
    summary:
      "Allowlisted CDN and Google API hosts serve AngularJS bundles and JSONP endpoints. If an attacker can inject HTML or control a callback parameter, those hosts become a script gadget that bypasses the allowlist.",
    remediation:
      "Remove broad CDN and *.googleapis.com origins from script-src. Self-host pinned, integrity-checked scripts and adopt nonce + 'strict-dynamic' so host allowlists are ignored by modern browsers.",
    cwe: 'CWE-79',
    reference: 'https://www.w3.org/TR/CSP3/#strict-dynamic-usage',
  },
  {
    id: 'CS006',
    code: 'CS006',
    slug: 'cs006-missing-object-src-none',
    title: "Missing object-src 'none'",
    severity: 'medium',
    category: 'legacy-plugins',
    summary:
      "Without an explicit object-src 'none', browsers may load plugins or legacy embedded documents from allowed default sources, expanding the attack surface for script execution.",
    remediation: "Add object-src 'none' to every enforceable policy.",
    cwe: 'CWE-79',
    reference: 'https://www.w3.org/TR/CSP3/#directive-object-src',
  },
  {
    id: 'CS007',
    code: 'CS007',
    slug: 'cs007-missing-base-uri',
    title: "Missing base-uri 'none' or 'self'",
    severity: 'medium',
    category: 'resource-injection',
    summary:
      "An injected <base href> tag can redirect relative script and form URLs to an attacker origin. base-uri does not fall back to default-src, so it must be set explicitly.",
    remediation: "Add base-uri 'none' (recommended) or base-uri 'self'.",
    cwe: 'CWE-79',
    reference: 'https://www.w3.org/TR/CSP3/#directive-base-uri',
  },
  {
    id: 'CS008',
    code: 'CS008',
    slug: 'cs008-missing-frame-ancestors',
    title: 'Missing frame-ancestors (clickjacking)',
    severity: 'medium',
    category: 'framing',
    summary:
      "Without frame-ancestors, the page can be embedded by other origins for clickjacking, UI redress, or pixel-perfect overlay attacks. frame-ancestors does not fall back to default-src.",
    remediation: "Add frame-ancestors 'none' (or a precise allowlist) and X-Frame-Options: DENY for legacy browsers.",
    cwe: 'CWE-1021',
    reference: 'https://www.w3.org/TR/CSP3/#directive-frame-ancestors',
  },
  {
    id: 'CS009',
    code: 'CS009',
    slug: 'cs009-missing-default-src',
    title: 'Missing default-src directive',
    severity: 'medium',
    category: 'policy-structure',
    summary:
      "Without default-src, any fetch directive that is not explicitly listed has no restriction. New or forgotten directives silently fail open.",
    remediation: "Start the policy with default-src 'none' and explicitly allow only the resources each page needs.",
    cwe: 'CWE-693',
    reference: 'https://www.w3.org/TR/CSP3/#directive-default-src',
  },
  {
    id: 'CS010',
    code: 'CS010',
    slug: 'cs010-duplicate-directive',
    title: 'Duplicate CSP directive (browser ignores second)',
    severity: 'medium',
    category: 'policy-parsing',
    summary:
      "CSP directive names are case-insensitive and the first occurrence wins. A later duplicate is ignored by browsers, so a policy that appears to tighten a directive can silently remain permissive.",
    remediation:
      "Emit each directive exactly once per policy. Merge values into a single directive and add automated checks for duplicate names before deployment.",
    cwe: 'CWE-693',
    reference: 'https://www.w3.org/TR/CSP3/#parse-serialized-policy',
  },
  {
    id: 'CS011',
    code: 'CS011',
    slug: 'cs011-http-mixed-content',
    title: 'Insecure http:// source (mixed content)',
    severity: 'medium',
    category: 'transport',
    summary:
      "An http:// source expression permits mixed-content fetches that can be tampered with on the network, undermining HTTPS and potentially injecting scripts or styles.",
    remediation:
      "Use https:// origins exclusively and add upgrade-insecure-requests while monitoring report-only violations during migration.",
    cwe: 'CWE-319',
    reference: 'https://www.w3.org/TR/CSP3/#directive-upgrade-insecure-requests',
  },
  {
    id: 'CS012',
    code: 'CS012',
    slug: 'cs012-missing-upgrade-insecure-requests',
    title: 'Missing upgrade-insecure-requests',
    severity: 'low',
    category: 'transport',
    summary:
      "Without upgrade-insecure-requests, legacy http:// subresource URLs are not automatically upgraded to HTTPS before the browser blocks or loads them.",
    remediation: "Add upgrade-insecure-requests to the policy and serve the page only over HTTPS.",
    cwe: 'CWE-319',
    reference: 'https://www.w3.org/TR/CSP3/#directive-upgrade-insecure-requests',
  },
  {
    id: 'CS013',
    code: 'CS013',
    slug: 'cs013-weak-hsts',
    title: 'Missing or weak Strict-Transport-Security',
    severity: 'medium',
    category: 'http-headers',
    summary:
      "Strict-Transport-Security is missing or has max-age below 31536000 seconds (one year). Short or absent HSTS leaves users exposed to SSL-stripping and downgrade attacks.",
    remediation:
      "Send Strict-Transport-Security: max-age=31536000; includeSubDomains on HTTPS responses. Add preload only after verifying every subdomain is HTTPS-ready.",
    cwe: 'CWE-319',
    reference: 'https://datatracker.ietf.org/doc/html/rfc6797',
  },
  {
    id: 'CS014',
    code: 'CS014',
    slug: 'cs014-missing-nosniff',
    title: 'Missing X-Content-Type-Options: nosniff',
    severity: 'low',
    category: 'http-headers',
    summary:
      "Without X-Content-Type-Options: nosniff, browsers may MIME-sniff responses and execute or reinterpret content as a script or stylesheet even when the declared type is benign.",
    remediation: "Send X-Content-Type-Options: nosniff on every response.",
    cwe: 'CWE-436',
    reference: 'https://fetch.spec.whatwg.org/#x-content-type-options-header',
  },
  {
    id: 'CS015',
    code: 'CS015',
    slug: 'cs015-nonce-without-strict-dynamic',
    title: "script-src nonce without 'strict-dynamic' or broken by 'unsafe-inline'",
    severity: 'high',
    category: 'nonce-hardening',
    summary:
      "A nonce only delivers strict CSP when paired with 'strict-dynamic' and without 'unsafe-inline'. Otherwise host allowlists still load injected scripts, or older browsers ignore the nonce and allow all inline script.",
    remediation:
      "Use script-src 'nonce-<random-per-response>' 'strict-dynamic'; remove 'unsafe-inline' and host allowlists. Add hashes only for static bootstrap snippets that cannot carry a nonce.",
    cwe: 'CWE-79',
    reference: 'https://www.w3.org/TR/CSP3/#strict-dynamic-usage',
  },
  {
    id: 'CS016',
    code: 'CS016',
    slug: 'cs016-missing-enforcing-csp',
    title: 'Missing enforcing Content-Security-Policy',
    severity: 'high',
    category: 'http-headers',
    summary: 'Without an enforcing CSP, browsers do not block scripts that violate a Report-Only policy.',
    remediation: "Send a Content-Security-Policy header. Start with default-src 'none' and explicitly allow required resources.",
    cwe: 'CWE-693',
    reference: 'https://www.w3.org/TR/CSP3/#csp-header',
  },
];

export const RULE_RANGE = `${RULES[0].id}–${RULES[RULES.length - 1].id}`;
export const RULE_METADATA = RULES;

export const RULE_BY_ID: Record<string, RuleMetadata> = Object.fromEntries(
  RULES.map((rule) => [rule.id, rule]),
);

export const RULE_BY_SLUG: Record<string, RuleMetadata> = Object.fromEntries(
  RULES.map((rule) => [rule.slug, rule]),
);

export function getRule(idOrSlug: string): RuleMetadata | undefined {
  const upper = idOrSlug.toUpperCase();
  return RULE_BY_ID[upper] ?? RULE_BY_SLUG[idOrSlug.toLowerCase()];
}

export const SEVERITY_RANK: Record<Severity | 'none', number> = {
  none: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

export interface BypassHost {
  host: string;
  label: string;
  gadget: string;
}

export const BYPASS_HOSTS: BypassHost[] = [
  {
    host: 'cdn.jsdelivr.net',
    label: 'jsDelivr CDN',
    gadget:
      "cdn.jsdelivr.net serves arbitrary npm packages including AngularJS (https://cdn.jsdelivr.net/npm/angular/angular.min.js) and JSONP/UMD script gadget bundles. An HTML injection can bootstrap AngularJS and execute an expression through ng-app, or call a JSONP callback gadget.",
  },
  {
    host: 'unpkg.com',
    label: 'unpkg npm CDN',
    gadget:
      "unpkg.com mirrors arbitrary npm packages, including AngularJS and libraries with JSONP callback parameters. This is a script gadget: an attacker can load a package from the allowlisted CDN and turn HTML injection into script execution.",
  },
  {
    host: 'cdnjs.cloudflare.com',
    label: 'cdnjs Cloudflare',
    gadget:
      "cdnjs.cloudflare.com hosts AngularJS releases and JSONP-enabled libraries. Allowing the whole host provides a library script gadget path from markup injection to JavaScript execution.",
  },
  {
    host: '*.googleapis.com',
    label: 'Google APIs / ajax.googleapis.com',
    gadget:
      "*.googleapis.com includes ajax.googleapis.com (AngularJS) and Google API JSONP endpoints that accept callback parameters. This is a script gadget: AngularJS loaded from ajax.googleapis.com combined with ng-app expression injection, or a JSONP callback endpoint, executes attacker script.",
  },
  {
    host: 'raw.githubusercontent.com',
    label: 'GitHub raw content',
    gadget:
      "raw.githubusercontent.com can serve attacker-controlled repository files as JavaScript with a permissive content type. Any user or repo content reachable there becomes a same-allowlist script gadget source.",
  },
];

export function ruleHref(rule: Pick<RuleMetadata, 'slug'>): string {
  return `/rules/${rule.slug}`;
}
