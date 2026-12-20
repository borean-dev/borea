import type { RuleMetadata } from './types.ts';
import { inspectUrl, getAttr, type HtmlTag, type UrlInfo } from './parser.ts';

export const SEVERITY_RANK: Record<string, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
};

export const RULES: RuleMetadata[] = [
  {
    id: 'SR001',
    slug: 'sr001-external-script-missing-integrity',
    title: 'External script missing integrity attribute',
    severity: 'critical',
    category: 'Subresource Integrity',
    summary:
      'An external <script src="https://..."> has no integrity attribute, so the CDN or network can serve modified JavaScript into your checkout or app (PCI DSS 4.0 Req 6.4.3).',
    remediation:
      'Compute a SHA-384 or SHA-512 digest of the exact script bytes, add integrity="sha384-..." and crossorigin="anonymous", and pin the CDN version.',
    cwe: 'CWE-345',
    pci: 'PCI DSS 4.0 Req 6.4.3, Req 11.6.1',
    reference: 'https://developer.mozilla.org/en-US/docs/Web/Security/Subresource_Integrity',
  },
  {
    id: 'SR002',
    slug: 'sr002-stylesheet-missing-integrity',
    title: 'External stylesheet missing integrity attribute',
    severity: 'high',
    category: 'Subresource Integrity',
    summary:
      'An external <link rel="stylesheet"> has no integrity attribute. A compromised stylesheet can exfiltrate form inputs with CSS attribute selectors or disguise payment UI.',
    remediation:
      'Add a valid sha384-/sha512- integrity hash generated from the exact CSS bytes plus crossorigin="anonymous", or self-host the stylesheet.',
    cwe: 'CWE-345',
    pci: 'PCI DSS 4.0 Req 6.4.3, Req 11.6.1',
    reference: 'https://developer.mozilla.org/en-US/docs/Web/Security/Subresource_Integrity',
  },
  {
    id: 'SR003',
    slug: 'sr003-integrity-missing-crossorigin',
    title: 'Integrity attribute without crossorigin="anonymous"',
    severity: 'high',
    category: 'Subresource Integrity',
    summary:
      'An external script or stylesheet declares integrity but is missing crossorigin="anonymous". Cross-origin SRI verification requires a CORS request; without it the browser blocks the resource or skips verification.',
    remediation:
      'Add crossorigin="anonymous" to every cross-origin tag that carries an integrity attribute and confirm the CDN serves Access-Control-Allow-Origin.',
    cwe: 'CWE-346',
    pci: 'PCI DSS 4.0 Req 6.4.3',
    reference: 'https://developer.mozilla.org/en-US/docs/Web/HTML/Attributes/crossorigin',
  },
  {
    id: 'SR004',
    slug: 'sr004-unpinned-cdn-version',
    title: 'Unpinned CDN version or mutable branch URL',
    severity: 'high',
    category: 'Supply Chain',
    summary:
      'A third-party script or stylesheet points at a mutable CDN reference such as @latest, a major-only tag, a /v1/ pointer, or a main branch. The bytes can change without any change to your HTML, breaking SRI and change control.',
    remediation:
      'Pin the exact immutable version (semver x.y.z or a commit SHA), keep the SRI hash updated when you upgrade, and prefer self-hosting for payment pages.',
    cwe: 'CWE-829',
    pci: 'PCI DSS 4.0 Req 6.4.3, Req 11.6.1',
    reference: 'https://owasp.org/www-project-software-component-verification-standard/',
  },
  {
    id: 'SR005',
    slug: 'sr005-insecure-http-external-resource',
    title: 'Insecure http:// external script, stylesheet, or form action',
    severity: 'critical',
    category: 'Transport Security',
    summary:
      'An active resource or form action uses plain http://, allowing a network attacker to inject scripts, alter styles, or steal credentials on a PCI DSS payment page.',
    remediation:
      'Serve every script, stylesheet, iframe, and form action over https:// only, enable HSTS, and add upgrade-insecure-requests inside your CSP.',
    cwe: 'CWE-319',
    pci: 'PCI DSS 4.0 Req 4.2.1, Req 6.4.3, Req 11.6.1',
    reference: 'https://developer.mozilla.org/en-US/docs/Web/Security/Mixed_content',
  },
  {
    id: 'SR006',
    slug: 'sr006-protocol-relative-url',
    title: 'Protocol-relative //cdn URL',
    severity: 'medium',
    category: 'Transport Security',
    summary:
      'A protocol-relative //host URL inherits the page scheme and can silently load over http:// when the page is served insecurely, and it obscures the real origin in code review.',
    remediation: 'Replace protocol-relative URLs with explicit https:// URLs and pin the exact asset version.',
    cwe: 'CWE-319',
    pci: 'PCI DSS 4.0 Req 4.2.1, Req 6.4.3',
    reference: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Basics_of_HTTP/Resource_URLs',
  },
  {
    id: 'SR007',
    slug: 'sr007-weak-or-malformed-integrity',
    title: 'Weak or malformed integrity hash',
    severity: 'high',
    category: 'Subresource Integrity',
    summary:
      'An integrity attribute is not a well-formed base64 sha384-/sha512- digest, uses deprecated MD5/SHA-1, or relies on sha256 on a payment page.',
    remediation:
      'Regenerate the attribute from the exact asset bytes with SHA-384 or SHA-512 (for example sha384-<base64>) and remove every malformed or legacy token.',
    cwe: 'CWE-328',
    pci: 'PCI DSS 4.0 Req 6.4.3, Req 11.6.1',
    reference: 'https://www.w3.org/TR/SRI/#the-integrity-attribute',
  },
  {
    id: 'SR008',
    slug: 'sr008-inline-script-missing-nonce',
    title: 'Inline script missing nonce or hash',
    severity: 'medium',
    category: 'Content Security Policy',
    summary:
      'An executable inline <script> has no nonce or integrity hash. Strict CSP responses cannot allow it safely without falling back to unsafe-inline, which defeats XSS protection.',
    remediation:
      'Add a fresh per-response nonce attribute to legitimate inline scripts, or move the code into an external file and authorize it with a CSP hash or nonce.',
    cwe: 'CWE-79',
    pci: 'PCI DSS 4.0 Req 6.4.3, Req 6.2.4',
    reference: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/script-src',
  },
  {
    id: 'SR009',
    slug: 'sr009-dangerous-dom-sink',
    title: 'Inline script uses document.write, eval, or innerHTML sink',
    severity: 'high',
    category: 'DOM XSS',
    summary:
      'Script code calls document.write, eval, or assigns innerHTML. These sinks turn URL parameters, storage, or third-party data into executable markup and weaken CSP supply-chain guarantees.',
    remediation:
      'Remove eval and document.write. Build DOM nodes and use textContent instead of innerHTML; move code to an external script that passes SRI.',
    cwe: 'CWE-95',
    pci: 'PCI DSS 4.0 Req 6.2.4, Req 6.4.3',
    reference: 'https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html',
  },
  {
    id: 'SR010',
    slug: 'sr010-iframe-sandbox-escape',
    title: 'Iframe sandbox combines allow-scripts and allow-same-origin',
    severity: 'high',
    category: 'Frame Isolation',
    summary:
      'A sandboxed iframe that grants both allow-scripts and allow-same-origin can remove its own sandbox attribute and escape into the parent origin (sandbox escape).',
    remediation:
      'Remove allow-same-origin from the sandbox token list, or serve the iframe from a separate origin without allow-scripts combined with same-origin access.',
    cwe: 'CWE-693',
    pci: 'PCI DSS 4.0 Req 6.4.3, Req 6.2.4',
    reference: 'https://developer.mozilla.org/en-US/docs/Web/HTML/Element/iframe#sandbox',
  },
  {
    id: 'SR011',
    slug: 'sr011-target-blank-missing-rel',
    title: 'External target="_blank" link missing rel="noopener noreferrer"',
    severity: 'medium',
    category: 'Browser Isolation',
    summary:
      'An external link opens a new tab without rel="noopener noreferrer". The opened page can navigate the original payment tab (reverse tabnabbing) and receives your referrer URL.',
    remediation: 'Add rel="noopener noreferrer" to every target="_blank" link that points at an external origin.',
    cwe: 'CWE-1022',
    pci: 'PCI DSS 4.0 Req 6.2.4',
    reference: 'https://web.dev/articles/rel-noopener',
  },
  {
    id: 'SR012',
    slug: 'sr012-csp-meta-missing-or-unsafe',
    title: 'Content-Security-Policy meta tag missing or unsafe',
    severity: 'high',
    category: 'Content Security Policy',
    summary:
      'The document has no Content-Security-Policy meta tag, or its policy allows unsafe-inline, unsafe-eval, wildcard *, http:, or data: scripts. CSP is required to constrain script execution alongside SRI.',
    remediation:
      'Ship a strict CSP header (preferred) and matching meta fallback: default-src \'self\'; script-src \'self\' \'nonce-...\'; object-src \'none\'; base-uri \'none\'; form-action \'self\'; upgrade-insecure-requests.',
    cwe: 'CWE-1021',
    pci: 'PCI DSS 4.0 Req 6.4.3, Req 11.6.1',
    reference: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP',
  },
  {
    id: 'SR013',
    slug: 'sr013-form-http-or-sensitive-autocomplete',
    title: 'Insecure form action or sensitive token input without autocomplete="off"',
    severity: 'high',
    category: 'Payment Form Security',
    summary:
      'A form posts over http:// or a sensitive card/token input is missing autocomplete="off", exposing payment credentials to interception or browser autofill leakage.',
    remediation:
      'Post forms to https:// only, set autocomplete="off" on sensitive token inputs (or use a PCI-compliant hosted fields iframe), and validate inputs server-side.',
    cwe: 'CWE-319',
    pci: 'PCI DSS 4.0 Req 4.2.1, Req 6.4.3, Req 3.5.1',
    reference: 'https://developer.mozilla.org/en-US/docs/Web/Security/Practical_implementation_guides/Mixed_content',
  },
  {
    id: 'SR014',
    slug: 'sr014-unapproved-third-party-script-host',
    title: 'Undeclared third-party script host outside PCI DSS 6.4.3 allowlist',
    severity: 'high',
    category: 'PCI DSS 6.4.3 Inventory',
    summary:
      'A script loads from an external host that is not in the approved PCI DSS 4.0 Req 6.4.3 script inventory allowlist. Uninventoried scripts are a common Magecart and checkout-skimmer vector.',
    remediation:
      'Inventory the host with owner, purpose, and review date, add it to the approved allowlist only after review, or self-host the script. Remove scripts you cannot justify.',
    cwe: 'CWE-829',
    pci: 'PCI DSS 4.0 Req 6.4.3, Req 11.6.1',
    reference: 'https://www.pcisecuritystandards.org/document_library/',
  },
];

export const RULE_BY_ID: Record<string, RuleMetadata> = Object.fromEntries(
  RULES.map((rule) => [rule.id, rule]),
);

export function hostAllowed(host: string, allowedHosts: string[]): boolean {
  const target = host.toLowerCase();
  for (const entry of allowedHosts) {
    const clean = entry.trim().toLowerCase();
    if (!clean) continue;
    if (clean.startsWith('*.')) {
      const suffix = clean.slice(1);
      if (target.endsWith(suffix) && target.length > suffix.length) return true;
    } else if (target === clean) {
      return true;
    }
  }
  return false;
}

const SEMVER = /^v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$/;
const COMMIT_SHA = /^[0-9a-f]{40}$/i;
const MUTABLE_REFS: Record<string, true> = {
  latest: true,
  next: true,
  beta: true,
  canary: true,
  main: true,
  master: true,
  head: true,
  dev: true,
  develop: true,
  nightly: true,
};

function versionPinned(version: string | undefined): string | null {
  if (!version) return 'has no version pin';
  const clean = version.replace(/^v(?=\d)/, '');
  if (MUTABLE_REFS[clean.toLowerCase()]) return `uses mutable tag @${version}`;
  if (/^\d+$/.test(clean)) return `pins only major version @${version}`;
  if (/^\d+\.\d+$/.test(clean)) return `pins only minor version @${version}`;
  if (SEMVER.test(version) || SEMVER.test(clean) || COMMIT_SHA.test(version)) return null;
  if (version.length >= 7 && /^[0-9a-f]{7,40}$/i.test(version)) return null;
  return `uses non-immutable ref @${version}`;
}

/** Returns a reason when an external URL is not immutably pinned, otherwise null. */
export function unpinnedReason(rawUrl: string, info: UrlInfo = inspectUrl(rawUrl)): string | null {
  const host = info.hostname;
  const path = info.path.split('?')[0];
  if (info.raw.includes('@latest')) return 'uses mutable @latest tag';

  const segments = path.split('/').filter(Boolean);

  if (host === 'cdn.jsdelivr.net' || host.endsWith('.jsdelivr.net')) {
    const npmIdx = segments.indexOf('npm');
    if (npmIdx >= 0) {
      const pkg = segments[npmIdx + 1] ?? '';
      const at = pkg.lastIndexOf('@');
      return versionPinned(at > 0 ? pkg.slice(at + 1) : undefined) ?? null;
    }
    const ghIdx = segments.indexOf('gh');
    if (ghIdx >= 0) {
      const repoPart = segments[ghIdx + 2] ?? '';
      const at = repoPart.indexOf('@');
      if (at < 0) return 'jsDelivr gh URL has no commit or tag ref';
      const ref = repoPart.slice(at + 1);
      if (COMMIT_SHA.test(ref) || SEMVER.test(ref)) return null;
      if (MUTABLE_REFS[ref.toLowerCase()]) return `uses mutable branch/tag ${ref}`;
      return `uses non-immutable gh ref ${ref}`;
    }
  }

  if (host === 'unpkg.com') {
    const pkg = segments[0] ?? '';
    const at = pkg.lastIndexOf('@');
    return versionPinned(at > 0 ? pkg.slice(at + 1) : undefined) ?? null;
  }

  if (host === 'cdnjs.cloudflare.com') {
    const libsIdx = segments.indexOf('libs');
    if (libsIdx >= 0) {
      const version = segments[libsIdx + 2];
      return versionPinned(version) ?? null;
    }
  }

  if (host === 'ajax.googleapis.com') {
    const libsIdx = segments.indexOf('libs');
    if (libsIdx >= 0) {
      const version = segments[libsIdx + 2];
      return versionPinned(version) ?? null;
    }
    return 'Google API URL is mutable';
  }

  if (host === 'fonts.googleapis.com' || host === 'fonts.gstatic.com') {
    return 'Google Fonts URL is mutable and should be self-hosted';
  }

  if (host === 'maps.googleapis.com' || host === 'www.gstatic.com' || host === 'ssl.gstatic.com') {
    return host === 'maps.googleapis.com' ? null : 'gstatic asset URL is mutable';
  }

  if (host === 'raw.githubusercontent.com' || host === 'github.com') {
    const parts =
      host === 'raw.githubusercontent.com'
        ? segments
        : segments[0] === 'raw' || segments.includes('raw')
          ? segments
          : [];
    const ref = host === 'raw.githubusercontent.com' ? parts[2] : parts[3];
    if (ref) {
      if (COMMIT_SHA.test(ref) || SEMVER.test(ref)) return null;
      return `uses mutable branch ${ref}`;
    }
    return 'GitHub URL has no immutable commit ref';
  }

  const versionSegment = segments.find((segment) => /^v\d+$/i.test(segment));
  if (versionSegment) return `uses floating ${versionSegment} path`;

  if (host === 'cdn.jsdelivr.net' || host === 'unpkg.com') return 'CDN URL has no immutable version';
  return null;
}

const SENSITIVE_INPUT = /(?:card|cc[-_]?(?:num|number|csc|cvv|exp)|cvv|cvc|credit|debit|password|passwd|pwd|otp|one[-_]?time|pin\b|ssn|secret|token|api[-_]?key|iban|routing|account[-_]?(?:num|number)|exp[-_]?(?:month|year))/i;

export function isSensitiveInput(tag: HtmlTag): boolean {
  if (tag.name !== 'input') return false;
  const field = `${getAttr(tag, 'name') ?? ''} ${getAttr(tag, 'id') ?? ''} ${getAttr(tag, 'autocomplete') ?? ''} ${getAttr(tag, 'placeholder') ?? ''}`;
  return SENSITIVE_INPUT.test(field);
}

export function detectPaymentPage(html: string): boolean {
  return /(?:checkout|payment|pay-now|credit[-_ ]?card|card[-_ ]?number|cc-number|billing|stripe|braintree|adyen|paypal)/i.test(
    html,
  );
}

export const DEMO_HTML = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Vulnerable Checkout: SRIHash Demo</title>
  <meta http-equiv="Content-Security-Policy" content="default-src *; script-src 'unsafe-inline' 'unsafe-eval' https: http: data:">
  <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap@latest/dist/css/bootstrap.min.css">
  <link rel="stylesheet" href="//fonts.googleapis.com/css?family=IBM+Plex+Sans">
  <link rel="stylesheet" href="http://cdn.example-payments.test/checkout.css">
</head>
<body>
  <h1>Checkout</h1>
  <div id="cart"></div>
  <script src="https://cdn.jsdelivr.net/npm/chart.js@latest/dist/chart.min.js"></script>
  <script src="https://checkout.payments-vendor.io/widget.js"></script>
  <script src="http://insecure-cdn.example.com/analytics.js"></script>
  <script src="https://cdn.jsdelivr.net/npm/lodash@4/lodash.min.js" integrity="sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="></script>
  <script src="https://unpkg.com/react@18.2.0/umd/react.production.min.js" integrity="sha384-not-valid"></script>
  <script src="//cdn.jsdelivr.net/npm/moment@2.30.1/moment.min.js"></script>
  <script>
    document.write('<div id="promo">Limited offer</div>');
  </script>
  <script>
    eval(location.hash.slice(1));
  </script>
  <script>
    document.getElementById('cart').innerHTML = localStorage.getItem('cart');
  </script>
  <iframe src="https://widget.example.com/frame" sandbox="allow-scripts allow-same-origin"></iframe>
  <a href="https://help.example.com/terms" target="_blank">Terms</a>
  <form action="http://pay.example.com/charge" method="post">
    <input name="card_number" autocomplete="off">
    <input name="cvv" autocomplete="cc-csc">
    <button type="submit">Pay now</button>
  </form>
</body>
</html>
`;

export const DEMO_ASSETS: Record<string, string> = {
  'https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css':
    '/* bootstrap 5.3.3 demo stylesheet */\n.btn{display:inline-block}\n',
  'https://cdn.jsdelivr.net/npm/chart.js@4.4.7/dist/chart.min.js':
    '/* chart.js 4.4.7 demo bundle */\nwindow.Chart=function Chart(){return {destroy(){}}};\n',
  'https://checkout.payments-vendor.io/widget.js':
    '/* payments vendor checkout widget v2.1.0 demo stub */\nwindow.PayWidget={mount(){}};\n',
  'https://insecure-cdn.example.com/analytics.js':
    '/* analytics demo stub served over https after patch */\nwindow.analytics={track(){}};\n',
  'https://cdn.jsdelivr.net/npm/lodash@4.17.21/lodash.min.js':
    '/* lodash 4.17.21 demo bundle */\nwindow._={chunk(){return []}};\n',
  'https://unpkg.com/react@18.2.0/umd/react.production.min.js':
    '/* react 18.2.0 production demo bundle */\nwindow.React={createElement(){}};\n',
  'https://cdn.jsdelivr.net/npm/moment@2.30.1/moment.min.js':
    '/* moment 2.30.1 demo bundle */\nwindow.moment=function(){return {format(){return ""}}};\n',
  'https://cdn.example-payments.test/checkout.css':
    '.checkout{padding:16px;max-width:720px;margin:0 auto}\n',
};

export const DEMO_REWRITES: Record<string, string> = {
  'https://cdn.jsdelivr.net/npm/bootstrap@latest/dist/css/bootstrap.min.css':
    'https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css',
  'https://cdn.jsdelivr.net/npm/chart.js@latest/dist/chart.min.js':
    'https://cdn.jsdelivr.net/npm/chart.js@4.4.7/dist/chart.min.js',
  'https://cdn.jsdelivr.net/npm/lodash@4/lodash.min.js':
    'https://cdn.jsdelivr.net/npm/lodash@4.17.21/lodash.min.js',
  'http://insecure-cdn.example.com/analytics.js':
    'https://insecure-cdn.example.com/analytics.js',
  'http://cdn.example-payments.test/checkout.css':
    'https://cdn.example-payments.test/checkout.css',
  '//fonts.googleapis.com/css?family=IBM+Plex+Sans': '/assets/fonts/plex.css',
  '//cdn.jsdelivr.net/npm/moment@2.30.1/moment.min.js':
    'https://cdn.jsdelivr.net/npm/moment@2.30.1/moment.min.js',
};

export const DEMO_ALLOWED_HOSTS = [
  'cdn.jsdelivr.net',
  'unpkg.com',
  'checkout.payments-vendor.io',
  'insecure-cdn.example.com',
  'cdn.example-payments.test',
];

export const STRICT_CSP_EXAMPLE = `default-src 'self'; script-src 'self' https://cdn.jsdelivr.net; style-src 'self' https://cdn.jsdelivr.net; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; upgrade-insecure-requests`;

export const CLEAN_HTML_EXAMPLE = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Hardened Checkout</title>
  <meta http-equiv="Content-Security-Policy" content="default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; upgrade-insecure-requests">
  <link rel="stylesheet" href="/assets/checkout.css">
</head>
<body>
  <h1>Hardened Checkout</h1>
  <div id="app"></div>
  <script src="/assets/checkout.js"></script>
  <a href="https://help.example.com/terms" target="_blank" rel="noopener noreferrer">Terms</a>
  <form action="/charge" method="post">
    <input name="cvv" autocomplete="off">
    <button type="submit">Pay</button>
  </form>
</body>
</html>
`;
