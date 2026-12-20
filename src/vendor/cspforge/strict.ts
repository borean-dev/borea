import { InputError, type StrictCspOptions, type StrictCspResult, type StrictFromScriptsOptions } from './types.ts';

const BASE64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

export function bytesToBase64(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const b0 = bytes[i];
    const b1 = i + 1 < bytes.length ? bytes[i + 1] : 0;
    const b2 = i + 2 < bytes.length ? bytes[i + 2] : 0;
    const triplet = (b0 << 16) | (b1 << 8) | b2;
    out += BASE64_ALPHABET[(triplet >> 18) & 63];
    out += BASE64_ALPHABET[(triplet >> 12) & 63];
    out += i + 1 < bytes.length ? BASE64_ALPHABET[(triplet >> 6) & 63] : '=';
    out += i + 2 < bytes.length ? BASE64_ALPHABET[triplet & 63] : '=';
  }
  return out;
}

export function generateNonce(nonceBytes = 16): string {
  const size = Math.max(8, Math.min(64, Math.trunc(nonceBytes)));
  const webCrypto = globalThis.crypto;
  if (!webCrypto || typeof webCrypto.getRandomValues !== 'function') {
    throw new Error('Web Crypto getRandomValues is unavailable');
  }
  const bytes = new Uint8Array(size);
  webCrypto.getRandomValues(bytes);
  return bytesToBase64(bytes);
}

export type HashAlgorithm = 'sha256' | 'sha384';

export function normalizeAlgorithm(value: unknown): HashAlgorithm {
  const raw = typeof value === 'string' ? value.trim().toLowerCase().replace(/^sha-?/, 'sha') : 'sha256';
  if (raw === 'sha256' || raw === 'sha-256') return 'sha256';
  if (raw === 'sha384' || raw === 'sha-384') return 'sha384';
  throw new InputError('Hash algorithm must be sha256 or sha384');
}

export async function hashInlineScript(source: string, algorithm: HashAlgorithm | string = 'sha256'): Promise<string> {
  const algo = normalizeAlgorithm(algorithm);
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) throw new Error('Web Crypto subtle.digest is unavailable');
  const data = new TextEncoder().encode(String(source));
  const digest = await subtle.digest(algo === 'sha384' ? 'SHA-384' : 'SHA-256', data);
  return `${algo}-${bytesToBase64(new Uint8Array(digest))}`;
}

export const hashInlineScriptValue = hashInlineScript;
export const computeInlineHash = hashInlineScript;
export const hashScript = hashInlineScript;
export const calculateHash = hashInlineScript;

export function sha256(source: string): Promise<string> {
  return hashInlineScript(source, 'sha256');
}

export function sha384(source: string): Promise<string> {
  return hashInlineScript(source, 'sha384');
}

export async function hashInlineScriptToken(source: string, algorithm: HashAlgorithm | string = 'sha256'): Promise<string> {
  return `'${await hashInlineScript(source, algorithm)}'`;
}

export function normalizeCspHash(value: string, algorithm: HashAlgorithm = 'sha256'): string {
  let inner = String(value ?? '').trim();
  if (inner.length >= 2) {
    const first = inner[0];
    const last = inner[inner.length - 1];
    if ((first === "'" || first === '"') && first === last) inner = inner.slice(1, -1);
  }
  if (/^sha(?:256|384|512)-[A-Za-z0-9+/_=-]+$/i.test(inner)) {
    return `'${inner}'`;
  }
  if (/^[A-Za-z0-9+/_=-]+$/.test(inner) && inner.length > 0) {
    return `'${algorithm}-${inner}'`;
  }
  throw new InputError('Invalid CSP hash');
}

function normalizeNonce(raw: string | undefined, bytes: number): string {
  if (raw === undefined) return generateNonce(bytes);
  let value = raw.trim();
  if (value.length >= 2) {
    const first = value[0];
    const last = value[value.length - 1];
    if ((first === "'" || first === '"') && first === last) value = value.slice(1, -1);
  }
  if (value.toLowerCase().startsWith('nonce-')) value = value.slice(6);
  if (!/^[A-Za-z0-9+/_=-]{8,256}$/.test(value)) {
    throw new InputError('Nonce must be 8-256 base64/base64url characters');
  }
  return value;
}

function dedupe(values: string[]): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const value of values) {
    if (!value || seen.has(value)) continue;
    seen.add(value);
    out.push(value);
  }
  return out;
}

export function recommendedSecurityHeaders(csp: string): Record<string, string> {
  return {
    'Content-Security-Policy': csp,
    'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'strict-origin-when-cross-origin',
    'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
    'Cross-Origin-Opener-Policy': 'same-origin',
    'Cross-Origin-Embedder-Policy': 'require-corp',
  };
}

export function headersToBlock(headers: Record<string, string>): string {
  return Object.entries(headers)
    .map(([name, value]) => `${name}: ${value}`)
    .join('\n');
}

export function buildStrictCsp(options: StrictCspOptions = {}): StrictCspResult {
  const nonce = normalizeNonce(options.nonce, options.nonceBytes ?? 16);
  const scriptHashes = dedupe((options.scriptHashes ?? []).map((hash) => normalizeCspHash(hash, 'sha256')));
  const styleHashes = dedupe((options.styleHashes ?? []).map((hash) => normalizeCspHash(hash, 'sha256')));

  const directives: { name: string; values: string[] }[] = [];
  directives.push({ name: 'default-src', values: ["'none'"] });

  const scriptValues = [`'nonce-${nonce}'`, "'strict-dynamic'", ...scriptHashes];
  directives.push({ name: 'script-src', values: dedupe(scriptValues) });

  const styleValues = [
    ...(options.styleSrc ?? ["'self'"]),
    `'nonce-${nonce}'`,
    ...styleHashes,
    ...(options.allowUnsafeInlineStyles ? ["'unsafe-inline'"] : []),
  ];
  directives.push({ name: 'style-src', values: dedupe(styleValues) });

  directives.push({ name: 'img-src', values: dedupe(options.imgSrc ?? ["'self'", 'data:']) });
  directives.push({ name: 'font-src', values: dedupe(options.fontSrc ?? ["'self'"]) });
  directives.push({ name: 'connect-src', values: dedupe(options.connectSrc ?? ["'self'"]) });
  if (options.mediaSrc && options.mediaSrc.length > 0) {
    directives.push({ name: 'media-src', values: dedupe(options.mediaSrc) });
  }
  if (options.frameSrc && options.frameSrc.length > 0) {
    directives.push({ name: 'frame-src', values: dedupe(options.frameSrc) });
  }
  directives.push({ name: 'object-src', values: dedupe(options.objectSrc ?? ["'none'"]) });
  directives.push({ name: 'base-uri', values: dedupe(options.baseUri ?? ["'none'"]) });
  directives.push({ name: 'frame-ancestors', values: dedupe(options.frameAncestors ?? ["'none'"]) });
  directives.push({ name: 'form-action', values: dedupe(options.formAction ?? ["'self'"]) });

  if (options.includeTrustedTypes) {
    directives.push({ name: 'require-trusted-types-for', values: ["'script'"] });
    directives.push({ name: 'trusted-types', values: ['default'] });
  }
  if (options.reportUri) {
    directives.push({ name: 'report-uri', values: [options.reportUri.trim()] });
  }
  if (options.reportTo) {
    directives.push({ name: 'report-to', values: [options.reportTo.trim()] });
  }
  if (options.upgradeInsecureRequests !== false) {
    directives.push({ name: 'upgrade-insecure-requests', values: [] });
  }

  const policy = directives
    .map((directive) => (directive.values.length ? `${directive.name} ${directive.values.join(' ')}` : directive.name))
    .join('; ');
  const headers = recommendedSecurityHeaders(policy);
  const notes = [
    'Generate a fresh 128-bit random nonce for every HTTP response; never reuse a nonce across responses.',
    "With 'strict-dynamic', CSP Level 3 browsers trust scripts loaded by already-trusted scripts and ignore host/scheme allowlists in script-src.",
    'Use SHA-256 or SHA-384 hashes only for static inline bootstrap snippets that cannot receive a per-response nonce.',
    'Roll out with Content-Security-Policy-Report-Only first and monitor reports before enforcing.',
  ];
  if (options.allowUnsafeInlineStyles) {
    notes.push("Style 'unsafe-inline' was explicitly enabled; prefer style nonces or hashes for a stricter policy.");
  }

  return {
    nonce,
    policy,
    headerValue: policy,
    directives,
    hashes: {
      scripts: scriptHashes,
      styles: styleHashes,
    },
    headers,
    headerBlock: headersToBlock(headers),
    notes,
  };
}

export async function buildStrictCspFromScripts(options: StrictFromScriptsOptions = {}): Promise<StrictCspResult> {
  const algorithm = normalizeAlgorithm(options.algorithm);
  const scripts = options.scripts ?? [];
  const styles = options.styles ?? [];
  if (scripts.length > 500 || styles.length > 500) {
    throw new InputError('At most 500 inline scripts and 500 inline styles can be hashed at once');
  }
  for (const item of [...scripts, ...styles]) {
    if (typeof item !== 'string') throw new InputError('Inline sources must be strings');
    if (item.length > 256 * 1024) throw new InputError('Inline source is too large to hash');
  }
  const computedScripts = await Promise.all(scripts.map((script) => hashInlineScript(script, algorithm)));
  const computedStyles = await Promise.all(styles.map((style) => hashInlineScript(style, algorithm)));
  return buildStrictCsp({
    ...options,
    scriptHashes: [...(options.scriptHashes ?? []), ...computedScripts],
    styleHashes: [...(options.styleHashes ?? []), ...computedStyles],
  });
}

export const buildStrictPolicy = buildStrictCsp;
export const generateStrictCsp = buildStrictCsp;

export function buildStrictCspString(options: StrictCspOptions = {}): string {
  return buildStrictCsp(options).policy;
}
