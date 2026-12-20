import {
  AuditInputError,
  decodeJwt,
  detectInput,
  hardenedVerifierConfig,
  isRecord,
  normalizeConfig,
  normalizeJwks,
  rsaModulusBits,
  type DecodedJwt,
} from './jwt.ts';

export type RuleId =
  | 'JL001'
  | 'JL002'
  | 'JL003'
  | 'JL004'
  | 'JL005'
  | 'JL006'
  | 'JL007'
  | 'JL008'
  | 'JL009'
  | 'JL010'
  | 'JL011'
  | 'JL012'
  | 'JL013'
  | 'JL014';

export type Severity = 'critical' | 'high' | 'medium' | 'low';

export interface RuleInfo {
  id: RuleId;
  slug: string;
  title: string;
  severity: Severity;
  summary: string;
  why: string;
  fix: string;
}

export const rules: Record<RuleId, RuleInfo> = {
  JL001: {
    id: 'JL001',
    slug: 'alg-none',
    title: 'alg: none accepted',
    severity: 'critical',
    summary: 'The token header declares alg "none" (case-insensitive), meaning the token is unsigned.',
    why: 'Attackers can rewrite any claim in an unsigned alg:none token and have verifiers that accept it trust the forged payload without a key.',
    fix: 'Reject alg:none outright and pin the verifier to an explicit allowlist of signed algorithms such as RS256 or ES256.',
  },
  JL002: {
    id: 'JL002',
    slug: 'jku-x5u-remote-key-url',
    title: 'Remote key URL header (jku/x5u)',
    severity: 'high',
    summary: 'The token header points the verifier at a remote key set via jku or x5u.',
    why: 'Letting the token choose its key URL enables SSRF against internal metadata endpoints and lets an attacker substitute their own signing key.',
    fix: 'Ignore jku and x5u headers and load trusted keys only from a static, server-side JWKS URL with an explicit allowlist.',
  },
  JL003: {
    id: 'JL003',
    slug: 'embedded-jwk-header',
    title: 'Embedded JWK in token header',
    severity: 'high',
    summary: 'The token embeds its own JWK in the header, a self-signed key injection vector.',
    why: 'Verifiers that trust header.jwk will validate a signature using the attacker-supplied key and accept forged tokens.',
    fix: 'Reject tokens containing header.jwk and resolve verification keys only from your trusted JWKS.',
  },
  JL004: {
    id: 'JL004',
    slug: 'kid-path-traversal',
    title: 'Dangerous kid value (traversal or SQL metacharacters)',
    severity: 'high',
    summary: 'The kid header contains path traversal sequences or SQL metacharacters such as ../, quotes or semicolons.',
    why: 'Unsanitized kid values are used in file lookups, queries and cache keys and can cause path traversal, key confusion or SQL injection.',
    fix: 'Treat kid as an opaque identifier: validate it against an allowlist, never use it as a path or raw SQL fragment.',
  },
  JL005: {
    id: 'JL005',
    slug: 'missing-exp-claim',
    title: 'Missing exp claim',
    severity: 'high',
    summary: 'The token payload has no numeric exp claim, so it never expires.',
    why: 'A stolen token without an expiration can be replayed indefinitely, turning one leak into permanent access.',
    fix: 'Always issue short-lived tokens with a numeric exp claim and enforce expiration with a small clock tolerance.',
  },
  JL006: {
    id: 'JL006',
    slug: 'excessive-token-lifetime',
    title: 'Excessive access token lifetime',
    severity: 'medium',
    summary: 'The token lifetime (exp - iat) exceeds 24 hours for an access token.',
    why: 'Long-lived bearer tokens widen the blast radius of theft and make revocation and rotation ineffective.',
    fix: 'Keep access tokens to 5–60 minutes and use refresh token rotation for longer sessions.',
  },
  JL007: {
    id: 'JL007',
    slug: 'missing-iss-aud',
    title: 'Missing iss or aud claim',
    severity: 'high',
    summary: 'The token payload is missing the iss or aud claim required for issuer and audience binding.',
    why: 'Without iss and aud checks, tokens minted for another service or issuer can be replayed against your API.',
    fix: 'Require both iss and aud, validate them against exact configured values and reject tokens that omit either.',
  },
  JL008: {
    id: 'JL008',
    slug: 'hmac-asymmetric-algorithm-confusion',
    title: 'HS256 + asymmetric JWKS algorithm confusion',
    severity: 'critical',
    summary: 'A symmetric HMAC algorithm (HS256) is accepted alongside asymmetric RSA/EC keys in the JWKS.',
    why: 'In RS256-to-HS256 confusion an attacker signs a token using the public RSA key as an HMAC secret; a verifier that selects HS256 by header alg accepts the forgery.',
    fix: 'Pin verification to a single asymmetric algorithm family (RS256/ES256) and never accept HS* when the JWKS contains RSA or EC keys.',
  },
  JL009: {
    id: 'JL009',
    slug: 'private-jwk-parameters',
    title: 'JWK leaks private key parameters',
    severity: 'critical',
    summary: 'A JWK published in the JWKS contains private key parameters such as d, p, q, dp, dq, qi or k.',
    why: 'Publishing private parameters on a public JWKS endpoint lets anyone mint valid tokens for any subject.',
    fix: 'Publish only public JWK members (kty, kid, use, alg, n, e, x, y, crv) and generate public JWKS from public keys only.',
  },
  JL010: {
    id: 'JL010',
    slug: 'weak-rsa-modulus',
    title: 'Weak RSA modulus (<2048 bits)',
    severity: 'high',
    summary: 'An RSA JWK uses a modulus smaller than 2048 bits.',
    why: '1024-bit RSA keys are below modern minimums and can be factored by well-funded attackers, enabling token forgery.',
    fix: 'Rotate to RSA keys of at least 2048 bits (prefer 3072) or switch to ES256/EdDSA.',
  },
  JL011: {
    id: 'JL011',
    slug: 'deprecated-jwk-algorithm',
    title: 'Deprecated SHA-1 or none JWK alg',
    severity: 'medium',
    summary: 'A JWK declares a deprecated algorithm such as SHA-1 or none.',
    why: 'SHA-1 signatures and unsigned JWKs are broken or meaningless and signal stale key material.',
    fix: 'Use SHA-256 based algorithms (RS256, PS256, ES256, EdDSA) and remove unsigned key entries.',
  },
  JL012: {
    id: 'JL012',
    slug: 'missing-jwk-use-kid',
    title: 'Missing use or kid in multi-key JWKS',
    severity: 'medium',
    summary: 'A key in a multi-key JWKS is missing the use or kid member.',
    why: 'Without use and kid, verifiers cannot reliably select signing keys or distinguish encryption keys from signature keys.',
    fix: 'Give every JWK a stable kid and an explicit "use": "sig" (or "enc") member.',
  },
  JL013: {
    id: 'JL013',
    slug: 'sensitive-payload-fields',
    title: 'Sensitive PII or secret in JWT payload',
    severity: 'high',
    summary: 'The payload contains sensitive fields such as password, ssn, secret or credit_card.',
    why: 'JWT payloads are only base64url-encoded and are readable by anyone holding the token, including browsers and logs.',
    fix: 'Store secrets and sensitive PII server-side and keep only an opaque subject identifier in the token.',
  },
  JL014: {
    id: 'JL014',
    slug: 'verifier-multiple-algorithms',
    title: 'Verifier accepts wildcard or multiple algorithms',
    severity: 'high',
    summary: 'The OIDC/JWT verifier config accepts a wildcard or multiple algorithms such as ["RS256","HS256"].',
    why: 'Allowing more than one algorithm family lets an attacker pick a weaker or symmetric algorithm to bypass verification.',
    fix: 'Configure a single expected algorithm family (for example ["RS256"]) and reject wildcard or mixed symmetric/asymmetric lists.',
  },
};

export const RULE_IDS: RuleId[] = [
  'JL001',
  'JL002',
  'JL003',
  'JL004',
  'JL005',
  'JL006',
  'JL007',
  'JL008',
  'JL009',
  'JL010',
  'JL011',
  'JL012',
  'JL013',
  'JL014',
];

export const ruleList: RuleInfo[] = RULE_IDS.map((id) => rules[id]);

export function rulePath(id: RuleId): string {
  return `/rules/${id.toLowerCase()}-${rules[id].slug}`;
}

export interface Finding {
  rule: RuleId;
  ruleId: RuleId;
  severity: Severity;
  title: string;
  message: string;
  target: 'token' | 'jwks' | 'config';
  file: string;
  line: number;
  location?: string;
}

export interface ReportSummary {
  total: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  rules: RuleId[];
}

export interface DecodedSummary {
  alg: string | null;
  typ: string | null;
  kidPresent: boolean;
  safeKid: boolean;
  remoteKeyHeaders: string[];
  embeddedJwk: boolean;
  claims: string[];
  hasExp: boolean;
  hasIat: boolean;
  hasIss: boolean;
  hasAud: boolean;
  exp: number | null;
  iat: number | null;
  lifetimeSeconds: number | null;
}

export interface JwksSummary {
  count: number;
  keyTypes: string[];
  algTypes: string[];
}

export interface Report {
  product: 'jwtlint';
  version: '1.0.0';
  filename: string;
  redacted: true;
  scanned: { token: boolean; jwks: boolean; config: boolean };
  findings: Finding[];
  byRule: Partial<Record<RuleId, number>>;
  summary: ReportSummary;
  decoded?: DecodedSummary;
  jwks?: JwksSummary;
  hardenedConfig: Record<string, unknown>;
  errors: string[];
}

export interface AuditOptions {
  filename?: string;
  token?: string;
  jwks?: unknown;
  config?: unknown;
}

const PRIVATE_PARAMS = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'k'] as const;
const REMOTE_KEY_HEADERS = ['jku', 'x5u'] as const;
const CONFIG_ALG_KEYS = new Set([
  'algorithms',
  'allowedalgorithms',
  'allowedalgs',
  'allowedalgorithmslist',
  'acceptedalgorithms',
  'algorithm',
  'alg',
]);

function nonEmptyString(value: unknown): value is string {
  return typeof value === 'string' && value.trim().length > 0;
}

function normalizeKeyName(key: string): string {
  return key.toLowerCase().replace(/[^a-z0-9]/g, '');
}

function isSensitiveKey(key: string): boolean {
  const normalized = normalizeKeyName(key);
  if (normalized.includes('password') || normalized.includes('secret')) return true;
  if (normalized.includes('creditcard')) return true;
  const tokens = key
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);
  return tokens.includes('ssn') || normalized.endsWith('ssn') || normalized.startsWith('ssn');
}

function isDangerousKid(kid: string): boolean {
  let decoded = kid;
  try {
    decoded = decodeURIComponent(kid);
  } catch {
    decoded = kid.replace(/%2e/gi, '.').replace(/%2f/gi, '/').replace(/%5c/gi, '\\');
  }
  const candidates = [kid, decoded];
  return candidates.some((s) => {
    const lower = s.toLowerCase();
    return (
      s.includes('../') ||
      s.includes('..\\') ||
      s.includes("'") ||
      s.includes(';') ||
      s.includes('\0') ||
      /%2e%2e(?:%2f|%5c|\/|\\)/i.test(lower) ||
      /\.\.(?:%2f|%5c)/i.test(lower)
    );
  });
}

function isHmacAlg(alg: string): boolean {
  return /^HS(?:1|256|384|512)$/i.test(alg.trim()) || /^HS/i.test(alg.trim());
}

function isAsymmetricKey(key: Record<string, unknown>): boolean {
  const kty = typeof key.kty === 'string' ? key.kty.toUpperCase() : '';
  if (kty === 'RSA' || kty === 'EC' || kty === 'OKP' || kty === 'DSA') return true;
  if (typeof key.alg === 'string' && /^(?:RS|ES|PS|Ed|ES256K)/i.test(key.alg)) return true;
  if (typeof key.n === 'string' || typeof key.x === 'string' || typeof key.crv === 'string') return true;
  return false;
}

function isDeprecatedJwkAlg(alg: string): boolean {
  const lower = alg.trim().toLowerCase();
  if (!lower) return false;
  if (lower === 'none') return true;
  if (/sha-?1/.test(lower)) return true;
  if (/^(?:rs|hs|es|ps)1$/.test(lower)) return true;
  if (lower === 'rsa1_5' || lower === 'ecdh-es') return false;
  return false;
}

function collectSensitivePaths(value: unknown, path: string[], out: Set<string>, depth = 0): void {
  if (depth > 12) return;
  if (Array.isArray(value)) {
    value.forEach((item, index) => collectSensitivePaths(item, [...path, String(index)], out, depth + 1));
    return;
  }
  if (!isRecord(value)) return;
  for (const [key, child] of Object.entries(value)) {
    if (isSensitiveKey(key)) {
      out.add([...path, key].join('.'));
    }
    collectSensitivePaths(child, [...path, key], out, depth + 1);
  }
}

function collectAlgorithms(
  value: unknown,
  path: string[],
  out: { path: string; algs: string[] }[],
  depth = 0,
): void {
  if (depth > 10 || !isRecord(value)) return;
  for (const [key, child] of Object.entries(value)) {
    const normalized = normalizeKeyName(key);
    const currentPath = [...path, key].join('.');
    if (CONFIG_ALG_KEYS.has(normalized)) {
      let algs: string[] | null = null;
      if (Array.isArray(child)) {
        if (child.every((item) => typeof item === 'string')) algs = child as string[];
      } else if (typeof child === 'string') {
        algs = child.split(/[,\s]+/).filter(Boolean);
      }
      if (algs) out.push({ path: currentPath, algs });
      continue;
    }
    if (normalized === 'allowallalgorithms' || normalized === 'acceptanyalgorithm') {
      if (child === true) out.push({ path: currentPath, algs: ['*'] });
      continue;
    }
    if (isRecord(child)) collectAlgorithms(child, [...path, key], out, depth + 1);
    else if (Array.isArray(child)) {
      child.forEach((item, index) => {
        if (isRecord(item)) collectAlgorithms(item, [...path, key, String(index)], out, depth + 1);
      });
    }
  }
}

function buildSummary(findings: Finding[]): { byRule: Partial<Record<RuleId, number>>; summary: ReportSummary } {
  const byRule: Partial<Record<RuleId, number>> = {};
  for (const finding of findings) byRule[finding.rule] = (byRule[finding.rule] ?? 0) + 1;
  const summary: ReportSummary = {
    total: findings.length,
    critical: findings.filter((f) => f.severity === 'critical').length,
    high: findings.filter((f) => f.severity === 'high').length,
    medium: findings.filter((f) => f.severity === 'medium').length,
    low: findings.filter((f) => f.severity === 'low').length,
    rules: [...new Set(findings.map((f) => f.rule))].sort(),
  };
  return { byRule, summary };
}

function summaryOfJwt(decoded: DecodedJwt): DecodedSummary {
  const header = decoded.header ?? {};
  const payload = decoded.payload ?? {};
  const kid = typeof header.kid === 'string' ? header.kid : null;
  const remote: string[] = [];
  for (const name of REMOTE_KEY_HEADERS) if (nonEmptyString(header[name])) remote.push(name);
  const claims = Object.keys(payload);
  const exp = typeof payload.exp === 'number' && Number.isFinite(payload.exp) ? payload.exp : null;
  const iat = typeof payload.iat === 'number' && Number.isFinite(payload.iat) ? payload.iat : null;
  return {
    alg: typeof header.alg === 'string' ? header.alg : null,
    typ: typeof header.typ === 'string' ? header.typ : null,
    kidPresent: kid !== null && kid.length > 0,
    safeKid: kid === null || !isDangerousKid(kid),
    remoteKeyHeaders: remote,
    embeddedJwk: isRecord(header.jwk),
    claims,
    hasExp: exp !== null,
    hasIat: iat !== null,
    hasIss: nonEmptyString(payload.iss),
    hasAud:
      nonEmptyString(payload.aud) ||
      (Array.isArray(payload.aud) && payload.aud.length > 0 && payload.aud.every((v) => typeof v === 'string')),
    exp,
    iat,
    lifetimeSeconds: exp !== null && iat !== null ? exp - iat : null,
  };
}

export function auditRaw(options: AuditOptions): Report {
  const filename =
    typeof options.filename === 'string' && options.filename.trim()
      ? options.filename.trim().slice(0, 160)
      : 'input';
  const findings: Finding[] = [];
  const errors: string[] = [];
  let decoded: DecodedJwt | null = null;
  let jwksKeys: Record<string, unknown>[] | null = null;
  let config: Record<string, unknown> | null = null;

  const add = (
    rule: RuleId,
    target: Finding['target'],
    message: string,
    extra: { location?: string } = {},
  ): void => {
    const info = rules[rule];
    findings.push({
      rule,
      ruleId: rule,
      severity: info.severity,
      title: info.title,
      message,
      target,
      file: filename,
      line: 1,
      ...(extra.location ? { location: extra.location } : {}),
    });
  };

  if (options.token !== undefined) {
    if (typeof options.token !== 'string') {
      errors.push('Token must be a string');
    } else {
      decoded = decodeJwt(options.token);
      if (!decoded.valid) {
        errors.push(decoded.error ?? 'Invalid JWT');
        decoded = null;
      }
    }
  }

  if (options.jwks !== undefined) {
    try {
      jwksKeys = normalizeJwks(options.jwks).keys;
    } catch (err) {
      errors.push(err instanceof Error ? err.message : 'Invalid JWKS');
    }
  }

  if (options.config !== undefined) {
    try {
      config = normalizeConfig(options.config);
    } catch (err) {
      errors.push(err instanceof Error ? err.message : 'Invalid verifier config');
    }
  }

  // ---- Token rules --------------------------------------------------------
  if (decoded && decoded.header && decoded.payload) {
    const header = decoded.header;
    const payload = decoded.payload;
    const alg = typeof header.alg === 'string' ? header.alg.trim() : '';

    // JL001 alg:none (case-insensitive)
    if (alg && alg.toLowerCase() === 'none') {
      add('JL001', 'token', 'Token header declares alg "none" (unsigned token)');
    }

    // JL002 jku / x5u
    const remoteHeaders = REMOTE_KEY_HEADERS.filter((name) => nonEmptyString(header[name]));
    if (remoteHeaders.length) {
      add(
        'JL002',
        'token',
        `Token header references a remote key URL via ${remoteHeaders.join(' and ')} (SSRF and key substitution risk)`,
      );
    }

    // JL003 embedded jwk
    if (isRecord(header.jwk)) {
      add('JL003', 'token', 'Token embeds a JWK in its header (self-signed key injection)');
    }

    // JL004 dangerous kid
    if (typeof header.kid === 'string' && isDangerousKid(header.kid)) {
      add('JL004', 'token', 'Token kid contains path traversal or SQL metacharacters');
    }

    // JL005 missing exp
    if (typeof payload.exp !== 'number' || !Number.isFinite(payload.exp)) {
      add('JL005', 'token', 'Token payload is missing a numeric exp (expiration) claim');
    }

    // JL006 excessive lifetime (> 24h) for access tokens
    const exp = typeof payload.exp === 'number' && Number.isFinite(payload.exp) ? payload.exp : null;
    const iat = typeof payload.iat === 'number' && Number.isFinite(payload.iat) ? payload.iat : null;
    const tokenKind = String(payload.token_use ?? payload.token_type ?? payload.type ?? header.typ ?? '').toLowerCase();
    const isNonAccess =
      tokenKind.includes('refresh') || tokenKind === 'id' || tokenKind === 'id_token' || tokenKind === 'id-token';
    if (exp !== null && iat !== null && !isNonAccess && exp - iat > 86400) {
      const days = Math.round((exp - iat) / 86400);
      add(
        'JL006',
        'token',
        `Access token lifetime is ${days} day(s), exceeding the 24-hour maximum (exp - iat > 86400s)`,
      );
    }

    // JL007 missing iss or aud
    const issOk = nonEmptyString(payload.iss);
    const audOk =
      nonEmptyString(payload.aud) ||
      (Array.isArray(payload.aud) && payload.aud.length > 0 && payload.aud.every((v) => typeof v === 'string'));
    if (!issOk || !audOk) {
      const missing = [!issOk ? 'iss' : null, !audOk ? 'aud' : null].filter(Boolean).join(' and ');
      add('JL007', 'token', `Token payload is missing the ${missing} claim${missing.includes('and') ? 's' : ''}`);
    }

    // JL013 sensitive payload fields
    const sensitivePaths = new Set<string>();
    collectSensitivePaths(payload, [], sensitivePaths);
    for (const path of [...sensitivePaths].sort()) {
      add('JL013', 'token', `Payload contains sensitive field "${path}" that is readable by anyone holding the token`);
    }
  }

  // ---- JWKS rules ---------------------------------------------------------
  let configAlgs: string[] = [];
  if (config) {
    const collected: { path: string; algs: string[] }[] = [];
    collectAlgorithms(config, [], collected);
    configAlgs = collected.flatMap((entry) => entry.algs);
    for (const entry of collected) {
      const algs = entry.algs;
      const wildcard = algs.some((alg) => alg.trim() === '*' || alg.trim().toLowerCase() === 'any');
      const includesNone = algs.some((alg) => alg.trim().toLowerCase() === 'none');
      const multiple = algs.length > 1;
      if (wildcard || includesNone || multiple) {
        const shown = algs
          .slice(0, 8)
          .map((alg) => String(alg).slice(0, 32))
          .join(', ');
        const reason = wildcard
          ? 'a wildcard algorithm'
          : includesNone
            ? 'alg none'
            : `${algs.length} algorithms (${shown})`;
        add(
          'JL014',
          'config',
          `Verifier config accepts ${reason} at ${entry.path}; pin a single signed algorithm`,
          { location: entry.path },
        );
      }
    }
  }

  const asymmetricKeys = jwksKeys ? jwksKeys.filter(isAsymmetricKey) : [];
  if (jwksKeys) {
    // JL009 private parameters
    jwksKeys.forEach((key, index) => {
      const leaked = PRIVATE_PARAMS.filter((param) => {
        const value = key[param];
        if (value === undefined || value === null) return false;
        if (typeof value === 'string') return value.trim().length > 0;
        return Array.isArray(value) ? value.length > 0 : true;
      });
      if (leaked.length) {
        add('JL009', 'jwks', `JWK keys[${index}] exposes private key parameter(s): ${leaked.join(', ')}`, {
          location: `keys[${index}]`,
        });
      }
    });

    // JL010 weak RSA modulus
    jwksKeys.forEach((key, index) => {
      const kty = typeof key.kty === 'string' ? key.kty.toUpperCase() : '';
      const isRsa = kty === 'RSA' || (typeof key.n === 'string' && kty === '');
      if (!isRsa) return;
      const bits = rsaModulusBits(key.n);
      if (bits !== null && bits > 0 && bits < 2048) {
        add('JL010', 'jwks', `RSA JWK keys[${index}] uses a ${bits}-bit modulus (minimum 2048 bits)`, {
          location: `keys[${index}]`,
        });
      }
    });

    // JL011 deprecated SHA-1/none JWK alg
    jwksKeys.forEach((key, index) => {
      if (typeof key.alg === 'string' && isDeprecatedJwkAlg(key.alg)) {
        add(
          'JL011',
          'jwks',
          `JWK keys[${index}] declares deprecated algorithm "${key.alg.slice(0, 40)}"`,
          { location: `keys[${index}]` },
        );
      }
    });

    // JL012 missing use/kid in multi-key JWKS
    if (jwksKeys.length > 1) {
      jwksKeys.forEach((key, index) => {
        const missing: string[] = [];
        if (!nonEmptyString(key.use)) missing.push('use');
        if (!nonEmptyString(key.kid)) missing.push('kid');
        if (missing.length) {
          add(
            'JL012',
            'jwks',
            `JWK keys[${index}] in a ${jwksKeys.length}-key JWKS is missing ${missing.join(' and ')}`,
            { location: `keys[${index}]` },
          );
        }
      });
    }
  }

  // JL008 algorithm confusion: symmetric HS* mixed with asymmetric RSA/EC keys
  if (asymmetricKeys.length) {
    const tokenAlg = decoded?.header && typeof decoded.header.alg === 'string' ? decoded.header.alg.trim() : '';
    const tokenHmac = tokenAlg && isHmacAlg(tokenAlg);
    const configHmac = configAlgs.some((alg) => isHmacAlg(String(alg)));
    if (tokenHmac || configHmac) {
      const hmacAlg = tokenHmac ? tokenAlg : configAlgs.find((alg) => isHmacAlg(String(alg))) ?? 'HS256';
      const source = tokenHmac ? `Token alg ${hmacAlg}` : `Verifier config accepting ${hmacAlg}`;
      add(
        'JL008',
        'jwks',
        `${source} can be verified against asymmetric RSA/EC keys in the JWKS (RS256-to-HS256 algorithm confusion hazard)`,
      );
    }
  }

  // Stable deterministic ordering by rule id, preserving insertion order within a rule.
  const order = new Map(RULE_IDS.map((id, index) => [id, index]));
  findings.sort((a, b) => (order.get(a.rule) ?? 99) - (order.get(b.rule) ?? 99));

  const decodedSummary = decoded && decoded.valid ? summaryOfJwt(decoded) : undefined;
  const { byRule, summary } = buildSummary(findings);
  return {
    product: 'jwtlint',
    version: '1.0.0',
    filename,
    redacted: true,
    scanned: {
      token: decoded !== null,
      jwks: jwksKeys !== null,
      config: config !== null,
    },
    findings,
    byRule,
    summary,
    ...(decodedSummary ? { decoded: decodedSummary } : {}),
    ...(jwksKeys
      ? {
          jwks: {
            count: jwksKeys.length,
            keyTypes: [...new Set(jwksKeys.map((k) => (typeof k.kty === 'string' ? k.kty : 'unknown')))].sort(),
            algTypes: [
              ...new Set(
                jwksKeys
                  .map((k) => (typeof k.alg === 'string' ? k.alg : 'unspecified'))
                  .sort(),
              ),
            ],
          },
        }
      : {}),
    hardenedConfig: hardenedVerifierConfig(),
    errors,
  };
}

function optionsWithSecondArg(
  second: unknown,
  base: AuditOptions,
): AuditOptions {
  if (second === undefined || second === null) return base;
  if (typeof second === 'string') {
    const trimmed = second.trim();
    if (trimmed.startsWith('{') || trimmed.startsWith('[')) return { ...base, jwks: second };
    if (trimmed.split('.').length === 3) return { ...base, token: second };
    return base;
  }
  if (isRecord(second)) {
    if (Array.isArray(second.keys)) return { ...base, jwks: second };
    const hasOptionsKey =
      'jwks' in second || 'config' in second || 'token' in second || 'filename' in second;
    if (hasOptionsKey) {
      return {
        ...base,
        ...(second.filename !== undefined ? { filename: String(second.filename) } : {}),
        ...(second.token !== undefined ? { token: second.token as string } : {}),
        ...(second.jwks !== undefined ? { jwks: second.jwks } : {}),
        ...(second.config !== undefined ? { config: second.config } : {}),
      };
    }
    // A verifier config passed directly as the second argument.
    if (Object.keys(second).length === 0) return base;
    return { ...base, config: second };
  }
  return base;
}

export function auditJwtToken(
  token: string,
  options: AuditOptions | unknown = {},
  extraConfig?: unknown,
): Report {
  if (typeof token !== 'string') throw new AuditInputError('Token must be a string');
  const opts = optionsWithSecondArg(options, { token });
  return auditRaw({
    token,
    ...opts,
    ...(extraConfig !== undefined ? { config: extraConfig } : {}),
  });
}
export const auditJwt = auditJwtToken;
export const auditToken = auditJwtToken;
export const validateJwt = auditJwtToken;
export const validateJwtToken = auditJwtToken;
export const analyzeJwt = auditJwtToken;
export function auditTokenAndJwks(token: string, jwks: unknown, config?: unknown, filename = 'input'): Report {
  return auditRaw({
    token,
    jwks,
    ...(config !== undefined ? { config } : {}),
    filename,
  });
}
export const auditJwtAndJwks = auditTokenAndJwks;

export function auditJwks(jwks: unknown, options: AuditOptions | unknown = {}): Report {
  const opts =
    options === undefined || options === null
      ? {}
      : isRecord(options) && ('filename' in options || 'config' in options || 'token' in options || 'jwks' in options)
        ? options
        : isRecord(options) && Object.keys(options).length === 0
          ? {}
          : { config: options };
  const merged: AuditOptions = {
    ...(isRecord(opts) && typeof opts.filename === 'string' ? { filename: opts.filename } : {}),
    ...(isRecord(opts) && opts.token !== undefined ? { token: opts.token as string } : {}),
    ...(isRecord(opts) && opts.config !== undefined ? { config: opts.config } : {}),
    jwks,
  };
  return auditRaw(merged);
}
export const validateJwks = auditJwks;

export function auditVerifierConfig(config: unknown, options: AuditOptions | unknown = {}): Report {
  const opts =
    isRecord(options) && ('filename' in options || 'jwks' in options || 'token' in options)
      ? (options as AuditOptions)
      : {};
  return auditRaw({ ...opts, config });
}
export const auditConfig = auditVerifierConfig;
export const validateVerifierConfig = auditVerifierConfig;

export function auditJwksConfig(
  jwks: unknown,
  options: AuditOptions | unknown = {},
): Report {
  if (typeof jwks === 'string') {
    try {
      const parsed: unknown = JSON.parse(jwks);
      if (isRecord(parsed) && isRecord(parsed.jwks)) {
        const extra = options === undefined || options === null ? {} : isRecord(options) ? options : {};
        return auditRaw({
          ...(typeof extra.filename === 'string' ? { filename: extra.filename } : {}),
          ...(typeof parsed.token === 'string' ? { token: parsed.token } : {}),
          ...(typeof extra.token === 'string' ? { token: extra.token } : {}),
          jwks: parsed.jwks,
          ...(parsed.config !== undefined ? { config: parsed.config } : {}),
          ...(extra.config !== undefined ? { config: extra.config } : {}),
        });
      }
    } catch {
      // fall through to normal JWKS processing
    }
  }
  if (isRecord(jwks) && isRecord(jwks.jwks) && (jwks.config !== undefined || jwks.token !== undefined)) {
    const extra = options === undefined || options === null ? {} : isRecord(options) ? options : {};
    return auditRaw({
      ...(typeof extra.filename === 'string' ? { filename: extra.filename } : {}),
      ...(typeof jwks.token === 'string' ? { token: jwks.token } : {}),
      ...(typeof extra.token === 'string' ? { token: extra.token } : {}),
      jwks: jwks.jwks,
      ...(jwks.config !== undefined ? { config: jwks.config } : {}),
      ...(extra.config !== undefined ? { config: extra.config } : {}),
    });
  }
  if (options === undefined || options === null) return auditRaw({ jwks });
  if (isRecord(options)) {
    const hasOptions = 'config' in options || 'token' in options || 'filename' in options || 'jwks' in options;
    if (hasOptions) {
      return auditRaw({
        ...(typeof options.filename === 'string' ? { filename: options.filename } : {}),
        ...(options.token !== undefined ? { token: options.token as string } : {}),
        ...(options.config !== undefined ? { config: options.config } : {}),
        jwks,
      });
    }
    if (Object.keys(options).length === 0) return auditRaw({ jwks });
    return auditRaw({ jwks, config: options });
  }
  if (typeof options === 'string' || Array.isArray(options))
    return auditRaw({ jwks, config: options });
  return auditRaw({ jwks });
}

export function auditInput(input: unknown, options: { filename?: string } = {}): Report {
  const detected = detectInput(input);
  return auditRaw({
    ...(options.filename ? { filename: options.filename } : {}),
    ...(detected.token !== undefined ? { token: detected.token } : {}),
    ...(detected.jwks !== undefined ? { jwks: detected.jwks } : {}),
    ...(detected.config !== undefined ? { config: detected.config } : {}),
  });
}
export const audit = auditInput;
export const analyze = auditInput;

export const auditAll = auditRaw;

export { escapeHtml } from './page.ts';
export { AuditInputError, detectInput, decodeJwt, normalizeJwks, normalizeConfig, hardenedVerifierConfig, hardenedVerifierConfigSnippet, base64UrlDecode, base64UrlEncode, encodeJwt } from './jwt.ts';
export { AuditInputError as JwtInputError } from './jwt.ts';
