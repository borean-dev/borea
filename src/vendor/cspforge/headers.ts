import type { HeaderAudit, HeaderCheck } from './types.ts';

export interface ParsedHeaderInput {
  kind: 'header-block' | 'raw-policy' | 'object';
  headers: Record<string, string[]>;
  cspHeaders: string[];
  cspReportOnly: string[];
}

export interface HstsInfo {
  present: boolean;
  value: string | null;
  maxAge: number | null;
  includeSubDomains: boolean;
  preload: boolean;
}

const HEADER_LINE = /^([A-Za-z0-9!#$%&'*+.^_`|~-]+)\s*:\s*(.*)$/;

function pushHeader(headers: Record<string, string[]>, name: string, value: string): void {
  const key = name.trim().toLowerCase();
  if (!key) return;
  if (!headers[key]) headers[key] = [];
  headers[key].push(value.trim());
}

function unfoldLines(text: string): string[] {
  const rawLines = text.replace(/\r\n?/g, '\n').split('\n');
  const unfolded: string[] = [];
  for (const line of rawLines) {
    if (/^[ \t]/.test(line) && unfolded.length > 0) {
      unfolded[unfolded.length - 1] += ` ${line.trim()}`;
    } else {
      unfolded.push(line);
    }
  }
  return unfolded;
}

export function parseHeaderInput(input: string | Record<string, unknown>): ParsedHeaderInput {
  const headers: Record<string, string[]> = {};

  if (input && typeof input === 'object' && !Array.isArray(input)) {
    for (const [name, rawValue] of Object.entries(input)) {
      if (typeof rawValue === 'string') pushHeader(headers, name, rawValue);
      else if (typeof rawValue === 'number' && Number.isFinite(rawValue)) pushHeader(headers, name, String(rawValue));
      else if (Array.isArray(rawValue)) {
        for (const item of rawValue) {
          if (typeof item === 'string') pushHeader(headers, name, item);
        }
      }
    }
    return {
      kind: 'object',
      headers,
      cspHeaders: headers['content-security-policy'] ?? [],
      cspReportOnly: headers['content-security-policy-report-only'] ?? [],
    };
  }

  const text = String(input ?? '').replace(/^\uFEFF/, '').trim();
  if (!text) {
    return { kind: 'raw-policy', headers, cspHeaders: [], cspReportOnly: [] };
  }

  const lines = unfoldLines(text);
  let parsedHeaderLines = 0;
  let strayLines = 0;
  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line) continue;
    if (/^HTTP\/\d(?:\.\d)?\s+\d{3}/i.test(line)) continue;
    const match = HEADER_LINE.exec(rawLine);
    if (match) {
      pushHeader(headers, match[1], match[2]);
      parsedHeaderLines++;
    } else {
      strayLines++;
    }
  }

  if (parsedHeaderLines === 0) {
    pushHeader(headers, 'Content-Security-Policy', text);
    return {
      kind: 'raw-policy',
      headers,
      cspHeaders: [text],
      cspReportOnly: [],
    };
  }

  // A mixture of headers and stray lines still counts as a header block;
  // malformed lines are ignored rather than treated as a policy.
  void strayLines;
  return {
    kind: 'header-block',
    headers,
    cspHeaders: headers['content-security-policy'] ?? [],
    cspReportOnly: headers['content-security-policy-report-only'] ?? [],
  };
}

export function parseHsts(value: string | null | undefined): HstsInfo {
  if (!value) return { present: false, value: null, maxAge: null, includeSubDomains: false, preload: false };
  let maxAge: number | null = null;
  let includeSubDomains = false;
  let preload = false;
  for (const part of value.split(';')) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const match = /^max-age\s*=\s*"?(\d+)"?$/i.exec(trimmed);
    if (match) {
      const parsed = Number(match[1]);
      maxAge = Number.isSafeInteger(parsed) ? parsed : null;
      continue;
    }
    const lower = trimmed.toLowerCase();
    if (lower === 'includesubdomains') includeSubDomains = true;
    if (lower === 'preload') preload = true;
  }
  return { present: true, value, maxAge, includeSubDomains, preload };
}

const RECOMMENDATIONS: Record<string, string> = {
  'strict-transport-security':
    'Send Strict-Transport-Security: max-age=31536000; includeSubDomains on every HTTPS response.',
  'x-content-type-options': 'Send X-Content-Type-Options: nosniff on every response.',
  'x-frame-options': "Send X-Frame-Options: DENY (or SAMEORIGIN when framing is required) alongside frame-ancestors.",
  'referrer-policy':
    'Use Referrer-Policy: strict-origin-when-cross-origin, same-origin, or no-referrer.',
  'permissions-policy':
    'Send Permissions-Policy disabling powerful features you do not use, for example camera=(), microphone=(), geolocation=().',
  'cross-origin-opener-policy': 'Use Cross-Origin-Opener-Policy: same-origin (or same-origin-allow-popups if needed).',
  'cross-origin-embedder-policy':
    'Use Cross-Origin-Embedder-Policy: require-corp or credentialless when cross-origin isolation is compatible with your embeds.',
};

function firstValue(headers: Record<string, string[]>, name: string): string | null {
  const values = headers[name];
  return values && values.length > 0 ? values.join(', ') : null;
}

function checkHsts(headers: Record<string, string[]>): HeaderCheck {
  const value = firstValue(headers, 'strict-transport-security');
  const info = parseHsts(value);
  const base = {
    header: 'Strict-Transport-Security',
    key: 'strict-transport-security',
    present: info.present,
    value,
    recommendation: RECOMMENDATIONS['strict-transport-security'],
  };
  if (!info.present) {
    return { ...base, status: 'missing', summary: 'Strict-Transport-Security header is missing.', scored: false };
  }
  if (info.maxAge === null) {
    return {
      ...base,
      status: 'fail',
      summary: 'Strict-Transport-Security is present but has no valid max-age directive.',
      scored: false,
    };
  }
  if (info.maxAge < 31_536_000) {
    return {
      ...base,
      status: 'fail',
      summary: `HSTS max-age is ${info.maxAge}s, below the recommended 31536000s (one year).`,
      scored: false,
    };
  }
  if (!info.includeSubDomains) {
    return {
      ...base,
      status: 'warn',
      summary: 'HSTS max-age is at least one year, but includeSubDomains is not set.',
      scored: true,
    };
  }
  return {
    ...base,
    status: 'pass',
    summary: 'HSTS is present with a one-year max-age and includeSubDomains.',
    scored: true,
  };
}

function checkNosniff(headers: Record<string, string[]>): HeaderCheck {
  const value = firstValue(headers, 'x-content-type-options');
  const base = {
    header: 'X-Content-Type-Options',
    key: 'x-content-type-options',
    present: value !== null,
    value,
    recommendation: RECOMMENDATIONS['x-content-type-options'],
    scored: false,
  };
  if (value === null) {
    return { ...base, status: 'missing', summary: 'X-Content-Type-Options header is missing.' };
  }
  if (value.toLowerCase().split(/[,\s]+/).includes('nosniff')) {
    return { ...base, status: 'pass', summary: 'X-Content-Type-Options: nosniff is set.' };
  }
  return { ...base, status: 'fail', summary: 'X-Content-Type-Options is present but does not contain nosniff.' };
}

function checkXFrameOptions(headers: Record<string, string[]>): HeaderCheck {
  const value = firstValue(headers, 'x-frame-options');
  const base = {
    header: 'X-Frame-Options',
    key: 'x-frame-options',
    present: value !== null,
    value,
    recommendation: RECOMMENDATIONS['x-frame-options'],
    scored: true,
  };
  if (value === null) {
    return { ...base, status: 'missing', summary: 'X-Frame-Options header is missing.' };
  }
  const upper = value.trim().toUpperCase();
  if (upper === 'DENY' || upper === 'SAMEORIGIN') {
    return { ...base, status: 'pass', summary: `X-Frame-Options is set to ${upper}.` };
  }
  if (upper.startsWith('ALLOW-FROM')) {
    return {
      ...base,
      status: 'warn',
      summary: 'X-Frame-Options ALLOW-FROM is obsolete and ignored by modern browsers; use frame-ancestors.',
    };
  }
  return { ...base, status: 'warn', summary: `X-Frame-Options has an unrecognized value: ${value}` };
}

function checkReferrerPolicy(headers: Record<string, string[]>): HeaderCheck {
  const value = firstValue(headers, 'referrer-policy');
  const base = {
    header: 'Referrer-Policy',
    key: 'referrer-policy',
    present: value !== null,
    value,
    recommendation: RECOMMENDATIONS['referrer-policy'],
    scored: true,
  };
  if (value === null) {
    return { ...base, status: 'missing', summary: 'Referrer-Policy header is missing.' };
  }
  const tokens = value
    .toLowerCase()
    .split(/[,\s]+/)
    .filter(Boolean);
  const unsafe: Record<string, true> = { 'unsafe-url': true, 'no-referrer-when-downgrade': true, 'origin-when-cross-origin': true };
  const safe: Record<string, true> = { 'no-referrer': true, 'same-origin': true, 'strict-origin': true, 'strict-origin-when-cross-origin': true };
  if (tokens.some((token) => unsafe[token])) {
    return { ...base, status: 'warn', summary: `Referrer-Policy is permissive: ${value}` };
  }
  if (tokens.some((token) => safe[token])) {
    return { ...base, status: 'pass', summary: `Referrer-Policy is set to ${value}.` };
  }
  return { ...base, status: 'warn', summary: `Referrer-Policy uses a non-standard value: ${value}` };
}

function checkPermissionsPolicy(headers: Record<string, string[]>): HeaderCheck {
  const value = firstValue(headers, 'permissions-policy');
  const base = {
    header: 'Permissions-Policy',
    key: 'permissions-policy',
    present: value !== null,
    value,
    recommendation: RECOMMENDATIONS['permissions-policy'],
    scored: true,
  };
  if (value === null) {
    return { ...base, status: 'missing', summary: 'Permissions-Policy header is missing.' };
  }
  if (!value.trim()) {
    return { ...base, status: 'warn', summary: 'Permissions-Policy header is empty.' };
  }
  if (/(?:^|,)\s*\*/.test(value) || /camera=\*|microphone=\*|geolocation=\*/.test(value)) {
    return { ...base, status: 'warn', summary: 'Permissions-Policy allows wildcard access to sensitive features.' };
  }
  return { ...base, status: 'pass', summary: 'Permissions-Policy restricts browser features.' };
}

function checkCoop(headers: Record<string, string[]>): HeaderCheck {
  const value = firstValue(headers, 'cross-origin-opener-policy');
  const base = {
    header: 'Cross-Origin-Opener-Policy',
    key: 'cross-origin-opener-policy',
    present: value !== null,
    value,
    recommendation: RECOMMENDATIONS['cross-origin-opener-policy'],
    scored: true,
  };
  if (value === null) {
    return { ...base, status: 'missing', summary: 'Cross-Origin-Opener-Policy header is missing.' };
  }
  const lower = value.trim().toLowerCase();
  if (lower === 'same-origin' || lower === 'same-origin-allow-popups' || lower === 'noopener-allow-popups') {
    return { ...base, status: 'pass', summary: `Cross-Origin-Opener-Policy is set to ${lower}.` };
  }
  return { ...base, status: 'warn', summary: `Cross-Origin-Opener-Policy is weak or unrecognized: ${value}` };
}

function checkCoep(headers: Record<string, string[]>): HeaderCheck {
  const value = firstValue(headers, 'cross-origin-embedder-policy');
  const base = {
    header: 'Cross-Origin-Embedder-Policy',
    key: 'cross-origin-embedder-policy',
    present: value !== null,
    value,
    recommendation: RECOMMENDATIONS['cross-origin-embedder-policy'],
    scored: true,
  };
  if (value === null) {
    return { ...base, status: 'missing', summary: 'Cross-Origin-Embedder-Policy header is missing.' };
  }
  const lower = value.trim().toLowerCase();
  if (lower === 'require-corp' || lower === 'credentialless') {
    return { ...base, status: 'pass', summary: `Cross-Origin-Embedder-Policy is set to ${lower}.` };
  }
  return { ...base, status: 'warn', summary: `Cross-Origin-Embedder-Policy is weak or unrecognized: ${value}` };
}

export function buildHeaderChecks(headers: Record<string, string[]>): HeaderCheck[] {
  return [
    checkHsts(headers),
    checkNosniff(headers),
    checkXFrameOptions(headers),
    checkReferrerPolicy(headers),
    checkPermissionsPolicy(headers),
    checkCoop(headers),
    checkCoep(headers),
  ];
}

export function auditHeaderSet(parsed: ParsedHeaderInput): HeaderAudit {
  const checks = buildHeaderChecks(parsed.headers);
  return {
    headers: parsed.headers,
    present: Object.keys(parsed.headers).sort(),
    cspHeaders: parsed.cspHeaders,
    cspReportOnly: parsed.cspReportOnly,
    checks,
    rawInputKind: parsed.kind,
  };
}
