/**
 * Pure TypeScript JWT base64url decoder, JWKS normalizer and input detector.
 * Zero Node or Bun APIs: this module runs identically in the browser, Bun and Node.
 */

export class AuditInputError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'AuditInputError';
  }
}

const B64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
const B64_LOOKUP = (() => {
  const table = new Int16Array(128).fill(-1);
  for (let i = 0; i < B64_ALPHABET.length; i++) table[B64_ALPHABET.charCodeAt(i)] = i;
  // Accept standard base64 characters as well for lenient decoding.
  table['+'.charCodeAt(0)] = 62;
  table['/'.charCodeAt(0)] = 63;
  return table;
})();

export function base64UrlEncodeBytes(bytes: Uint8Array): string {
  let out = '';
  let i = 0;
  while (i + 2 < bytes.length) {
    const n = (bytes[i] << 16) | (bytes[i + 1] << 8) | bytes[i + 2];
    out += B64_ALPHABET[(n >> 18) & 63] + B64_ALPHABET[(n >> 12) & 63] + B64_ALPHABET[(n >> 6) & 63] + B64_ALPHABET[n & 63];
    i += 3;
  }
  const remaining = bytes.length - i;
  if (remaining === 1) {
    const n = bytes[i] << 16;
    out += B64_ALPHABET[(n >> 18) & 63] + B64_ALPHABET[(n >> 12) & 63];
  } else if (remaining === 2) {
    const n = (bytes[i] << 16) | (bytes[i + 1] << 8);
    out += B64_ALPHABET[(n >> 18) & 63] + B64_ALPHABET[(n >> 12) & 63] + B64_ALPHABET[(n >> 6) & 63];
  }
  return out;
}

export function base64UrlEncode(text: string): string {
  return base64UrlEncodeBytes(new TextEncoder().encode(text));
}

export function base64UrlDecode(input: string): Uint8Array {
  if (typeof input !== 'string') throw new AuditInputError('Invalid base64url input');
  let clean = input.trim().replace(/=+$/g, '');
  if (!clean) return new Uint8Array(0);
  if (!/^[A-Za-z0-9_\-+/]+$/.test(clean)) throw new AuditInputError('Invalid base64url characters');
  const outLength = Math.floor((clean.length * 6) / 8);
  const out = new Uint8Array(outLength);
  let buffer = 0;
  let bits = 0;
  let index = 0;
  for (let i = 0; i < clean.length; i++) {
    const code = clean.charCodeAt(i);
    const value = code < 128 ? B64_LOOKUP[code] : -1;
    if (value < 0) throw new AuditInputError('Invalid base64url characters');
    buffer = (buffer << 6) | value;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      if (index < outLength) out[index++] = (buffer >> bits) & 0xff;
    }
  }
  return out;
}

export function base64UrlDecodeText(input: string): string {
  return new TextDecoder('utf-8', { fatal: false }).decode(base64UrlDecode(input));
}

export interface DecodedJwt {
  valid: boolean;
  raw: string;
  header: Record<string, unknown> | null;
  payload: Record<string, unknown> | null;
  signature: string;
  parts: number;
  error?: string;
}

export function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

export function stripBearerPrefix(token: string): string {
  const trimmed = token.trim();
  return /^Bearer\s+/i.test(trimmed) ? trimmed.replace(/^Bearer\s+/i, '').trim() : trimmed;
}

/**
 * Decode a compact JWS JWT without verifying its signature. Never throws:
 * malformed tokens are returned with `valid: false` and an `error` message.
 */
export function decodeJwt(input: string): DecodedJwt {
  const raw = typeof input === 'string' ? stripBearerPrefix(input) : '';
  const empty: DecodedJwt = {
    valid: false,
    raw,
    header: null,
    payload: null,
    signature: '',
    parts: 0,
    error: 'Token must be a string',
  };
  if (typeof input !== 'string') return empty;
  if (!raw) return { ...empty, error: 'Token is empty' };
  if (raw.length > 1_000_000) return { ...empty, error: 'Token exceeds 1 MB limit' };
  const parts = raw.split('.');
  if (parts.length !== 3) {
    return { ...empty, parts: parts.length, error: 'Compact JWT must have three dot-separated segments' };
  }
  const [headerSeg, payloadSeg, signature] = parts;
  if (!headerSeg || !payloadSeg) {
    return { ...empty, parts: 3, signature, error: 'JWT header and payload segments must not be empty' };
  }
  let header: unknown;
  try {
    header = JSON.parse(base64UrlDecodeText(headerSeg));
  } catch {
    return { ...empty, parts: 3, signature, error: 'JWT header is not valid base64url JSON' };
  }
  if (!isRecord(header)) {
    return { ...empty, parts: 3, signature, error: 'JWT header must be a JSON object' };
  }
  let payload: unknown;
  try {
    payload = JSON.parse(base64UrlDecodeText(payloadSeg));
  } catch {
    return { ...empty, parts: 3, signature, error: 'JWT payload is not valid base64url JSON' };
  }
  if (!isRecord(payload)) {
    return { ...empty, parts: 3, signature, error: 'JWT payload must be a JSON object' };
  }
  if (signature) {
    try {
      base64UrlDecode(signature);
    } catch {
      return { ...empty, parts: 3, error: 'JWT signature is not valid base64url' };
    }
  }
  return { valid: true, raw, header, payload, signature, parts: 3 };
}

export const decodeJwtToken = decodeJwt;
export const parseJwt = decodeJwt;

/**
 * Construct a compact JWT from header and payload objects. Used only for safe
 * synthetic demo and rule-page samples; it does not sign anything.
 */
export function encodeJwt(header: Record<string, unknown>, payload: Record<string, unknown>, signature = 'c2lnbmF0dXJl'): string {
  return `${base64UrlEncode(JSON.stringify(header))}.${base64UrlEncode(JSON.stringify(payload))}.${signature}`;
}

export interface JwksDocument {
  keys: Record<string, unknown>[];
}

export function normalizeJwks(input: unknown): JwksDocument {
  let value: unknown = input;
  if (typeof value === 'string') {
    const trimmed = value.trim();
    if (!trimmed) throw new AuditInputError('JWKS input is empty');
    try {
      value = JSON.parse(trimmed);
    } catch {
      throw new AuditInputError('JWKS must be valid JSON');
    }
  }
  if (Array.isArray(value)) {
    const keys = value.filter(isRecord);
    if (!keys.length && value.length) throw new AuditInputError('JWKS keys must be objects');
    return { keys };
  }
  if (!isRecord(value)) throw new AuditInputError('JWKS must be a JSON object with a keys array');
  if (Array.isArray(value.keys)) {
    const keys = value.keys.filter(isRecord);
    if (keys.length !== value.keys.length)
      throw new AuditInputError('JWKS keys entries must be objects');
    return { keys };
  }
  if (isRecord(value.jwks) && Array.isArray((value.jwks as Record<string, unknown>).keys)) {
    return normalizeJwks(value.jwks);
  }
  if (typeof value.kty === 'string') return { keys: [value] };
  throw new AuditInputError('JWKS must contain a keys array');
}

export function normalizeConfig(input: unknown): Record<string, unknown> {
  let value: unknown = input;
  if (typeof value === 'string') {
    const trimmed = value.trim();
    if (!trimmed) throw new AuditInputError('Verifier config is empty');
    try {
      value = JSON.parse(trimmed);
    } catch {
      throw new AuditInputError('Verifier config must be valid JSON');
    }
  }
  if (!isRecord(value)) throw new AuditInputError('Verifier config must be a JSON object');
  return value;
}

export function rsaModulusBits(n: unknown): number | null {
  if (typeof n !== 'string' || !n.trim()) return null;
  let bytes: Uint8Array;
  try {
    bytes = base64UrlDecode(n);
  } catch {
    return null;
  }
  let i = 0;
  while (i < bytes.length && bytes[i] === 0) i++;
  if (i === bytes.length) return 0;
  const first = bytes[i];
  const firstBits = 32 - Math.clz32(first);
  return (bytes.length - i - 1) * 8 + firstBits;
}

export interface DetectedInput {
  token?: string;
  jwks?: unknown;
  config?: unknown;
  kind: 'token' | 'jwks' | 'config' | 'bundle';
}

function pickString(obj: Record<string, unknown>, keys: string[]): string | undefined {
  for (const key of keys) {
    const value = obj[key];
    if (typeof value === 'string' && value.trim()) return value.trim();
  }
  return undefined;
}

/**
 * Detect whether a raw file/body is a compact JWT, a JWKS document, an OIDC
 * verifier config, or a bundle `{ token, jwks, config }`.
 */
export function detectInput(input: unknown): DetectedInput {
  if (typeof input === 'string') {
    const trimmed = input.trim();
    if (!trimmed) throw new AuditInputError('Input is empty');
    if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
      let parsed: unknown;
      try {
        parsed = JSON.parse(trimmed);
      } catch {
        throw new AuditInputError('Input is not valid JSON');
      }
      return detectInput(parsed);
    }
    if (trimmed.split('.').length === 3) return { token: stripBearerPrefix(trimmed), kind: 'token' };
    throw new AuditInputError('Unrecognized input: expected a compact JWT or JSON document');
  }
  if (Array.isArray(input)) return { jwks: input, kind: 'jwks' };
  if (!isRecord(input)) throw new AuditInputError('Unrecognized input');
  if (Array.isArray(input.keys)) return { jwks: input, kind: 'jwks' };
  if (isRecord(input.jwks) && Array.isArray((input.jwks as Record<string, unknown>).keys) && !input.token && !input.config)
    return { jwks: input, kind: 'jwks' };
  const hasBundle =
    input.token !== undefined ||
    input.jwt !== undefined ||
    input.jwtToken !== undefined ||
    input.jwks !== undefined ||
    input.config !== undefined ||
    input.verifier !== undefined ||
    input.oidc !== undefined ||
    input.content !== undefined;
  if (hasBundle) {
    const token = pickString(input, ['token', 'jwt', 'jwtToken', 'tokenString', 'id_token', 'idToken']);
    let jwks: unknown = input.jwks;
    let config: unknown = input.config ?? input.verifier ?? input.oidc;
    if (typeof input.content === 'string' && !token && jwks === undefined && config === undefined) {
      try {
        const nested = JSON.parse(input.content);
        if (isRecord(nested)) {
          const inner = detectInput(nested);
          return { ...inner, kind: inner.token && inner.jwks ? 'bundle' : inner.kind };
        }
      } catch {
        // fall through to raw token detection
      }
      return { ...detectInput(input.content), kind: 'token' };
    }
    if (typeof jwks === 'string') {
      const trimmed = jwks.trim();
      if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
        try {
          jwks = JSON.parse(trimmed);
        } catch {
          // leave as string so normalizer reports the error
        }
      }
    }
    if (typeof config === 'string') {
      const trimmed = config.trim();
      if (trimmed.startsWith('{')) {
        try {
          config = JSON.parse(trimmed);
        } catch {
          // leave as string
        }
      }
    }
    const kind: DetectedInput['kind'] =
      token && (jwks !== undefined || config !== undefined)
        ? 'bundle'
        : token
          ? 'token'
          : jwks !== undefined
            ? 'jwks'
            : 'config';
    return {
      ...(token ? { token } : {}),
      ...(jwks !== undefined ? { jwks } : {}),
      ...(config !== undefined ? { config } : {}),
      kind,
    };
  }
  if (typeof input.kty === 'string') return { jwks: { keys: [input] }, kind: 'jwks' };
  return { config: input, kind: 'config' };
}

/** A conservative verifier configuration recommended by JWTLint. */
export function hardenedVerifierConfig(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    algorithms: ['RS256'],
    issuer: 'https://issuer.example.com',
    audience: 'https://api.example.com',
    clockToleranceSeconds: 30,
    maxTokenAgeSeconds: 3600,
    requireClaims: ['exp', 'iat', 'iss', 'aud'],
    rejectEmbeddedJwk: true,
    rejectRemoteKeyHeaders: ['jku', 'x5u'],
    allowKeyIdMetacharacters: false,
    jwks: {
      url: 'https://issuer.example.com/.well-known/jwks.json',
      requireKid: true,
      requireUse: 'sig',
      rejectPrivateKeyMaterial: true,
      minRsaBits: 2048,
      rejectDeprecatedAlgorithms: true,
    },
    ...overrides,
  };
}

export function hardenedVerifierConfigSnippet(): string {
  return JSON.stringify(hardenedVerifierConfig(), null, 2);
}
