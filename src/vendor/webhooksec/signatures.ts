import {
  concatBytes,
  constantTimeEqual,
  fromBase64,
  hmacSha256,
  toBase64,
  toBytes,
  toHex,
  utf8,
} from './crypto.ts';

export const PROVIDERS = ['standard', 'stripe', 'github', 'polar', 'slack', 'shopify'] as const;
export type Provider = (typeof PROVIDERS)[number];

export const DEFAULT_TIMESTAMP = 1700000000;
export const DEFAULT_WEBHOOK_ID = 'msg_webhooksec_0001';
export const DEFAULT_TOLERANCE_SECONDS = 300;
export const MAX_WEBHOOK_ID_LENGTH = 255;

export interface SignWebhookInput {
  provider: Provider | string;
  secret: string;
  payload: string | Uint8Array;
  id?: string;
  timestamp?: number | string;
}

export interface SignedWebhookVector {
  product: 'webhooksec';
  provider: Provider;
  algorithm: 'HMAC-SHA256';
  header: string;
  headers: Record<string, string>;
  signature: string;
  id?: string;
  timestamp?: string;
  payload_bytes: number;
}

export interface VerifyWebhookInput {
  provider: Provider | string;
  secret: string;
  payload: string | Uint8Array;
  headers: Record<string, string | undefined> | Headers;
  now?: number;
  toleranceSeconds?: number;
  maxWebhookIdLength?: number;
}

export interface VerifyWebhookResult {
  valid: boolean;
  provider: Provider;
  reason?: string;
  timestamp?: number;
}

export function normalizeProvider(raw: string): Provider {
  const key = String(raw ?? '')
    .trim()
    .toLowerCase()
    .replace(/[_\s]+/g, '-');
  switch (key) {
    case 'standard':
    case 'standard-webhooks':
    case 'standardwebhooks':
    case 'webhooks':
      return 'standard';
    case 'stripe':
      return 'stripe';
    case 'github':
      return 'github';
    case 'slack':
      return 'slack';
    case 'shopify':
      return 'shopify';
    case 'polar':
      return 'polar';
    default:
      throw new Error(`Unsupported webhook provider: ${raw}`);
  }
}

/**
 * Standard Webhooks (and Polar) `whsec_` keys carry base64 key material.
 * A raw non-prefixed secret is accepted verbatim as UTF-8 bytes.
 */
export function parseStandardWebhookKey(secret: string | undefined): Uint8Array | undefined {
  if (typeof secret !== 'string' || !secret) return;
  if (!secret.startsWith('whsec_')) return utf8(secret);
  const decoded = fromBase64(secret.slice(6));
  return decoded?.length ? decoded : undefined;
}

export function standardWebhookKey(secret: string): Uint8Array {
  const key = parseStandardWebhookKey(secret);
  if (!key) throw new Error(secret ? 'Invalid whsec_ secret: expected base64 key material' : 'Webhook signing secret is required');
  return key;
}

function rawSecretKey(secret: string): Uint8Array {
  if (typeof secret !== 'string' || secret.length === 0) throw new Error('Webhook signing secret is required');
  return utf8(secret);
}

function headerLookup(headers: Record<string, string | undefined> | Headers): (name: string) => string | null {
  if (typeof Headers !== 'undefined' && headers instanceof Headers) return (name) => headers.get(name);
  const record = headers as Record<string, string | undefined>;
  const lowered = new Map<string, string>();
  for (const [key, value] of Object.entries(record ?? {})) {
    if (typeof value === 'string') lowered.set(key.toLowerCase(), value);
  }
  return (name) => lowered.get(name.toLowerCase()) ?? null;
}

function timestampString(value: number | string | undefined): string {
  if (value === undefined) return String(DEFAULT_TIMESTAMP);
  if (typeof value === 'number') {
    if (!Number.isInteger(value) || value < 0) throw new Error('timestamp must be a non-negative integer');
    return String(value);
  }
  const trimmed = String(value).trim();
  if (!/^\d{1,12}$/.test(trimmed)) throw new Error('timestamp must be a non-negative integer');
  return trimmed;
}

export function signWebhook(input: SignWebhookInput): SignedWebhookVector {
  const provider = normalizeProvider(input.provider);
  const payload = toBytes(input.payload ?? '');
  const id = String(input.id ?? DEFAULT_WEBHOOK_ID).trim() || DEFAULT_WEBHOOK_ID;

  if (provider === 'standard' || provider === 'polar') {
    const timestamp = timestampString(input.timestamp);
    const key = standardWebhookKey(input.secret);
    const signature = toBase64(hmacSha256(key, concatBytes(`${id}.${timestamp}.`, payload)));
    const headers = {
      'webhook-id': id,
      'webhook-timestamp': timestamp,
      'webhook-signature': `v1,${signature}`,
    };
    return {
      product: 'webhooksec',
      provider,
      algorithm: 'HMAC-SHA256',
      header: 'webhook-signature',
      headers,
      signature: `v1,${signature}`,
      id,
      timestamp,
      payload_bytes: payload.length,
    };
  }

  if (provider === 'stripe') {
    const timestamp = timestampString(input.timestamp);
    const key = rawSecretKey(input.secret);
    const signature = toHex(hmacSha256(key, concatBytes(`${timestamp}.`, payload)));
    const headers = { 'Stripe-Signature': `t=${timestamp},v1=${signature}` };
    return {
      product: 'webhooksec',
      provider,
      algorithm: 'HMAC-SHA256',
      header: 'Stripe-Signature',
      headers,
      signature: `t=${timestamp},v1=${signature}`,
      id,
      timestamp,
      payload_bytes: payload.length,
    };
  }

  if (provider === 'github') {
    const key = rawSecretKey(input.secret);
    const signature = `sha256=${toHex(hmacSha256(key, payload))}`;
    const headers = { 'X-Hub-Signature-256': signature };
    return {
      product: 'webhooksec',
      provider,
      algorithm: 'HMAC-SHA256',
      header: 'X-Hub-Signature-256',
      headers,
      signature,
      id,
      payload_bytes: payload.length,
    };
  }

  if (provider === 'slack') {
    const timestamp = timestampString(input.timestamp);
    const key = rawSecretKey(input.secret);
    const signature = `v0=${toHex(hmacSha256(key, concatBytes(`v0:${timestamp}:`, payload)))}`;
    const headers = {
      'X-Slack-Request-Timestamp': timestamp,
      'X-Slack-Signature': signature,
    };
    return {
      product: 'webhooksec',
      provider,
      algorithm: 'HMAC-SHA256',
      header: 'X-Slack-Signature',
      headers,
      signature,
      id,
      timestamp,
      payload_bytes: payload.length,
    };
  }

  const key = rawSecretKey(input.secret);
  const signature = toBase64(hmacSha256(key, payload));
  const headers = { 'X-Shopify-Hmac-Sha256': signature };
  return {
    product: 'webhooksec',
    provider: 'shopify',
    algorithm: 'HMAC-SHA256',
    header: 'X-Shopify-Hmac-Sha256',
    headers,
    signature,
    id,
    payload_bytes: payload.length,
  };
}

function parseIntegerTimestamp(raw: string | null): number | null {
  if (!raw || !/^\d{1,12}$/.test(raw.trim())) return null;
  const value = Number(raw.trim());
  return Number.isSafeInteger(value) && value >= 0 ? value : null;
}

function timestampWithinWindow(
  timestamp: number | null,
  nowSeconds: number,
  toleranceSeconds: number,
): boolean {
  if (timestamp === null || !Number.isFinite(nowSeconds) || !Number.isFinite(toleranceSeconds)) return false;
  if (toleranceSeconds < 0 || toleranceSeconds > 86400) return false;
  return Math.abs(Math.floor(nowSeconds) - timestamp) <= toleranceSeconds;
}

function verifyStandardLike(
  provider: Provider,
  input: VerifyWebhookInput,
  get: (name: string) => string | null,
  toleranceSeconds: number,
): VerifyWebhookResult {
  const id = get('webhook-id');
  if (!id) return { valid: false, provider, reason: 'missing_webhook_id' };
  const maxLength = input.maxWebhookIdLength ?? MAX_WEBHOOK_ID_LENGTH;
  if (id.length > maxLength || /[\r\n\0]/.test(id)) return { valid: false, provider, reason: 'invalid_webhook_id' };

  const timestampRaw = get('webhook-timestamp');
  const timestamp = parseIntegerTimestamp(timestampRaw);
  if (timestamp === null) return { valid: false, provider, reason: 'invalid_timestamp' };
  const nowSeconds = input.now ?? Math.floor(Date.now() / 1000);
  if (!timestampWithinWindow(timestamp, nowSeconds, toleranceSeconds))
    return { valid: false, provider, reason: 'timestamp_outside_tolerance', timestamp };

  const signatureHeader = get('webhook-signature');
  if (!signatureHeader) return { valid: false, provider, reason: 'missing_signature', timestamp };
  const key = parseStandardWebhookKey(input.secret);
  if (!key) return { valid: false, provider, reason: 'invalid_secret', timestamp };
  const provided = signatureHeader.split(/\s+/).filter((part) => part.startsWith('v1,'));
  if (!provided.length) return { valid: false, provider, reason: 'missing_signature', timestamp };
  const mac = hmacSha256(key, concatBytes(`${id}.${timestampRaw}.`, input.payload ?? ''));
  const expected = utf8(`v1,${toBase64(mac)}`);
  for (const candidate of provided) {
    if (constantTimeEqual(candidate, expected)) return { valid: true, provider, timestamp };
  }
  return { valid: false, provider, reason: 'signature_mismatch', timestamp };
}

export function verifyWebhookSignature(input: VerifyWebhookInput): VerifyWebhookResult {
  let provider: Provider;
  try {
    provider = normalizeProvider(input.provider);
  } catch {
    return { valid: false, provider: 'standard', reason: 'unsupported_provider' };
  }
  const get = headerLookup(input.headers ?? {});
  const toleranceSeconds = input.toleranceSeconds ?? DEFAULT_TOLERANCE_SECONDS;
  const nowSeconds = input.now ?? Math.floor(Date.now() / 1000);
  if (provider === 'standard' || provider === 'polar') {
    return verifyStandardLike(provider, input, get, toleranceSeconds);
  }
  const payload = toBytes(input.payload ?? '');

  if (provider === 'stripe') {
    const header = get('stripe-signature');
    if (!header) return { valid: false, provider, reason: 'missing_signature' };
    let timestampRaw: string | null = null;
    const signatures: string[] = [];
    for (const part of header.split(',')) {
      const index = part.indexOf('=');
      if (index < 0) continue;
      const key = part.slice(0, index).trim();
      const value = part.slice(index + 1).trim();
      if (key === 't' && timestampRaw === null) timestampRaw = value;
      if (key === 'v1' && value) signatures.push(value);
    }
    const timestamp = parseIntegerTimestamp(timestampRaw);
    if (timestamp === null) return { valid: false, provider, reason: 'invalid_timestamp' };
    if (!timestampWithinWindow(timestamp, nowSeconds, toleranceSeconds))
      return { valid: false, provider, reason: 'timestamp_outside_tolerance', timestamp };
    if (!signatures.length) return { valid: false, provider, reason: 'missing_signature', timestamp };
    try {
      const expected = toHex(hmacSha256(rawSecretKey(input.secret), concatBytes(`${timestampRaw}.`, payload)));
      for (const candidate of signatures) {
        if (constantTimeEqual(candidate.toLowerCase(), expected))
          return { valid: true, provider, timestamp };
      }
      return { valid: false, provider, reason: 'signature_mismatch', timestamp };
    } catch {
      return { valid: false, provider, reason: 'invalid_secret', timestamp };
    }
  }

  if (provider === 'github') {
    const header = get('x-hub-signature-256');
    if (!header) return { valid: false, provider, reason: 'missing_signature' };
    if (!header.startsWith('sha256=')) return { valid: false, provider, reason: 'invalid_signature_format' };
    try {
      const expected = toHex(hmacSha256(rawSecretKey(input.secret), payload));
      const candidate = header.slice('sha256='.length).toLowerCase();
      return constantTimeEqual(candidate, expected)
        ? { valid: true, provider }
        : { valid: false, provider, reason: 'signature_mismatch' };
    } catch {
      return { valid: false, provider, reason: 'invalid_secret' };
    }
  }

  if (provider === 'slack') {
    const timestamp = parseIntegerTimestamp(get('x-slack-request-timestamp'));
    if (timestamp === null) return { valid: false, provider, reason: 'invalid_timestamp' };
    if (!timestampWithinWindow(timestamp, nowSeconds, toleranceSeconds))
      return { valid: false, provider, reason: 'timestamp_outside_tolerance', timestamp };
    const header = get('x-slack-signature');
    if (!header) return { valid: false, provider, reason: 'missing_signature', timestamp };
    if (!header.startsWith('v0=')) return { valid: false, provider, reason: 'invalid_signature_format', timestamp };
    try {
      const expected = `v0=${toHex(
        hmacSha256(rawSecretKey(input.secret), concatBytes(`v0:${timestamp}:`, payload)),
      )}`;
      return constantTimeEqual(header, expected)
        ? { valid: true, provider, timestamp }
        : { valid: false, provider, reason: 'signature_mismatch', timestamp };
    } catch {
      return { valid: false, provider, reason: 'invalid_secret', timestamp };
    }
  }

  const header = get('x-shopify-hmac-sha256');
  if (!header) return { valid: false, provider: 'shopify', reason: 'missing_signature' };
  try {
    const expected = toBase64(hmacSha256(rawSecretKey(input.secret), payload));
    return constantTimeEqual(header, expected)
      ? { valid: true, provider: 'shopify' }
      : { valid: false, provider: 'shopify', reason: 'signature_mismatch' };
  } catch {
    return { valid: false, provider: 'shopify', reason: 'invalid_secret' };
  }
}

export const sign = signWebhook;
export const verify = verifyWebhookSignature;
export const generateWebhookSignature = signWebhook;
export const generateWebhookVector = signWebhook;
export const generateSignature = signWebhook;
export const verifySignature = verifyWebhookSignature;
export { hmacSha256, toBytes };
