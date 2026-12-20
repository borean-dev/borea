import { githubDelivery, standardKey, stripeVerification } from './snippets.ts';

export const RULE_IDS = [
  'WH001',
  'WH002',
  'WH003',
  'WH004',
  'WH005',
  'WH006',
  'WH007',
  'WH008',
  'WH009',
  'WH010',
  'WH011',
  'WH012',
  'WH013',
  'WH014',
] as const;

export type RuleId = (typeof RULE_IDS)[number];
export type Severity = 'critical' | 'high' | 'medium' | 'low';

export interface RuleInfo {
  id: RuleId;
  slug: string;
  title: string;
  severity: Severity;
  cwe: string;
  summary: string;
  why: string;
  exploit: string;
  fix: string;
  fixCommand: string;
  language: 'ts' | 'py' | 'go';
  vulnerableCode: string;
  hardenedCode: string;
}

const R = (
  id: RuleId,
  slug: string,
  title: string,
  severity: Severity,
  cwe: string,
  summary: string,
  why: string,
  exploit: string,
  fix: string,
  vulnerableCode: string,
  hardenedCode: string,
  language: 'ts' | 'py' | 'go' = 'ts',
): RuleInfo => ({
  id,
  slug: `${id.toLowerCase()}-${slug}`,
  title,
  severity,
  cwe,
  summary,
  why,
  exploit,
  fix,
  fixCommand: `webhooksec check handler.ts --fail-on ${severity}`,
  language,
  vulnerableCode,
  hardenedCode,
});

export const rules: Record<RuleId, RuleInfo> = {
  WH001: R(
    'WH001',
    'non-constant-time-signature-comparison',
    'Non-constant-time signature comparison',
    'high',
    'CWE-208',
    'Compares an incoming webhook signature with ===, == or !== instead of timingSafeEqual / hmac.compare_digest.',
    'String equality short-circuits at the first differing byte. An attacker who can measure response timing over many requests can recover a valid MAC byte by byte.',
    'A forged request with a guessed prefix takes measurably longer when more leading bytes match the expected HMAC, eventually revealing the full signature without knowing the signing secret.',
    'Decode both signatures to equal-length buffers, reject length mismatches, then compare with crypto.timingSafeEqual in Node/Bun, hmac.compare_digest in Python or hmac.Equal in Go.',
    `const crypto = require('node:crypto');
const express = require('express');
const app = express();

app.post('/webhooks/github', express.raw({ type: 'application/json', limit: '256kb' }), (req, res) => {
  const provided = req.get('x-hub-signature-256') || '';
  const expected = 'sha256=' + crypto.createHmac('sha256', process.env.WEBHOOK_SECRET).update(req.body).digest('hex');
  if (provided === expected) {
    ${githubDelivery}
    if (processedEvents.has(eventId)) return res.sendStatus(200);
    processedEvents.add(eventId);
    return res.sendStatus(200);
  }
  return res.sendStatus(401);
});`,
    `const crypto = require('node:crypto');
const express = require('express');
const app = express();
const processedEvents = new Set();

app.post('/webhooks/github', express.raw({ type: 'application/json', limit: '256kb' }), (req, res) => {
  const provided = req.get('x-hub-signature-256') || '';
  const expected = 'sha256=' + crypto.createHmac('sha256', process.env.WEBHOOK_SECRET).update(req.body).digest('hex');
  const a = Buffer.from(provided, 'utf8');
  const b = Buffer.from(expected, 'utf8');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return res.sendStatus(401);
  ${githubDelivery}
  if (processedEvents.has(eventId)) return res.sendStatus(200);
  processedEvents.add(eventId);
  return res.sendStatus(200);
});`,
  ),

  WH002: R(
    'WH002',
    'json-reserialization-verification',
    'Verifies signature over re-serialized JSON',
    'critical',
    'CWE-345',
    'Verifies an HMAC over JSON.stringify(req.body) or json.dumps(parsed) instead of the exact raw request bytes.',
    'Parsing and re-serializing JSON changes whitespace, key order, unicode escapes and duplicate keys. The signature no longer commits to the bytes the provider signed, and equivalent JSON can be made to validate under attacker-controlled canonicalization.',
    'An attacker replays a valid JSON document with different whitespace or key ordering. If the handler re-serializes before checking the MAC, parsing discrepancies between proxy, framework and handler can bypass the signature check or create a signature oracle.',
    'Capture the raw request body with express.raw(), req.rawBody, rawBody in FastAPI or io.ReadAll in Go, and pass those exact bytes to HMAC verification before JSON.parse.',
    `const crypto = require('node:crypto');
const express = require('express');
const app = express();
app.use(express.json({ limit: '256kb' }));
const processedEvents = new Set();

app.post('/webhooks/standard', (req, res) => {
  const id = req.get('webhook-id') || '';
  if (id.length > 255) return res.sendStatus(400);
  const ts = req.get('webhook-timestamp') || '';
  if (Math.abs(Math.floor(Date.now() / 1000) - Number(ts)) > 300) return res.sendStatus(401);
  ${standardKey}
  const payload = JSON.stringify(req.body);
  const expected = crypto.createHmac('sha256', key).update(id + '.' + ts + '.' + payload).digest('base64');
  const provided = (req.get('webhook-signature') || '').replace(/^v1,/, '');
  const a = Buffer.from(provided);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return res.sendStatus(401);
  if (processedEvents.has(id)) return res.sendStatus(200);
  processedEvents.add(id);
  return res.sendStatus(200);
});`,
    `const crypto = require('node:crypto');
const express = require('express');
const app = express();
const processedEvents = new Set();

app.post('/webhooks/standard', express.json({
  limit: '256kb',
  verify: (req, _res, buf) => { req.rawBody = buf; },
}), (req, res) => {
  const id = req.get('webhook-id') || '';
  if (!id || id.length > 255) return res.sendStatus(400);
  const ts = req.get('webhook-timestamp') || '';
  if (!/^\\d+$/.test(ts) || Math.abs(Math.floor(Date.now() / 1000) - Number(ts)) > 300) return res.sendStatus(401);
  ${standardKey}
  const expected = crypto.createHmac('sha256', key).update(id + '.' + ts + '.').update(req.rawBody).digest('base64');
  const provided = (req.get('webhook-signature') || '').replace(/^v1,/, '');
  const a = Buffer.from(provided);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return res.sendStatus(401);
  if (processedEvents.has(id)) return res.sendStatus(200);
  processedEvents.add(id);
  return res.sendStatus(200);
});`,
  ),

  WH003: R(
    'WH003',
    'missing-signature-verification',
    'Missing signature verification on webhook route',
    'critical',
    'CWE-347',
    'A /webhook route accepts events without checking any signature at all.',
    'Any internet client can POST arbitrary JSON to an unauthenticated webhook endpoint. The receiver will treat forged payment, issue or subscription events as authentic.',
    'An attacker posts a fake invoice.paid or subscription.created event, granting a workspace a paid plan or triggering downstream refunds, messages and provisioning without control of the provider account.',
    'Verify the provider signature on every webhook request before parsing or acting on the event. Reject missing, malformed or mismatched signatures with 401.',
    `const express = require('express');
const app = express();
const processedEvents = new Set();

app.post('/webhook', express.json({ limit: '256kb' }), (req, res) => {
  const event = req.body;
  if (processedEvents.has(event.id)) return res.sendStatus(200);
  processedEvents.add(event.id);
  return res.sendStatus(200);
});`,
    `const crypto = require('node:crypto');
const express = require('express');
const app = express();
const processedEvents = new Set();

app.post('/webhook', express.raw({ type: 'application/json', limit: '256kb' }), (req, res) => {
  const provided = req.get('x-hub-signature-256') || '';
  const expected = 'sha256=' + crypto.createHmac('sha256', process.env.WEBHOOK_SECRET).update(req.body).digest('hex');
  const a = Buffer.from(provided, 'utf8');
  const b = Buffer.from(expected, 'utf8');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return res.sendStatus(401);
  ${githubDelivery}
  if (processedEvents.has(eventId)) return res.sendStatus(200);
  processedEvents.add(eventId);
  return res.sendStatus(200);
});`,
  ),

  WH004: R(
    'WH004',
    'weak-hash-algorithm',
    'Weak or deprecated webhook hash algorithm',
    'high',
    'CWE-327',
    'Uses SHA-1 or MD5, or trusts the legacy X-Hub-Signature header instead of X-Hub-Signature-256.',
    'SHA-1 and MD5 are collision-prone and deprecated for authentication. Providers still emit legacy headers for compatibility, but accepting them lets an attacker downgrade verification.',
    'A forged payload is crafted to collide under MD5/SHA-1 or is sent with only the legacy SHA-1 header, and the receiver accepts it because it never requires the modern SHA-256 signature.',
    'Require HMAC-SHA256 only. For GitHub read X-Hub-Signature-256 with the sha256= prefix; never fall back to X-Hub-Signature or MD5/SHA-1.',
    `const crypto = require('node:crypto');
const express = require('express');
const app = express();
const processedEvents = new Set();

app.post('/webhooks/github', express.raw({ type: 'application/json', limit: '256kb' }), (req, res) => {
  const provided = req.get('x-hub-signature-256') || '';
  const expected = 'sha1=' + crypto.createHmac('sha1', process.env.GITHUB_WEBHOOK_SECRET).update(req.body).digest('hex');
  const a = Buffer.from(provided, 'utf8');
  const b = Buffer.from(expected, 'utf8');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return res.sendStatus(401);
  ${githubDelivery}
  if (processedEvents.has(eventId)) return res.sendStatus(200);
  processedEvents.add(eventId);
  return res.sendStatus(200);
});`,
    `const crypto = require('node:crypto');
const express = require('express');
const app = express();
const processedEvents = new Set();

app.post('/webhooks/github', express.raw({ type: 'application/json', limit: '256kb' }), (req, res) => {
  const provided = req.get('x-hub-signature-256') || '';
  const expected = 'sha256=' + crypto.createHmac('sha256', process.env.GITHUB_WEBHOOK_SECRET).update(req.body).digest('hex');
  const a = Buffer.from(provided, 'utf8');
  const b = Buffer.from(expected, 'utf8');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return res.sendStatus(401);
  ${githubDelivery}
  if (processedEvents.has(eventId)) return res.sendStatus(200);
  processedEvents.add(eventId);
  return res.sendStatus(200);
});`,
  ),

  WH005: R(
    'WH005',
    'missing-timestamp-tolerance',
    'Missing replay timestamp tolerance window',
    'high',
    'CWE-294',
    'A timestamped webhook signature scheme is accepted without enforcing a +/-300 second replay window.',
    'Signed requests stay valid forever when the timestamp is not compared to the receiver clock. Anyone who captures one request can replay it later with a success-path response.',
    'An attacker captures a valid Stripe or Standard Webhooks request from logs, a proxy or a leak, then replays the same body and signature days later to trigger duplicate credits or fulfillment.',
    'Parse the signed timestamp as an integer, reject malformed values, and require Math.abs(nowSeconds - timestampSeconds) <= 300 before running HMAC verification.',
    `const crypto = require('node:crypto');
const express = require('express');
const app = express();
const processedEvents = new Set();

app.post('/webhooks/stripe', express.raw({ type: 'application/json', limit: '256kb' }), (req, res) => {
  ${stripeVerification(false)}
  const event = JSON.parse(req.body.toString('utf8'));
  if (processedEvents.has(event.id)) return res.sendStatus(200);
  processedEvents.add(event.id);
  return res.sendStatus(200);
});`,
    `const crypto = require('node:crypto');
const express = require('express');
const app = express();
const processedEvents = new Set();

app.post('/webhooks/stripe', express.raw({ type: 'application/json', limit: '256kb' }), (req, res) => {
  ${stripeVerification(true)}
  const event = JSON.parse(req.body.toString('utf8'));
  if (processedEvents.has(event.id)) return res.sendStatus(200);
  processedEvents.add(event.id);
  return res.sendStatus(200);
});`,
  ),

  WH006: R(
    'WH006',
    'missing-idempotency-deduplication',
    'Missing event-ID idempotency deduplication',
    'high',
    'CWE-837',
    'The handler never records processed event or webhook IDs, so duplicate deliveries run the side effect again.',
    'Webhook providers retry on timeouts and deliver at least once. Without idempotency, a replay or provider retry credits an account, sends an email or grants access twice.',
    'An attacker or a flaky network causes the same valid signed event to arrive twice. A double-credit bug turns one payment into two subscription periods or two refunds.',
    'Deduplicate by the provider event ID or webhook-id in a durable unique store before applying side effects, and return 200 for duplicates.',
    `const crypto = require('node:crypto');
const express = require('express');
const app = express();

app.post('/webhooks/github', express.raw({ type: 'application/json', limit: '256kb' }), (req, res) => {
  const provided = req.get('x-hub-signature-256') || '';
  const expected = 'sha256=' + crypto.createHmac('sha256', process.env.GITHUB_WEBHOOK_SECRET).update(req.body).digest('hex');
  const a = Buffer.from(provided, 'utf8');
  const b = Buffer.from(expected, 'utf8');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return res.sendStatus(401);
  const event = JSON.parse(req.body.toString('utf8'));
  if (event.action === 'opened') console.log('issue opened', event.issue.number);
  return res.sendStatus(200);
});`,
    `const crypto = require('node:crypto');
const express = require('express');
const app = express();
const processedEvents = new Set();

app.post('/webhooks/github', express.raw({ type: 'application/json', limit: '256kb' }), (req, res) => {
  const provided = req.get('x-hub-signature-256') || '';
  const expected = 'sha256=' + crypto.createHmac('sha256', process.env.GITHUB_WEBHOOK_SECRET).update(req.body).digest('hex');
  const a = Buffer.from(provided, 'utf8');
  const b = Buffer.from(expected, 'utf8');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return res.sendStatus(401);
  const event = JSON.parse(req.body.toString('utf8'));
  ${githubDelivery}
  if (processedEvents.has(eventId)) return res.sendStatus(200);
  processedEvents.add(eventId);
  if (event.action === 'opened') console.log('issue opened', event.issue.number);
  return res.sendStatus(200);
});`,
  ),

  WH007: R(
    'WH007',
    'hardcoded-signing-secret',
    'Hardcoded webhook signing secret in source',
    'critical',
    'CWE-798',
    'A webhook signing secret or HMAC key is embedded as a string literal in source code.',
    'Secrets committed to source, container images, client bundles or CI logs can be read by anyone with repository access or a leaked artifact.',
    'An attacker reads the hardcoded HMAC key from a public repository or bundled JavaScript, signs any webhook payload they want, and the receiver accepts it as authentic.',
    'Load the secret from a secret manager or environment variable at runtime, fail closed when it is absent, and rotate any secret that was ever committed.',
    `const crypto = require('node:crypto');
const express = require('express');
const app = express();
const processedEvents = new Set();

app.post('/webhooks/github', express.raw({ type: 'application/json', limit: '256kb' }), (req, res) => {
  const signingSecret = 'gh_secret_4f9c2b7a1d8e6f0a3b5c7d9e1f2a4b6c';
  const provided = req.get('x-hub-signature-256') || '';
  const expected = 'sha256=' + crypto.createHmac('sha256', signingSecret).update(req.body).digest('hex');
  const a = Buffer.from(provided, 'utf8');
  const b = Buffer.from(expected, 'utf8');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return res.sendStatus(401);
  ${githubDelivery}
  if (processedEvents.has(eventId)) return res.sendStatus(200);
  processedEvents.add(eventId);
  return res.sendStatus(200);
});`,
    `const crypto = require('node:crypto');
const express = require('express');
const app = express();
const processedEvents = new Set();

app.post('/webhooks/github', express.raw({ type: 'application/json', limit: '256kb' }), (req, res) => {
  const signingSecret = process.env.GITHUB_WEBHOOK_SECRET;
  if (!signingSecret) return res.sendStatus(500);
  const provided = req.get('x-hub-signature-256') || '';
  const expected = 'sha256=' + crypto.createHmac('sha256', signingSecret).update(req.body).digest('hex');
  const a = Buffer.from(provided, 'utf8');
  const b = Buffer.from(expected, 'utf8');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return res.sendStatus(401);
  ${githubDelivery}
  if (processedEvents.has(eventId)) return res.sendStatus(200);
  processedEvents.add(eventId);
  return res.sendStatus(200);
});`,
  ),

  WH008: R(
    'WH008',
    'whsec-not-base64-decoded',
    'whsec_ secret not base64-decoded or failing open on empty secret',
    'high',
    'CWE-287',
    'Uses a whsec_ Standard Webhooks secret as raw text instead of decoding its base64 key, or falls back to an empty secret.',
    'Standard Webhooks and Polar prefix base64-encoded HMAC keys with whsec_. Using the prefixed string as key bytes breaks interoperability and can silently verify against the wrong key; a blank fallback lets anyone compute a valid MAC with an empty key.',
    'An attacker sees the receiver falls back to an empty secret when the env var is missing and signs a request with HMAC key "". Alternatively, raw-prefix handling rejects legitimate requests and pushes operators to disable verification.',
    'Reject missing or empty keys. Only for Standard Webhooks and Polar, decode whsec_ suffixes as strict base64 and reject invalid keys. Use raw UTF-8 for unprefixed secrets and for Stripe, even with a whsec_ prefix.',
    `const crypto = require('node:crypto');
const express = require('express');
const app = express();
const processedEvents = new Set();

app.post('/webhooks/standard', express.raw({ type: 'application/json', limit: '256kb' }), (req, res) => {
  const id = req.get('webhook-id') || '';
  if (id.length > 255) return res.sendStatus(400);
  const ts = req.get('webhook-timestamp') || '';
  if (Math.abs(Math.floor(Date.now() / 1000) - Number(ts)) > 300) return res.sendStatus(401);
  const secret = process.env.WEBHOOK_SECRET || '';
  const expected = crypto.createHmac('sha256', secret).update(id + '.' + ts + '.').update(req.body).digest('base64');
  const provided = (req.get('webhook-signature') || '').replace(/^v1,/, '');
  const a = Buffer.from(provided, 'utf8');
  const b = Buffer.from(expected, 'utf8');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return res.sendStatus(401);
  if (processedEvents.has(id)) return res.sendStatus(200);
  processedEvents.add(id);
  return res.sendStatus(200);
});`,
    `const crypto = require('node:crypto');
const express = require('express');
const app = express();
const processedEvents = new Set();

app.post('/webhooks/standard', express.raw({ type: 'application/json', limit: '256kb' }), (req, res) => {
  const id = req.get('webhook-id') || '';
  if (!id || id.length > 255) return res.sendStatus(400);
  const ts = req.get('webhook-timestamp') || '';
  if (!/^\\d+$/.test(ts) || Math.abs(Math.floor(Date.now() / 1000) - Number(ts)) > 300) return res.sendStatus(401);
  ${standardKey}
  const expected = crypto.createHmac('sha256', key).update(id + '.' + ts + '.').update(req.body).digest('base64');
  const provided = (req.get('webhook-signature') || '').replace(/^v1,/, '');
  const a = Buffer.from(provided, 'utf8');
  const b = Buffer.from(expected, 'utf8');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return res.sendStatus(401);
  if (processedEvents.has(id)) return res.sendStatus(200);
  processedEvents.add(id);
  return res.sendStatus(200);
});`,
  ),

  WH009: R(
    'WH009',
    'missing-body-size-limit',
    'Missing request body size limit before raw body read',
    'medium',
    'CWE-400',
    'Reads a raw webhook body without an explicit byte limit, exposing the receiver to memory exhaustion.',
    'Webhook routes are unauthenticated until the body is read. Buffering an unbounded or huge body can exhaust memory and block other requests.',
    'An attacker sends a multi-gigabyte POST with a valid-looking content type. The framework allocates the whole body before signature verification ever runs, causing an out-of-memory crash.',
    'Set an explicit body limit (for example express.raw({ limit: "256kb" })), cap Content-Length and validate the actual buffer length before HMAC or JSON parsing.',
    `const crypto = require('node:crypto');
const express = require('express');
const app = express();
const processedEvents = new Set();

app.post('/webhooks/github', express.raw({ type: 'application/json' }), (req, res) => {
  const provided = req.get('x-hub-signature-256') || '';
  const expected = 'sha256=' + crypto.createHmac('sha256', process.env.WEBHOOK_SECRET).update(req.body).digest('hex');
  const a = Buffer.from(provided, 'utf8');
  const b = Buffer.from(expected, 'utf8');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return res.sendStatus(401);
  ${githubDelivery}
  if (processedEvents.has(eventId)) return res.sendStatus(200);
  processedEvents.add(eventId);
  return res.sendStatus(200);
});`,
    `const crypto = require('node:crypto');
const express = require('express');
const app = express();
const processedEvents = new Set();

app.post('/webhooks/github', express.raw({ type: 'application/json', limit: '256kb' }), (req, res) => {
  if (!Buffer.isBuffer(req.body) || req.body.length > 256 * 1024) return res.sendStatus(413);
  const provided = req.get('x-hub-signature-256') || '';
  const expected = 'sha256=' + crypto.createHmac('sha256', process.env.WEBHOOK_SECRET).update(req.body).digest('hex');
  const a = Buffer.from(provided, 'utf8');
  const b = Buffer.from(expected, 'utf8');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return res.sendStatus(401);
  ${githubDelivery}
  if (processedEvents.has(eventId)) return res.sendStatus(200);
  processedEvents.add(eventId);
  return res.sendStatus(200);
});`,
  ),

  WH010: R(
    'WH010',
    'callback-url-ssrf',
    'Untrusted event callback URL fetched without allowlist (SSRF)',
    'critical',
    'CWE-918',
    'Fetches a redirect, callback or webhook URL taken from webhook event JSON without validating it against an allowlist.',
    'Event fields are attacker-controlled once a provider account, test event or partner integration is compromised. Server-side fetches to those URLs can reach internal metadata, admin panels and localhost services.',
    'An attacker sends an event whose data.callback_url is http://169.254.169.254/latest/meta-data/iam/security-credentials/. The handler fetches it after verification and leaks cloud credentials in a follow-up request or error log.',
    'Never fetch payload URLs directly. Parse them, require https, resolve and compare the hostname against a strict allowlist, block private and link-local IPs, and avoid automatic redirects.',
    `const crypto = require('node:crypto');
const express = require('express');
const app = express();
const processedEvents = new Set();

app.post('/webhooks/stripe', express.raw({ type: 'application/json', limit: '256kb' }), async (req, res) => {
  ${stripeVerification(true)}
  const event = JSON.parse(req.body.toString('utf8'));
  if (processedEvents.has(event.id)) return res.sendStatus(200);
  processedEvents.add(event.id);
  await fetch(event.data.callback_url);
  return res.sendStatus(200);
});`,
    `const crypto = require('node:crypto');
const express = require('express');
const app = express();
const processedEvents = new Set();
const ALLOWED_HOSTS = new Set(['hooks.example.com']);

app.post('/webhooks/stripe', express.raw({ type: 'application/json', limit: '256kb' }), async (req, res) => {
  ${stripeVerification(true)}
  const event = JSON.parse(req.body.toString('utf8'));
  if (processedEvents.has(event.id)) return res.sendStatus(200);
  processedEvents.add(event.id);
  res.sendStatus(202);
  const target = new URL(event.data.callback_url);
  if (target.protocol !== 'https:' || !ALLOWED_HOSTS.has(target.hostname)) return;
  await fetch(target, { redirect: 'error' });
});`,
  ),

  WH011: R(
    'WH011',
    'webhook-id-length-cap',
    'Webhook-ID length not capped before HMAC',
    'medium',
    'CWE-400',
    'Concatenates an unbounded webhook-id header into the HMAC input without enforcing the 255-character Standard Webhooks limit.',
    'Standard Webhooks limits webhook-id to 255 characters. Hashing huge attacker-controlled headers wastes CPU and can produce mismatched canonicalization between proxy and handler.',
    'An attacker opens a valid signature header and sends megabyte-long webhook-id values repeatedly, forcing expensive HMAC computations over attacker-sized buffers on every request.',
    'Reject requests before HMAC when webhook-id is empty, contains control characters, or exceeds 255 bytes. Do not truncate silently.',
    `const crypto = require('node:crypto');
const express = require('express');
const app = express();
const processedEvents = new Set();

app.post('/webhooks/standard', express.raw({ type: 'application/json', limit: '256kb' }), (req, res) => {
  const id = req.get('webhook-id') || '';
  const ts = req.get('webhook-timestamp') || '';
  if (!/^\\d+$/.test(ts) || Math.abs(Math.floor(Date.now() / 1000) - Number(ts)) > 300) return res.sendStatus(401);
  ${standardKey}
  const expected = crypto.createHmac('sha256', key).update(id + '.' + ts + '.').update(req.body).digest('base64');
  const a = Buffer.from((req.get('webhook-signature') || '').replace(/^v1,/, ''), 'utf8');
  const b = Buffer.from(expected, 'utf8');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return res.sendStatus(401);
  if (processedEvents.has(id)) return res.sendStatus(200);
  processedEvents.add(id);
  return res.sendStatus(200);
});`,
    `const crypto = require('node:crypto');
const express = require('express');
const app = express();
const processedEvents = new Set();

app.post('/webhooks/standard', express.raw({ type: 'application/json', limit: '256kb' }), (req, res) => {
  const id = req.get('webhook-id') || '';
  if (!id || id.length > 255 || /[\\r\\n\\0]/.test(id)) return res.sendStatus(400);
  const ts = req.get('webhook-timestamp') || '';
  if (!/^\\d+$/.test(ts) || Math.abs(Math.floor(Date.now() / 1000) - Number(ts)) > 300) return res.sendStatus(401);
  ${standardKey}
  const expected = crypto.createHmac('sha256', key).update(id + '.' + ts + '.').update(req.body).digest('base64');
  const a = Buffer.from((req.get('webhook-signature') || '').replace(/^v1,/, ''), 'utf8');
  const b = Buffer.from(expected, 'utf8');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return res.sendStatus(401);
  if (processedEvents.has(id)) return res.sendStatus(200);
  processedEvents.add(id);
  return res.sendStatus(200);
});`,
  ),

  WH012: R(
    'WH012',
    'sync-work-timeout-storm',
    'Synchronous heavy work or unbounded retries before 2xx ACK',
    'medium',
    'CWE-400',
    'Runs blocking work or long retry loops inside the webhook request before acknowledging with 2xx.',
    'Providers time out around 5-30 seconds and retry aggressively. Synchronous work or unbounded retries inside the handler multiply load, starve the event loop and trigger a timeout storm.',
    'Every delivery triggers execSync or an unbounded retry loop; the provider never receives a prompt 2xx, so it retries the same event while workers pile up and the queue melts down.',
    'Verify the signature, enqueue the event durably, return 2xx immediately, and process asynchronously with bounded attempts and a dead-letter path. Never call blocking APIs in the request path.',
    `const crypto = require('node:crypto');
const { execSync } = require('node:child_process');
const express = require('express');
const app = express();
const processedEvents = new Set();

app.post('/webhooks/github', express.raw({ type: 'application/json', limit: '256kb' }), (req, res) => {
  const provided = req.get('x-hub-signature-256') || '';
  const expected = 'sha256=' + crypto.createHmac('sha256', process.env.GITHUB_WEBHOOK_SECRET).update(req.body).digest('hex');
  const a = Buffer.from(provided, 'utf8');
  const b = Buffer.from(expected, 'utf8');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return res.sendStatus(401);
  const event = JSON.parse(req.body.toString('utf8'));
  ${githubDelivery}
  if (processedEvents.has(eventId)) return res.sendStatus(200);
  processedEvents.add(eventId);
  execSync('sleep 5');
  return res.sendStatus(200);
});`,
    `const crypto = require('node:crypto');
const express = require('express');
const app = express();
const processedEvents = new Set();
const queue = [];

app.post('/webhooks/github', express.raw({ type: 'application/json', limit: '256kb' }), (req, res) => {
  const provided = req.get('x-hub-signature-256') || '';
  const expected = 'sha256=' + crypto.createHmac('sha256', process.env.GITHUB_WEBHOOK_SECRET).update(req.body).digest('hex');
  const a = Buffer.from(provided, 'utf8');
  const b = Buffer.from(expected, 'utf8');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return res.sendStatus(401);
  const event = JSON.parse(req.body.toString('utf8'));
  ${githubDelivery}
  if (processedEvents.has(eventId)) return res.sendStatus(200);
  processedEvents.add(eventId);
  queue.push(event);
  setImmediate(() => void drainQueue());
  return res.sendStatus(202);
});

async function drainQueue() {
  while (queue.length) {
    const event = queue.shift();
    try {
      await processEvent(event);
    } catch (err) {
      console.error('event processing failed', event.id);
    }
  }
}`,
  ),

  WH013: R(
    'WH013',
    'insecure-outbound-webhook-url',
    'Outbound webhook destination is not HTTPS/TLS',
    'high',
    'CWE-319',
    'Sends webhook notifications or callbacks to a plain http:// destination.',
    'Plain HTTP exposes payloads, signatures and any bearer tokens to network attackers and man-in-the-middle modification.',
    'An attacker on the path intercepts an outbound webhook signed with provider metadata, reads customer data or rewrites the callback to trigger a second internal action.',
    'Require https:// for every outbound webhook destination, reject redirects to http, and pin or validate hostnames before sending.',
    `const crypto = require('node:crypto');
const express = require('express');
const app = express();
const processedEvents = new Set();

app.post('/webhooks/github', express.raw({ type: 'application/json', limit: '256kb' }), async (req, res) => {
  const provided = req.get('x-hub-signature-256') || '';
  const expected = 'sha256=' + crypto.createHmac('sha256', process.env.GITHUB_WEBHOOK_SECRET).update(req.body).digest('hex');
  const a = Buffer.from(provided, 'utf8');
  const b = Buffer.from(expected, 'utf8');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return res.sendStatus(401);
  const event = JSON.parse(req.body.toString('utf8'));
  ${githubDelivery}
  if (processedEvents.has(eventId)) return res.sendStatus(200);
  processedEvents.add(eventId);
  const destination = 'http://hooks.example.com/notify';
  await fetch(destination, { method: 'POST', body: JSON.stringify(event) });
  return res.sendStatus(200);
});`,
    `const crypto = require('node:crypto');
const express = require('express');
const app = express();
const processedEvents = new Set();

app.post('/webhooks/github', express.raw({ type: 'application/json', limit: '256kb' }), async (req, res) => {
  const provided = req.get('x-hub-signature-256') || '';
  const expected = 'sha256=' + crypto.createHmac('sha256', process.env.GITHUB_WEBHOOK_SECRET).update(req.body).digest('hex');
  const a = Buffer.from(provided, 'utf8');
  const b = Buffer.from(expected, 'utf8');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return res.sendStatus(401);
  const event = JSON.parse(req.body.toString('utf8'));
  ${githubDelivery}
  if (processedEvents.has(eventId)) return res.sendStatus(200);
  processedEvents.add(eventId);
  const destination = 'https://hooks.example.com/notify';
  if (!destination.startsWith('https://')) return res.sendStatus(500);
  await fetch(destination, { method: 'POST', body: JSON.stringify(event), redirect: 'error' });
  return res.sendStatus(200);
});`,
  ),

  WH014: R(
    'WH014',
    'sensitive-logging',
    'Logs raw webhook signature or signing secret',
    'high',
    'CWE-532',
    'Writes raw webhook signatures, HMAC values or signing secrets to console or application logs.',
    'Signatures and secrets in logs leak to log aggregation systems, support exports and CI output. Anyone with log read access can replay signed requests or forge new ones if the secret itself is logged.',
    'An attacker with read access to an observability dashboard finds a recently logged Stripe-Signature or webhook-signature header and replays it within the tolerance window, or extracts the signing secret from a debug line.',
    'Never log signature headers or secret values. Log only event IDs, provider names, status codes and redacted fingerprints; scrub logs at the logger boundary.',
    `const crypto = require('node:crypto');
const express = require('express');
const app = express();
const processedEvents = new Set();

app.post('/webhooks/standard', express.raw({ type: 'application/json', limit: '256kb' }), (req, res) => {
  const id = req.get('webhook-id') || '';
  if (!id || id.length > 255) return res.sendStatus(400);
  const ts = req.get('webhook-timestamp') || '';
  if (!/^\\d+$/.test(ts) || Math.abs(Math.floor(Date.now() / 1000) - Number(ts)) > 300) return res.sendStatus(401);
  ${standardKey}
  const signature = req.get('webhook-signature') || '';
  const expected = crypto.createHmac('sha256', key).update(id + '.' + ts + '.').update(req.body).digest('base64');
  const a = Buffer.from(signature.replace(/^v1,/, ''), 'utf8');
  const b = Buffer.from(expected, 'utf8');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return res.sendStatus(401);
  console.log('verified webhook signature:', signature);
  if (processedEvents.has(id)) return res.sendStatus(200);
  processedEvents.add(id);
  return res.sendStatus(200);
});`,
    `const crypto = require('node:crypto');
const express = require('express');
const app = express();
const processedEvents = new Set();

app.post('/webhooks/standard', express.raw({ type: 'application/json', limit: '256kb' }), (req, res) => {
  const id = req.get('webhook-id') || '';
  if (!id || id.length > 255) return res.sendStatus(400);
  const ts = req.get('webhook-timestamp') || '';
  if (!/^\\d+$/.test(ts) || Math.abs(Math.floor(Date.now() / 1000) - Number(ts)) > 300) return res.sendStatus(401);
  ${standardKey}
  const signature = req.get('webhook-signature') || '';
  const expected = crypto.createHmac('sha256', key).update(id + '.' + ts + '.').update(req.body).digest('base64');
  const a = Buffer.from(signature.replace(/^v1,/, ''), 'utf8');
  const b = Buffer.from(expected, 'utf8');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return res.sendStatus(401);
  console.log('verified webhook event', id);
  if (processedEvents.has(id)) return res.sendStatus(200);
  processedEvents.add(id);
  return res.sendStatus(200);
});`,
  ),
};

export const ruleList: RuleInfo[] = RULE_IDS.map((id) => rules[id]);

export function rulePath(id: RuleId | string): string {
  const key = String(id).toUpperCase() as RuleId;
  const rule = rules[key];
  return rule ? `/rules/${rule.slug}` : `/rules/${String(id).toLowerCase()}`;
}

export function getRule(id: string): RuleInfo | undefined {
  const key = id.toUpperCase() as RuleId;
  if (rules[key]) return rules[key];
  return ruleList.find((rule) => rule.slug === id);
}

export {
  auditWebhookHandler,
  auditSource,
  analyzeWebhookHandler,
  analyze,
} from './analyzer.ts';
export type { Finding, Report, ReportSummary, ReportFix, AuditOptions, Language } from './analyzer.ts';

export const ruleSamples = Object.fromEntries(
  ruleList.map((rule) => [
    rule.id,
    {
      code: rule.vulnerableCode,
      source: rule.vulnerableCode,
      handler: rule.vulnerableCode,
      vulnerable: rule.vulnerableCode,
      hardened: rule.hardenedCode,
      filename: `${rule.id.toLowerCase()}-handler.ts`,
      intro: `This synthetic ${rule.language} handler triggers ${rule.id} only: ${rule.summary}`,
      fixExample: rule.hardenedCode,
    },
  ]),
) as Record<RuleId, { code: string; source: string; handler: string; vulnerable: string; hardened: string; filename: string; intro: string; fixExample: string }>;
