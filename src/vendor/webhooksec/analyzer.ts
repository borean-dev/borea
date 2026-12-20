import { RULE_IDS, rules, type RuleId, type Severity } from './rules.ts';
import { githubDelivery, standardKey, stripeVerification } from './snippets.ts';

export type Language = 'ts' | 'js' | 'python' | 'go' | 'json';

export interface Finding {
  rule: RuleId;
  ruleId: RuleId;
  slug: string;
  title: string;
  severity: Severity;
  cwe: string;
  message: string;
  file: string;
  line: number;
  column: number;
  location: string;
  evidence: string;
  exploit: string;
  remediation: string;
  fix: string;
}

export interface ReportSummary {
  total: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  rules: RuleId[];
}

export interface ReportFix {
  rule: RuleId;
  title: string;
  fix: string;
  command: string;
}

export interface Report {
  product: 'webhooksec';
  version: '1.0.0';
  filename: string;
  language: Language;
  rulesChecked: 14;
  findings: Finding[];
  byRule: Partial<Record<RuleId, number>>;
  summary: ReportSummary;
  fixes: ReportFix[];
  score: number;
  hardenedPatch: string;
  hardened: string;
}

export interface AuditOptions {
  filename?: string;
  language?: Language;
}

const HARDENED_STANDARD_PATCH = `import crypto from 'node:crypto';
import express from 'express';

const app = express();
const processedEvents = new Map();
const MAX_BODY = 256 * 1024;
const TOLERANCE_SECONDS = 300;

app.post(
  '/webhooks/standard',
  express.raw({ type: 'application/json', limit: MAX_BODY }),
  (req, res) => {
    const rawBody = Buffer.isBuffer(req.body) ? req.body : Buffer.alloc(0);
    if (rawBody.length === 0 || rawBody.length > MAX_BODY) return res.sendStatus(413);

    const id = req.get('webhook-id') ?? '';
    if (!id || id.length > 255 || /[\\r\\n\\0]/.test(id)) return res.sendStatus(400);

    const timestamp = req.get('webhook-timestamp') ?? '';
    if (!/^\\d{1,12}$/.test(timestamp)) return res.sendStatus(400);
    if (Math.abs(Math.floor(Date.now() / 1000) - Number(timestamp)) > TOLERANCE_SECONDS)
      return res.sendStatus(401);

    ${standardKey.replaceAll('\n', '\n  ')}

    const expected = crypto
      .createHmac('sha256', key)
      .update(id + '.' + timestamp + '.')
      .update(rawBody)
      .digest('base64');
    const candidates = (req.get('webhook-signature') ?? '')
      .split(' ')
      .filter((part) => part.startsWith('v1,'))
      .map((part) => part.slice(3));
    const expectedBytes = Buffer.from(expected, 'utf8');
    const valid = candidates.some((candidate) => {
      const bytes = Buffer.from(candidate, 'utf8');
      return bytes.length === expectedBytes.length && crypto.timingSafeEqual(bytes, expectedBytes);
    });
    if (!valid) return res.sendStatus(401);

    if (processedEvents.has(id)) return res.sendStatus(200);
    processedEvents.set(id, Date.now());
    res.sendStatus(202); // ACK first; enqueue durable background processing.
  },
);`;

const HARDENED_STRIPE_PATCH = `import crypto from 'node:crypto';
import express from 'express';

const app = express();
const rawBody = express.raw({ type: 'application/json', limit: '256kb' });
const processedEvents = new Map();

app.post('/webhooks/stripe', rawBody, (req, res) => {
  ${stripeVerification(true)}
  const event = JSON.parse(req.body.toString('utf8'));
  if (processedEvents.has(event.id)) return res.sendStatus(200);
  processedEvents.set(event.id, Date.now());
  res.sendStatus(202); // ACK before asynchronous, allowlisted work.
});`;

const HARDENED_GITHUB_PATCH = `import crypto from 'node:crypto';
import express from 'express';

const app = express();
const processedEvents = new Map();

app.post('/webhooks/github', express.raw({ type: 'application/json', limit: '256kb' }), (req, res) => {
  const secret = process.env.GITHUB_WEBHOOK_SECRET;
  if (!secret) return res.sendStatus(500);
  const payload = Buffer.isBuffer(req.body) ? req.body : Buffer.alloc(0);
  const expected = 'sha256=' + crypto.createHmac('sha256', secret).update(payload).digest('hex');
  const provided = req.get('x-hub-signature-256') ?? '';
  const a = Buffer.from(provided, 'utf8');
  const b = Buffer.from(expected, 'utf8');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return res.sendStatus(401);

  ${githubDelivery}
  if (processedEvents.has(eventId)) return res.sendStatus(200);
  processedEvents.set(eventId, Date.now());
  res.sendStatus(202); // ACK first; process asynchronously with bounded retries.
});`;

function hardenedPatchFor(provider: string): string {
  if (provider === 'stripe') return HARDENED_STRIPE_PATCH;
  if (provider === 'github' || provider === 'shopify') return HARDENED_GITHUB_PATCH;
  return HARDENED_STANDARD_PATCH;
}

function detectLanguage(filename: string, source: string): Language {
  const lower = filename.toLowerCase();
  if (lower.endsWith('.json')) return 'json';
  const trimmed = source.trim();
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    try {
      const parsed = JSON.parse(trimmed);
      if (parsed && typeof parsed === 'object') return 'json';
    } catch {
      // Fall through to source heuristics.
    }
  }
  if (lower.endsWith('.py')) return 'python';
  if (lower.endsWith('.go')) return 'go';
  if (lower.endsWith('.ts') || lower.endsWith('.tsx')) return 'ts';
  if (lower.endsWith('.js') || lower.endsWith('.jsx') || lower.endsWith('.mjs') || lower.endsWith('.cjs'))
    return 'js';
  if (/^[ \t]*package\s+\w+/m.test(source) || /\bfunc\s+\w+\s*\(/.test(source)) return 'go';
  if (/^[ \t]*(?:from\s+\w+\s+import|import\s+\w+|def\s+\w+\s*\()/m.test(source)) return 'python';
  return 'ts';
}

/** Replace comments with spaces while preserving offsets and line numbers. */
function maskComments(source: string, language: Language): string {
  if (language === 'json') return source;
  const out = source.split('');
  let i = 0;
  const n = source.length;
  const blank = (from: number, to: number) => {
    for (let j = from; j < to; j++) if (out[j] !== '\n' && out[j] !== '\r') out[j] = ' ';
  };
  if (language === 'python') {
    while (i < n) {
      const ch = source[i];
      if (ch === '#') {
        const start = i;
        while (i < n && source[i] !== '\n') i++;
        blank(start, i);
        continue;
      }
      if (ch === "'" || ch === '"') {
        const triple = source.slice(i, i + 3) === ch.repeat(3);
        const quote = triple ? ch.repeat(3) : ch;
        i += quote.length;
        while (i < n) {
          if (source[i] === '\\') {
            i += 2;
            continue;
          }
          if (source.slice(i, i + quote.length) === quote) {
            i += quote.length;
            break;
          }
          i++;
        }
        continue;
      }
      i++;
    }
    return out.join('');
  }
  while (i < n) {
    const ch = source[i];
    const next = source[i + 1];
    if (ch === '/' && next === '/') {
      const start = i;
      while (i < n && source[i] !== '\n') i++;
      blank(start, i);
      continue;
    }
    if (ch === '/' && next === '*') {
      const start = i;
      i += 2;
      while (i < n && !(source[i] === '*' && source[i + 1] === '/')) i++;
      i = Math.min(n, i + 2);
      blank(start, i);
      continue;
    }
    if (ch === "'" || ch === '"' || ch === '`') {
      const quote = ch;
      i++;
      while (i < n) {
        if (source[i] === '\\') {
          i += 2;
          continue;
        }
        if (source[i] === quote) {
          i++;
          break;
        }
        i++;
      }
      continue;
    }
    i++;
  }
  return out.join('');
}

function firstMatchIndex(text: string, regex: RegExp): number {
  regex.lastIndex = 0;
  const match = regex.exec(text);
  return match ? match.index : -1;
}

interface Builder {
  filename: string;
  language: Language;
  masked: string;
  starts: number[];
  findings: Finding[];
  add(ruleId: RuleId, index: number, message?: string): void;
  addLine(ruleId: RuleId, row: number, offset: number, message?: string): void;
}

function createBuilder(source: string, language: Language, filename: string): Builder {
  const masked = maskComments(source, language);
  const starts = [0];
  for (let i = masked.indexOf('\n'); i >= 0; i = masked.indexOf('\n', i + 1)) starts.push(i + 1);
  const seen = new Set<string>();
  const builder: Builder = {
    filename,
    language,
    masked,
    starts,
    findings: [],
    add(ruleId, index, message) {
      let lo = 0;
      let hi = starts.length;
      while (lo + 1 < hi) {
        const mid = (lo + hi) >>> 1;
        if (starts[mid] <= index) lo = mid;
        else hi = mid;
      }
      builder.addLine(ruleId, lo, index - starts[lo], message);
    },
    addLine(ruleId, row, offset, message) {
      const key = `${ruleId}:${row}`;
      if (seen.has(key)) return;
      seen.add(key);
      const rule = rules[ruleId];
      const line = row + 1;
      const column = offset + 1;
      const text = masked.slice(starts[row], starts[row + 1]);
      // Omit sensitive lines for *every* finding, even one emitted before WH007.
      // Never clip a literal before deciding whether the line is safe to show.
      const sensitive = ruleId === 'WH007' || /secret|key|token|password|whsec_|createHmac|hmac\.new|\|\||\?\?/i.test(text) ||
        (language === 'json' && !/^\s*"[\w-]+"\s*:\s*(?:true|false|null|\d+),?\s*$/.test(text));
      const evidence = sensitive ? '[REDACTED]' : text.trim().slice(0, 240);
      builder.findings.push({
        rule: rule.id,
        ruleId: rule.id,
        slug: rule.slug,
        title: rule.title,
        severity: rule.severity,
        cwe: rule.cwe,
        message: message ?? rule.summary,
        file: filename,
        line,
        column,
        location: `${filename}:${line}:${column}`,
        evidence,
        exploit: rule.exploit,
        remediation: rule.fix,
        fix: rule.fix,
      });
    },
  };
  return builder;
}

function finalize(builder: Builder, hardenedPatch = HARDENED_STANDARD_PATCH): Report {
  const findings = builder.findings.sort((a, b) => a.line - b.line || a.rule.localeCompare(b.rule));
  const byRule: Partial<Record<RuleId, number>> = {};
  for (const finding of findings) byRule[finding.rule] = (byRule[finding.rule] ?? 0) + 1;
  const rulesTriggered = [...new Set(findings.map((finding) => finding.rule))].sort() as RuleId[];
  const summary: ReportSummary = {
    total: findings.length,
    critical: findings.filter((finding) => finding.severity === 'critical').length,
    high: findings.filter((finding) => finding.severity === 'high').length,
    medium: findings.filter((finding) => finding.severity === 'medium').length,
    low: findings.filter((finding) => finding.severity === 'low').length,
    rules: rulesTriggered,
  };
  const score = Math.max(
    0,
    100 - summary.critical * 25 - summary.high * 15 - summary.medium * 7 - summary.low * 3,
  );
  const fixes: ReportFix[] = (Object.keys(byRule) as RuleId[])
    .sort()
    .map((id) => ({
      rule: id,
      title: rules[id].title,
      fix: rules[id].fix,
      command: rules[id].fixCommand,
    }));
  return {
    product: 'webhooksec',
    version: '1.0.0',
    filename: builder.filename,
    language: builder.language,
    rulesChecked: 14,
    findings,
    byRule,
    summary,
    fixes,
    score,
    hardenedPatch,
    hardened: hardenedPatch,
  };
}

// Keep variable-width searches local to one expression. Never start a search
// for a fallback at every occurrence of "secret" on the same line.
const assignmentLiteral = /(?<![\w$])([\w$]+)\s*(?:=|:=|:(?:[^=;\n]{1,100}=)?)\s*b?(['"`])([^'"`\n]{8,})\2/gi;
const fallbackLiteral = /(?:\|\||\?\?)\s*(['"`])([^'"`\n]{8,})\1/g;
const literalPatterns = [
  assignmentLiteral,
  fallbackLiteral,
  /createHmac\s*\(\s*['"][a-z0-9-]+['"]\s*,\s*(['"`])([^'"`\n]{8,})\1/gi,
  /hmac\.new\(\s*b?(['"`])([^'"`\n]{8,})\1/gi,
  /hmac\.new\([^,\n]{1,128},\s*(?:\[\]byte\(\s*|b)?(['"`])([^'"`\n]{8,})\1/gi,
];

function hardcodedSecret(line: string, context: number): number {
  for (const pattern of literalPatterns) {
    pattern.lastIndex = pattern === fallbackLiteral ? context : 0;
    let match: RegExpExecArray | null;
    while ((match = pattern.exec(line))) {
      if (pattern === assignmentLiteral && !/secret|key/i.test(match[1])) continue;
      const literal = match[match.length - 1];
      if (!literal.includes('${') && !/^(?:env:|process\.env)/i.test(literal)) return match.index;
    }
  }
  return -1;
}

function expressionAt(source: string, start: number): string {
  const window = source.slice(start, start + 512);
  const end = window.search(/[;\n]/);
  return end < 0 ? window : window.slice(0, end);
}

function analyzeCode(source: string, language: Language, filename: string): Report {
  const b = createBuilder(source, language, filename);
  const masked = b.masked;
  const verifyRe = /timingSafeEqual|compare_digest|hmac\.Equal|subtle\.ConstantTimeCompare|verify(?:Webhook|Signature)|constructEvent|Webhook\.verify|createHmac|hmac\.new/i;
  const hasVerify = verifyRe.test(masked);
  const routeRe = /(?:(?:app|router|server|api)\.(?:post|all|use)|HandleFunc|Handle|\.route|\.post)\s*\(\s*['"`][^'"`\n]{0,256}\/webhooks?[^'"`\n]{0,256}['"`]/gi;
  const routes: number[] = [];
  let routeMatch: RegExpExecArray | null;
  while ((routeMatch = routeRe.exec(masked))) routes.push(routeMatch.index);
  const routeIndex = routes[0] ?? -1;
  const webhookContext =
    routeIndex >= 0 ||
    hasVerify ||
    /webhook-(?:id|timestamp|signature)|stripe-signature|x-hub-signature|x-slack-request-timestamp|x-shopify-hmac/i.test(
      masked,
    );

  // WH003: missing signature verification on any /webhook route.
  for (let i = 0; i < routes.length; i++) {
    const segment = masked.slice(routes[i], routes[i + 1]);
    if (!verifyRe.test(segment)) b.add('WH003', routes[i]);
  }

  const weakPatterns: RegExp[] = [
    /create(?:Hmac|Hash)\s*\(\s*['"](?:sha1|md5)['"]/i,
    /hashlib\.(?:sha1|md5)\b/i,
    /hashlib\.new\(\s*['"](?:sha1|md5)['"]/i,
    /subtle\.digest\(\s*['"](?:sha-?1|md5)['"]/i,
    /hmac\.new\([^)\n]{0,256}(?:hashlib\.(?:sha1|md5)|['"](?:sha1|md5)['"])/i,
    /\b(?:sha1|md5)\.New\s*\(/i,
    /(?:algorithm|hash|digest)\w{0,80}\s*[:=]\s*['"](?:sha1|md5)['"]/i,
    /x-hub-signature(?!-256)/i,
  ];
  const insecurePatterns = [
    /(?:fetch|axios(?:\.\w+)?|got|requests\.(?:get|post)|urlopen|http\.(?:Get|Post|NewRequest))\s*\([^)\n]{0,256}['"`]http:\/\//i,
    /\b(?:baseURL|destination|destination_?url|webhook_?url|callback_?url|notify_?url|outbound_?url|target_?url|url)\b\s*[:=]\s*['"`]http:\/\//i,
  ];
  const logCallRe =
    /\b(?:console\.(?:log|error|warn|info|debug)|logger?\.(?:log|info|warn|error|debug)|print|logging\.(?:debug|info|warning|error|critical)|fmt\.Print(?:ln|f)?|log\.Print(?:ln|f)?)\s*\(/i;
  let emptySecretIndex = -1;
  for (let row = 0; row < b.starts.length; row++) {
    const start = b.starts[row];
    const line = masked.slice(start, (b.starts[row + 1] ?? masked.length + 1) - 1);
    if (!line || /^\s*(?:$|\/\/|\*|#)/.test(line)) continue;

    // WH001: non-constant-time signature comparison.
    const comparison = line.search(/==|!=/);
    if (comparison >= 0 &&
        /signature|sig|hmac|digest|computed|expected|provided|calculated|received/i.test(line) &&
        !/timingSafeEqual|compare_digest|hmac\.Equal|subtle\.ConstantTimeCompare|\.length\b|\btypeof\b/i.test(line) &&
        /==|!=/.test(line.replace(/(?:===|!==|==|!=)\s*(?:undefined|null|true|false|['"]{2}|\d+)/g, ''))) {
      b.addLine('WH001', row, comparison);
    }

    // WH002: verifying over parsed/re-serialized JSON instead of raw request bytes.
    const jsonCall = line.search(/JSON\.stringify|json\.dumps|json\.Marshal/);
    if (jsonCall >= 0) {
      const direct = /JSON\.stringify\s*\(\s*(?:req(?:uest)?\.body|ctx\.request\.body)\b/i.test(line) ||
        /json\.dumps\s*\([^)\n]{0,256}(?:request\.(?:json|get_json)\s*\(\)|req\.body)/i.test(line);
      const generic = /JSON\.stringify\s*\(\s*(?:body|parsedBody|payload|event)\b/i.test(line) ||
        /json\.dumps\s*\(\s*(?:body|payload)\b/i.test(line) ||
        /json\.Marshal\s*\(\s*(?:body|payload|event)\b/.test(line);
      const outbound = /\b(?:fetch|axios|got|res\.|response\.|Response)\b|\.send\s*\(|\.json\s*\(/.test(line);
      if (direct || (generic && hasVerify && !outbound))
        b.addLine('WH002', row, jsonCall, 'Signature verification appears to hash re-serialized JSON instead of the exact raw request bytes.');
    }

    for (const pattern of weakPatterns) {
      const index = line.search(pattern);
      if (index < 0) continue;
      b.addLine('WH004', row, index, 'Weak SHA-1/MD5 or legacy X-Hub-Signature usage: require HMAC-SHA256 and X-Hub-Signature-256.');
      break;
    }

    const context = line.search(/secret|key|createHmac|hmac\.new/i);
    if (context >= 0) {
      const literal = hardcodedSecret(line, context);
      if (literal >= 0)
        b.addLine('WH007', row, literal, 'Hardcoded webhook signing secret literal. Load it from a secret manager or environment variable.');
    }
    if (emptySecretIndex < 0) {
      let index = context >= 0 && /(?:\|\||\?\?)\s*(['"`])\s*\1/.test(line.slice(context)) ? context : -1;
      if (index < 0) index = line.search(/os\.environ\.get\([^)\n]{0,256}\)\s*or\s*(['"])\s*\1/i);
      if (index < 0) index = line.search(/\b(?:secret|signingSecret|webhookSecret|hmacSecret|key)\w*\s*:?=\s*os\.Getenv\(/i);
      if (index >= 0) {
        const tail = masked.slice(start + index, start + index + 500);
        const failsClosed = /if\s*\(\s*(?:!\s*[\w$]+|[\w$]+\s*===\s*['"]{2})\s*\)\s*(?:return|throw|res\.(?:status|sendStatus)|process\.exit)/.test(tail);
        if (!failsClosed) emptySecretIndex = start + index;
      }
    }

    for (const pattern of insecurePatterns) {
      const index = line.search(pattern);
      if (index < 0) continue;
      b.addLine('WH013', row, index, 'Outbound webhook URL uses plain http://. Require HTTPS/TLS for destinations.');
      break;
    }

    const logIndex = line.search(logCallRe);
    if (logIndex >= 0) {
      const stripped = line.replace(/(['"`])(?:\\.|(?!\1)[^\\])*\1?/g, '');
      if (/webhook-signature|stripe-signature|x-hub-signature|x-slack-signature|x-shopify-hmac/i.test(line) ||
          /\b(?:signature|signatureHeader|sig|secret|signingSecret|webhookSecret|rawSecret|hmac|digest|authorization|headers)\b/i.test(stripped))
        b.addLine('WH014', row, logIndex, 'Logging a raw webhook signature or signing secret can leak replayable credentials. Log only event IDs.');
    }
  }

  // WH005: replay timestamp tolerance.
  const mentionsTimestamp =
    /webhook-timestamp|stripe-signature|x-slack-request-timestamp|\btimestamp\b/i.test(masked);
  if (webhookContext && mentionsTimestamp) {
    const tolerancePatterns: RegExp[] = [
      /\babs\s*\([^;\n]{0,256}?\)\s*>=?\s*(\d+)/g,
      /(?:Date\.now\(\)\s*\/\s*1000|now|current|clock)[^;\n]{0,80}(?:>|>=|<|<=)\s*(\d+)/gi,
      /(?:now|current|Date\.now\(\)\s*\/\s*1000)[^;\n]{0,20}[-+]\s*(\d+)/gi,
      /\b[\w$]{0,80}(?:tolerance|max_?age|max_?skew|window)\w{0,80}\s*[:=]\s*(\d+)/gi,
    ];
    let maximum = -1;
    let acceptable = false;
    for (const pattern of tolerancePatterns) {
      let match: RegExpExecArray | null;
      while ((match = pattern.exec(masked))) {
        const value = Number(match[1]);
        maximum = Math.max(maximum, value);
        if (value > 0 && value <= 300) {
          acceptable = true;
          break;
        }
      }
      if (acceptable) break;
    }
    if (maximum < 0) {
      const index = Math.max(
        0,
        firstMatchIndex(masked, /webhook-timestamp|stripe-signature|x-slack-request-timestamp|\btimestamp\b/i),
      );
      b.add(
        'WH005',
        index,
        'Timestamped webhook signature accepted without a +/-300 second replay tolerance check.',
      );
    } else if (!acceptable) {
      const index = Math.max(
        0,
        firstMatchIndex(masked, /webhook-timestamp|stripe-signature|x-slack-request-timestamp|\btimestamp\b/i),
      );
      b.add(
        'WH005',
        index,
        `Timestamp tolerance (${maximum}s) is absent or wider than the 300 second maximum.`,
      );
    }
  }

  // WH006: event-ID idempotency deduplication.
  const dedupeRe =
    /idempotenc|dedup|processed(?:Events?|Ids?|Webhooks?|Set|Map|Keys?|_)|\bprocessed\s*[.=]|\bseen\s*[.=]|seen(?:Events?|Ids?|Webhooks?|Set|Map)|alreadyProcessed|alreadySeen|isDuplicate|SETNX|setnx|INSERT\s+OR\s+IGNORE|ON\s+CONFLICT|eventId(?:Set|Map|Store|Cache)|claimEvent|['"]NX['"]/i;
  if (webhookContext && !dedupeRe.test(masked)) {
    b.add(
      'WH006',
      routeIndex >= 0 ? routeIndex : 0,
      'No durable event-ID deduplication found: duplicate deliveries can repeat credits or side effects.',
    );
  }

  // WH008: Stripe also issues whsec_ strings, but uses the entire UTF-8 key.
  const standardContext = /webhook-signature|webhook-timestamp|standard[_-]?webhooks?|\/webhooks?\/(?:standard|polar)\b|POLAR_WEBHOOK_SECRET/i.test(masked);
  const stripeContext = /stripe-signature|stripe\.webhooks|stripe_webhook_secret|\/webhooks?\/stripe\b/i.test(masked);
  const hasWhsecStrip =
    /(?:\.slice|\.substring)\(\s*6\s*\)|\[\s*6\s*:\s*\]|\.replace\(\s*[/]\^whsec_[/]|\.replace\(\s*['"]whsec_['"]|TrimPrefix\([^)]{0,256}whsec_|removeprefix\(\s*['"]whsec_/.test(
      masked,
    );
  const hasBase64Decode = /['"]base64['"]|atob\(|b64decode|StdEncoding|DecodeString|fromBase64|base64Decode/.test(masked);
  const hasWhsecDecode = hasWhsecStrip && hasBase64Decode;
  if (emptySecretIndex >= 0) {
    const tail = masked.slice(emptySecretIndex, emptySecretIndex + 800);
    const goChecked = /os\.Getenv/.test(tail) && /(?:==\s*""|len\([^)]*\)\s*==\s*0|==\s*0\s*\))/.test(tail);
    if (!goChecked) {
      b.add(
        'WH008',
        emptySecretIndex,
        'Signing secret falls back to an empty string (fails open). Reject missing secrets with 500.',
      );
    }
  } else if (stripeContext && !standardContext && hasWhsecDecode) {
    b.add('WH008', Math.max(0, masked.indexOf('whsec_')), 'Use the complete raw Stripe secret, including the whsec_ prefix, as the HMAC key.');
  } else if (standardContext && !hasWhsecDecode) {
    const index = Math.max(
      0,
      firstMatchIndex(masked, /webhook-signature|webhook-timestamp|createHmac|hmac\.new|hmac\.New/i),
    );
    b.add(
      'WH008',
      index,
      'Standard Webhooks whsec_ secret is not stripped and base64-decoded before HMAC verification.',
    );
  }

  // WH009: missing request body size limit.
  const hasBodyLimit =
    /limit\s*:|bodyLimit|maxBody|max_body|MAX_BODY|MAX_BYTES|maxBodyBytes|content-length|contentLength|MaxBytesReader|readLimited|\.length\s*>\s*\d+|size\s*>\s*\d+|payloadTooLarge/i.test(
      masked,
    );
  if (webhookContext && !hasBodyLimit) {
    b.add(
      'WH009',
      routeIndex >= 0 ? routeIndex : 0,
      'Webhook body is read without an explicit size limit. Add a limit such as express.raw({ limit: "256kb" }).',
    );
  }

  // WH010: SSRF through event callback URLs.
  const hasAllowlist =
    /allowlist|allowed_?hosts|allowedCallback|isAllowed|trusted_?hosts|hostname\s*(?:===|==|!==|!=)|\.hostname\b[^\n]{0,128}(?:in\s|has\()|AllowedHost/i.test(masked);
  if (!hasAllowlist) {
    const tainted = new Set<string>();
    const declaration = /\b(?:const|let|var)\s+([\w$]+)\s*=\s*/g;
    let match: RegExpExecArray | null;
    while ((match = declaration.exec(masked))) {
      const rhs = expressionAt(masked, declaration.lastIndex);
      const source = /event\.data|req\.body|request\.body|payload\.data|body\.data|request\.json\(\)/i.exec(rhs);
      if (source && /url|callback|redirect|webhook|endpoint/i.test(rhs.slice(source.index)))
        tainted.add(match[1]);
    }

    // One pass over call sites, independent of the number of tainted names.
    const outbound = /\b(fetch|axios(?:\.\w+)?|got|request|requests\.\w+|(?:urllib\.request\.)?urlopen|httpx\.(?:get|post)|http\.(?:Get|Post|Head|NewRequest))\s*\(\s*/gi;
    while ((match = outbound.exec(masked))) {
      const args = expressionAt(masked, outbound.lastIndex);
      // Do not treat request options (body, redirect policy) as a destination.
      const go = /^http\.NewRequest$/i.test(match[1]);
      const start = go || /^requests\.request$/i.test(match[1]) ? args.indexOf(',') + 1 : 0;
      const comma = args.indexOf(',', start);
      const target = args.slice(start, comma < 0 ? undefined : comma).trimStart();
      const name = /^[\w$]+/.exec(target)?.[0];
      const derived = name && tainted.has(name);
      const source = /\b(?:req\.(?:body|query)|request\.(?:body|json\(\))|ctx\.request\.body|event|payload|data|body)\b/i.exec(target);
      const direct = source && /url|callback|redirect|webhook|endpoint/i.test(target.slice(source.index));
      const goRequest = go && /^[\w.]*?(?:callback|redirect|webhook|\.URL)/i.test(target);
      if (derived || direct || goRequest) {
        b.add('WH010', match.index,
          'Outbound request uses a callback/redirect URL from webhook event data without a host allowlist (SSRF).');
        break;
      }
    }
  }

  // WH011: webhook-id length not capped before HMAC.
  const standardIdContext = /webhook-id/i.test(masked) && /webhook-signature|webhook-timestamp/i.test(masked);
  const hasIdCap =
    /\b(?:id|webhookId|webhook_id|msgId|msg_id)\.length\s*(?:>|>=|<=|<)\s*(?:255|256)|\b(?:id|webhookId|webhook_id)\b[^\n;]{0,60}\.length\s*(?:>|>=)\s*255|webhook-id['"]\][^\n;]{0,20}\.length\s*(?:>|>=)\s*(?:255|256)|\.length\s*(?:>|>=)\s*255|byteLength\([^)]{0,256}\)\s*(?:>|>=)\s*255|MAX_WEBHOOK_ID|maxWebhookId|max_webhook_id|WEBHOOK_ID_MAX|slice\(\s*0\s*,\s*255\s*\)|len\([^)]{0,128}webhook[^)]{0,128}\)\s*>\s*255/i.test(
      masked,
    );
  if (standardIdContext && !hasIdCap) {
    const index = Math.max(0, firstMatchIndex(masked, /webhook-id/i));
    b.add(
      'WH011',
      index,
      'webhook-id is concatenated into the HMAC input without a 255-character length check before HMAC.',
    );
  }

  // WH012: synchronous heavy work or unbounded retries before ACK.
  const syncHeavy = /\b(?:execSync|execFileSync|spawnSync|readFileSync|pbkdf2Sync|scryptSync)\s*\(|subprocess\.(?:run|call|check_output|check_call)\s*\(|time\.sleep\s*\(\s*(?:[2-9]|\d{2,})|time\.Sleep\s*\([^)\n]{0,128}\b(?:[2-9]|\d{2,})\s*\*\s*time\.Second/i;
  const heavyIndex = webhookContext ? firstMatchIndex(masked, syncHeavy) : -1;
  let retryIndex = -1;
  if (webhookContext) {
    const unbounded = /\bwhile\s*\(\s*true\s*\)|\bfor\s*\(\s*;\s*;\s*\)|\bwhile\s+True\s*:/;
    if (unbounded.test(masked) && /\b(?:fetch|axios|got|requests|urllib|httpx|http\.(?:Get|Post)|client\.(?:get|post))\b/.test(masked)) {
      retryIndex = Math.max(0, firstMatchIndex(masked, unbounded));
    }
    const pythonRetry = /\bfor\s+(?:attempt|retry|tries|i)\s+in\s+range\(\s*(\d+)\s*\)/gi;
    let match: RegExpExecArray | null;
    const pythonClient = /\b(?:requests|urllib|httpx)\b/.test(masked);
    while (pythonClient && (match = pythonRetry.exec(masked))) {
      if (Number(match[1]) >= 5) {
        retryIndex = match.index;
        break;
      }
    }
    if (retryIndex < 0 && /\bfor\s*\{/.test(masked) && /\b(?:http\.(?:Get|Post|Do)|fetch|axios)\b/.test(masked)) {
      retryIndex = firstMatchIndex(masked, /\bfor\s*\{/);
    }
    const retryVar = /\b(?:retries|maxRetries|max_retries|maxAttempts|max_attempts|attempts)\s*[:=]\s*(\d+)/gi;
    const clientRe = /\b(?:fetch|axios|got|requests|urllib|httpx|http\.(?:Get|Post))\b/;
    const hasClient = clientRe.test(masked);
    while (hasClient && (match = retryVar.exec(masked))) {
      const count = Number(match[1]);
      if (count >= 5) {
        retryIndex = match.index;
        break;
      }
    }
    if (retryIndex < 0 && hasClient) {
      const loopRe = /\b(?:for|while)\s*\(([^)]{0,256})\)/gi;
      while ((match = loopRe.exec(masked))) {
        const tail = masked.slice(match.index, match.index + 500);
        if (clientRe.test(tail)) {
          const rangeBound = /<\s*=?\s*(\d+)/.exec(match[1]);
          const attemptBound = /(?:attempt|retry|tries)/i.test(match[1]) || /<\s*(\d+)/.test(match[1]);
          if (!attemptBound || !rangeBound || Number(rangeBound[1]) >= 5) {
            retryIndex = match.index;
            break;
          }
        }
      }
    }
  }
  if (heavyIndex >= 0) {
    b.add(
      'WH012',
      heavyIndex,
      'Synchronous blocking work in the webhook request path can trigger provider timeouts and retry storms.',
    );
  } else if (retryIndex >= 0) {
    b.add(
      'WH012',
      retryIndex,
      'Unbounded or excessive retry loop runs before acknowledging the webhook with 2xx.',
    );
  }

  let provider = 'standard';
  if (standardContext) provider = 'standard';
  else if (stripeContext) provider = 'stripe';
  else if (/x-hub-signature|x-github-delivery/i.test(masked)) provider = 'github';
  else if (/x-slack/i.test(masked)) provider = 'slack';
  else if (/x-shopify/i.test(masked)) provider = 'shopify';

  return finalize(b, hardenedPatchFor(provider));
}

function analyzeJsonConfig(source: string, filename: string): Report {
  const b = createBuilder(source, 'json', filename);
  let parsed: unknown;
  try {
    parsed = JSON.parse(source);
  } catch {
    b.add('WH003', 0, 'Webhook config JSON could not be parsed and cannot enforce signature verification.');
    return finalize(b, HARDENED_STANDARD_PATCH);
  }

  const indexForKey = (key: string) => Math.max(0, source.indexOf(`"${key}"`));

  interface ConfigCandidate {
    obj: Record<string, unknown>;
    provider?: string;
  }
  const candidates: ConfigCandidate[] = [];
  const walk = (value: unknown, inheritedProvider?: string) => {
    if (!value || typeof value !== 'object') return;
    if (Array.isArray(value)) {
      for (const item of value) walk(item, inheritedProvider);
      return;
    }
    const obj = value as Record<string, unknown>;
    const providerRaw = obj.provider ?? obj.service ?? obj.source;
    const provider = typeof providerRaw === 'string' ? providerRaw.trim().toLowerCase().slice(0, 64) : inheritedProvider;
    const keys = Object.keys(obj);
    const relevant = keys.some((key) =>
      /^(provider|service|source|secret|signingSecret|webhookSecret|hmacSecret|verify|verifySignature|signatureVerification|algorithm|hash|signatureHeader|timestampTolerance|tolerance|timestampWindow|idempotency|dedupe|deduplication|bodyLimit|maxBodyBytes|maxBodySize|url|endpoint|webhookUrl|callbackUrl|destinationUrl|outboundUrl|notifyUrl|targetUrl|allowCallbacks|callbackAllowlist|allowedHosts|maxWebhookIdLength|retries|maxRetries|unboundedRetry|syncWork|logSignatures|logSecrets|decodeWhsec|ssrfProtection|trustCallbackUrl)$/i.test(key),
    );
    if (relevant) candidates.push({ obj, provider });
    for (const key of keys) walk(obj[key], provider);
  };

  if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
    walk(parsed);
    if (!candidates.length) candidates.push({ obj: parsed as Record<string, unknown> });
  } else {
    b.add('WH003', 0, 'Webhook config must be a JSON object.');
    return finalize(b, HARDENED_STANDARD_PATCH);
  }

  const seenRule = new Set<RuleId>();
  const addOnce = (ruleId: RuleId, key: string, message?: string) => {
    if (seenRule.has(ruleId)) return;
    seenRule.add(ruleId);
    b.add(ruleId, indexForKey(key), message);
  };
  const readString = (obj: Record<string, unknown>, keys: string[]): { key: string; value: string } | null => {
    for (const key of keys) {
      if (typeof obj[key] === 'string') return { key, value: obj[key] as string };
    }
    return null;
  };
  const readNumber = (obj: Record<string, unknown>, keys: string[]): { key: string; value: number } | null => {
    for (const key of keys) {
      if (typeof obj[key] === 'number' && Number.isFinite(obj[key] as number))
        return { key, value: obj[key] as number };
      if (typeof obj[key] === 'string' && /^\d+$/.test(obj[key] as string))
        return { key, value: Number(obj[key]) };
    }
    return null;
  };
  const readBool = (obj: Record<string, unknown>, keys: string[]): { key: string; value: boolean } | null => {
    for (const key of keys) {
      if (typeof obj[key] === 'boolean') return { key, value: obj[key] as boolean };
    }
    return null;
  };

  for (const candidate of candidates) {
    const { obj } = candidate;
    const provider = candidate.provider ?? 'standard';
    const timestampProvider = ['standard', 'polar', 'stripe', 'slack', 'standard-webhooks', 'webhooks'].includes(provider);
    const standardProvider = ['standard', 'polar', 'standard-webhooks', 'webhooks'].includes(provider);

    const verify = readBool(obj, ['verify', 'verifySignature', 'signatureVerification', 'verify_signature']);
    if (verify && verify.value === false) {
      addOnce('WH003', verify.key, 'Webhook config disables signature verification.');
    }

    const algorithm = readString(obj, ['algorithm', 'hash', 'digest', 'signatureAlgorithm', 'signature_algorithm', 'hashAlgorithm']);
    if (algorithm && /^(?:sha1|sha-1|md5)$/i.test(algorithm.value.trim())) {
      addOnce('WH004', algorithm.key, `Webhook config uses weak hash algorithm ${algorithm.value}.`);
    }
    const signatureHeader = readString(obj, ['signatureHeader', 'signature_header', 'header']);
    if (signatureHeader && /^x-hub-signature$/i.test(signatureHeader.value.trim())) {
      addOnce('WH004', signatureHeader.key, 'Webhook config accepts legacy X-Hub-Signature instead of X-Hub-Signature-256.');
    }

    const secret = readString(obj, ['secret', 'signingSecret', 'webhookSecret', 'hmacSecret', 'signing_secret', 'webhook_secret']);
    if (secret) {
      const value = secret.value.trim();
      const envReference = /^\$\{|^env:|^process\.env|^os\.environ|^<|^YOUR_/i.test(value);
      if (value && !envReference) {
        addOnce('WH007', secret.key, 'Webhook config contains a hardcoded signing secret literal.');
      }
      const decodeWhsec = readBool(obj, ['decodeWhsec', 'decode_whsec', 'whsecBase64Decode']);
      const secretEncoding = readString(obj, ['secretEncoding', 'secret_encoding', 'encoding']);
      const decoding = decodeWhsec?.value ?? (secretEncoding && /^base64$/i.test(secretEncoding.value));
      if (!value) {
        addOnce('WH008', secret.key, 'Signing secret is empty. Reject missing or empty keys.');
      } else if (standardProvider && value.startsWith('whsec_') && !decoding) {
        addOnce('WH008', secret.key, 'Standard Webhooks whsec_ keys require base64 decoding.');
      } else if (decoding && (provider === 'stripe' || (standardProvider && !envReference && !value.startsWith('whsec_')))) {
        addOnce('WH008', secret.key, 'Use the raw UTF-8 signing secret for Stripe and unprefixed Standard Webhooks keys.');
      }
    }

    if (timestampProvider) {
      const tolerance = readNumber(obj, [
        'timestampTolerance',
        'timestamp_tolerance',
        'tolerance',
        'timestampWindow',
        'timestamp_window',
        'maxTimestampAge',
        'replayWindowSeconds',
        'windowSeconds',
      ]);
      if (!tolerance) {
        addOnce('WH005', 'provider', 'Timestamped webhook config has no replay timestamp tolerance window.');
      } else if (tolerance.value <= 0 || tolerance.value > 300) {
        addOnce(
          'WH005',
          tolerance.key,
          `Timestamp tolerance ${tolerance.value}s must be greater than 0 and at most 300 seconds.`,
        );
      }
    }

    const dedupe = readBool(obj, ['idempotency', 'dedupe', 'deduplication', 'deduplicate', 'eventIdempotency', 'event_idempotency']);
    if (!dedupe || dedupe.value === false) {
      addOnce('WH006', dedupe ? dedupe.key : 'provider', 'Webhook config does not enable event-ID idempotency deduplication.');
    }

    const bodySize = readNumber(obj, [
      'bodyLimit',
      'maxBodyBytes',
      'maxBodySize',
      'bodyLimitBytes',
      'body_limit',
      'max_body_bytes',
      'max_body_size',
      'max_body',
    ]);
    if (!bodySize || bodySize.value <= 0 || bodySize.value > 10 * 1024 * 1024) {
      addOnce('WH009', bodySize ? bodySize.key : 'provider', 'Webhook config lacks an effective request body size limit.');
    }

    const allowlist =
      obj.callbackAllowlist ??
      obj.callback_allowlist ??
      obj.allowedHosts ??
      obj.allowed_hosts ??
      obj.allowedCallbackHosts ??
      obj.allowed_callback_hosts;
    const allowlistValid = Array.isArray(allowlist) ? allowlist.length > 0 : Boolean(allowlist);
    const trustCallback =
      readBool(obj, ['allowUntrustedCallbacks', 'trustCallbackUrl', 'trustEventCallbackUrl'])?.value === true ||
      readBool(obj, ['ssrfProtection', 'ssrf_protection'])?.value === false;
    if (!allowlistValid || trustCallback) {
      addOnce(
        'WH010',
        trustCallback ? 'trustCallbackUrl' : 'provider',
        'Webhook config does not enforce a callback URL host allowlist (SSRF risk).',
      );
    }

    if (standardProvider) {
      const maxId = readNumber(obj, ['maxWebhookIdLength', 'maxWebhookId', 'webhookIdMaxLength', 'max_webhook_id_length']);
      if (!maxId || maxId.value <= 0 || maxId.value > 255) {
        addOnce('WH011', maxId ? maxId.key : 'provider', 'Standard Webhooks config must cap webhook-id at 255 characters.');
      }
    }

    const retry = readNumber(obj, ['retries', 'maxRetries', 'max_retries', 'maxAttempts', 'max_attempts', 'attempts']);
    const unbounded = readBool(obj, ['unboundedRetry', 'unbounded_retry'])?.value === true;
    const syncWork = readBool(obj, ['syncWork', 'sync_work', 'synchronousWork'])?.value === true;
    if (unbounded || syncWork || (retry && retry.value >= 5)) {
      addOnce(
        'WH012',
        unbounded ? 'unboundedRetry' : syncWork ? 'syncWork' : retry!.key,
        'Webhook config allows synchronous heavy work or excessive retries before a 2xx acknowledgement.',
      );
    }

    const urlKeys = [
      'destinationUrl',
      'destination_url',
      'webhookUrl',
      'webhook_url',
      'callbackUrl',
      'callback_url',
      'outboundUrl',
      'outbound_url',
      'notifyUrl',
      'notify_url',
      'targetUrl',
      'target_url',
      'url',
      'endpoint',
    ];
    for (const key of urlKeys) {
      const value = obj[key];
      if (typeof value === 'string' && /^http:\/\//i.test(value.trim())) {
        addOnce('WH013', key, 'Outbound webhook destination uses plain http:// instead of HTTPS.');
        break;
      }
    }

    const logSignatures = readBool(obj, ['logSignatures', 'log_signatures', 'logSecrets', 'log_secrets', 'logPayload']);
    const logging = readString(obj, ['logging', 'logLevel', 'logTarget']);
    if ((logSignatures && logSignatures.value === true) || (logging && /signature|secret/i.test(logging.value))) {
      addOnce(
        'WH014',
        logSignatures ? logSignatures.key : logging!.key,
        'Webhook config logs raw signatures or signing secrets.',
      );
    }
  }

  let provider = 'standard';
  for (const candidate of candidates) {
    const raw = candidate.provider ?? '';
    if (raw.includes('stripe')) provider = 'stripe';
    else if (raw.includes('github')) provider = 'github';
    else if (raw.includes('shopify')) provider = 'shopify';
  }
  return finalize(b, hardenedPatchFor(provider));
}

export function auditWebhookHandler(
  source: string | Record<string, unknown> | unknown[],
  options: AuditOptions = {},
): Report {
  const isStructured = typeof source !== 'string';
  const text = isStructured ? JSON.stringify(source, null, 2) : source;
  const filename =
    (options.filename || (isStructured ? 'webhook-config.json' : 'handler.ts')).trim().slice(0, 200) ||
    'handler.ts';
  const language = options.language ?? (isStructured ? 'json' : detectLanguage(filename, text));
  if (language === 'json') return analyzeJsonConfig(text, filename);
  return analyzeCode(text, language, filename);
}

export const auditSource = auditWebhookHandler;
export const analyzeWebhookHandler = auditWebhookHandler;
export const scanWebhookHandler = auditWebhookHandler;
export const analyzeHandler = auditWebhookHandler;
export const analyze = auditWebhookHandler;
export { RULE_IDS, rules };
export { HARDENED_STANDARD_PATCH, HARDENED_STRIPE_PATCH, HARDENED_GITHUB_PATCH };
