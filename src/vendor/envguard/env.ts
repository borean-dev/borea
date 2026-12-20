// Pure TypeScript environment file parser and schema contract model.
// No runtime or platform APIs beyond standard ECMAScript are used here.

export const VAR_TYPES = [
  'string',
  'int',
  'port',
  'bool',
  'url',
  'https_url',
  'email',
  'enum',
  'secret',
  'postgres_url',
  'redis_url',
  'regex',
] as const;
export type VarType = (typeof VAR_TYPES)[number];

export class SchemaError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'SchemaError';
  }
}

export interface VarSpec {
  key: string;
  type: VarType;
  required: boolean;
  secret: boolean;
  enumValues?: string[];
  pattern?: string;
  default?: string;
  min?: number;
  max?: number;
  line?: number;
}

export interface Schema {
  vars: Map<string, VarSpec>;
  source: 'json' | 'env';
}

export type QuoteStyle = 'none' | 'single' | 'double';

export interface EnvEntry {
  key: string;
  value: string;
  quote: QuoteStyle;
  exported: boolean;
  line: number;
  endLine: number;
  trailingWhitespace: boolean;
  duplicate: boolean;
  rawUnquoted?: boolean;
}

export interface DuplicateEntry {
  key: string;
  line: number;
  previousLine: number;
}

export interface ParsedEnv {
  entries: EnvEntry[];
  byKey: Map<string, EnvEntry>;
  duplicates: DuplicateEntry[];
  crlf: boolean;
  hasCarriageReturn: boolean;
  invalidLines: number[]; // line numbers only; raw content is never retained in reports
}

const KEY_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;
const SECRET_KEY_RE =
  /(?:secret|token|password|passwd|pwd|api[_-]?key|apikey|private[_-]?key|private|credential|auth|signing|encryption|access[_-]?key|session[_-]?key|bearer)|(?:^|[_-])(?:pass|key)(?:$|[_-])/i;
const WEAK_SECRETS = new Set([
  'changeme',
  'change-me',
  'change_me',
  'password',
  'passw0rd',
  'secret',
  'test',
  'testing',
  '1234',
  '12345',
  '123456',
  'admin',
  'letmein',
  'default',
  'todo',
  'placeholder',
  'example',
  'hunter2',
  'root',
  'guest',
]);

const LIVE_PATTERNS: [string, RegExp][] = [
  ['AWS access key', /\b(?:AKIA|ASIA)[0-9A-Z]{10,}\b/],
  ['GitHub personal access token', /\bghp_[A-Za-z0-9]{8,}\b/],
  ['GitHub fine-grained token', /\bgithub_pat_[A-Za-z0-9_]{8,}\b/],
  ['Stripe live secret key', /\bsk_live_[A-Za-z0-9]{4,}\b/],
  ['Polar organization access token', /\bpolar_oat_[A-Za-z0-9_]{4,}\b/],
  ['PEM private key', /-----BEGIN (?:[A-Z ]* )?PRIVATE KEY-----/],
];

export function matchLiveCredential(value: string): string | null {
  for (const [label, pattern] of LIVE_PATTERNS) {
    if (pattern.test(value)) return label;
  }
  return null;
}

export function hasUrlCredentials(value: string): boolean {
  if (value.includes('://')) {
    try {
      const url = new URL(value);
      if (url.username || url.password) return true;
    } catch {
      // Fall through to the conservative textual check.
    }
  }
  return /[a-z][a-z0-9+.-]*:\/\/[^/\s:@]+:[^/\s@]+@/i.test(value);
}

export function isSecretKeyName(key: string): boolean {
  return SECRET_KEY_RE.test(key);
}

export function isSecretSpec(spec: VarSpec | undefined, key?: string): boolean {
  return Boolean(spec?.secret || spec?.type === 'secret' || (key ? isSecretKeyName(key) : false));
}

export function isWeakSecret(value: string): boolean {
  const v = value.trim();
  if (!v) return false;
  const lower = v.toLowerCase();
  if (WEAK_SECRETS.has(lower)) return true;
  if (/^<[^>]+>$/.test(v)) return true;
  if (/^(?:your[_-]|replace[_-]?me|placeholder|changeme|change[_-]?me|xxxx+)$/i.test(v)) return true;
  if (/^<.*(?:key|secret|token|password).*>$/i.test(v)) return true;
  return false;
}

function unescapeDouble(raw: string): string {
  let out = '';
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (ch !== '\\' || i + 1 >= raw.length) {
      out += ch;
      continue;
    }
    const next = raw[++i];
    if (next === 'n') out += '\n';
    else if (next === 'r') out += '\r';
    else if (next === 't') out += '\t';
    else if (next === '"') out += '"';
    else if (next === '\\') out += '\\';
    else if (next === '$') out += '$';
    else out += '\\' + next;
  }
  return out;
}

function findClosingQuote(text: string, quote: string): number {
  let escaped = false;
  for (let i = 1; i < text.length; i++) {
    const ch = text[i];
    if (quote === '"') {
      if (escaped) {
        escaped = false;
        continue;
      }
      if (ch === '\\') {
        escaped = true;
        continue;
      }
    }
    if (ch === quote) return i;
  }
  return -1;
}

/** Parse .env text: quoted, unquoted, multiline, export prefixes and comments. */
export function parseEnv(text: string): ParsedEnv {
  const crlf = /\r\n/.test(text);
  const hasCarriageReturn = /\r/.test(text);
  const lines = text.split(/\r\n|\n|\r/);
  const entries: EnvEntry[] = [];
  const byKey = new Map<string, EnvEntry>();
  const firstLines = new Map<string, number>();
  const duplicates: DuplicateEntry[] = [];
  const invalidLines: number[] = [];

  for (let i = 0; i < lines.length; i++) {
    const rawLine = lines[i];
    const startLine = i + 1;
    const trimmedStart = rawLine.replace(/^\s+/, '');
    if (!trimmedStart || trimmedStart.startsWith('#')) continue;
    const trailingWhitespace = /[ \t]+$/.test(rawLine);
    const lineBody = trimmedStart;
    const exported = /^export\s+/.test(lineBody);
    const afterExport = exported ? lineBody.replace(/^export\s+/, '') : lineBody;
    const eq = afterExport.indexOf('=');
    if (eq === -1) {
      invalidLines.push(startLine);
      continue;
    }
    const key = afterExport.slice(0, eq).trim();
    if (!KEY_RE.test(key)) {
      invalidLines.push(startLine);
      continue;
    }
    let rest = afterExport.slice(eq + 1).replace(/^[ \t]+/, '');
    let quote: QuoteStyle = 'none';
    let value = '';
    let endLine = startLine;

    if (rest.startsWith('"') || rest.startsWith("'")) {
      const q = rest[0];
      quote = q === '"' ? 'double' : 'single';
      let candidate = rest;
      let close = findClosingQuote(candidate, q);
      while (close === -1 && i + 1 < lines.length) {
        i++;
        endLine = i + 1;
        candidate += '\n' + lines[i];
        close = findClosingQuote(candidate, q);
      }
      if (close === -1) {
        // Unterminated quote: treat the remainder as the literal value.
        value = q === '"' ? unescapeDouble(candidate.slice(1)) : candidate.slice(1);
      } else {
        const inner = candidate.slice(1, close);
        value = q === '"' ? unescapeDouble(inner) : inner;
      }
    } else {
      // Unquoted values end at an inline comment preceded by whitespace (or at line start).
      const commentMatch = /(^|[ \t])#/.exec(rest);
      if (commentMatch) {
        const at = commentMatch.index + commentMatch[1].length;
        rest = rest.slice(0, at);
      }
      value = rest.trim();
    }

    const entry: EnvEntry = {
      key,
      value,
      quote,
      exported,
      line: startLine,
      endLine,
      trailingWhitespace,
      duplicate: false,
      rawUnquoted: quote === 'none',
    };
    const previous = firstLines.get(key);
    if (previous !== undefined) {
      entry.duplicate = true;
      duplicates.push({ key, line: startLine, previousLine: previous });
    } else {
      firstLines.set(key, startLine);
    }
    entries.push(entry);
    byKey.set(key, entry);
  }
  return { entries, byKey, duplicates, crlf, hasCarriageReturn, invalidLines };
}

function normaliseType(raw: unknown, key: string): VarType {
  if (typeof raw !== 'string' || !(VAR_TYPES as readonly string[]).includes(raw))
    throw new SchemaError(`Unknown type for ${key}`);
  return raw as VarType;
}

function parseIntOrUndefined(value: unknown): number | undefined {
  return typeof value === 'number' && Number.isSafeInteger(value) ? value : undefined;
}

function specFromObject(key: string, raw: Record<string, unknown>): VarSpec {
  let type: VarType;
  const enumRaw = raw.enum ?? raw.values;
  const enumValues = Array.isArray(enumRaw)
    ? enumRaw.filter((v): v is string => typeof v === 'string')
    : undefined;
  const patternRaw = raw.regex ?? raw.pattern;
  if (raw.type !== undefined) type = normaliseType(raw.type, key);
  else if (enumValues && enumValues.length) type = 'enum';
  else if (raw.secret === true) type = 'secret';
  else type = 'string';
  if (type === 'enum' && (!enumValues || !enumValues.length))
    throw new SchemaError(`Enum type for ${key} requires values`);
  if (type === 'regex' && (typeof patternRaw !== 'string' || !patternRaw))
    throw new SchemaError(`Regex type for ${key} requires a pattern`);
  if (typeof patternRaw === 'string' && patternRaw.length > 500)
    throw new SchemaError(`Regex pattern for ${key} is too long`);
  if (typeof patternRaw === 'string') {
    try {
      new RegExp(patternRaw);
    } catch {
      throw new SchemaError(`Invalid regex for ${key}`);
    }
  }
  const required = raw.required === false || raw.optional === true ? false : true;
  const secret = raw.secret === true || type === 'secret';
  return {
    key,
    type,
    required,
    secret,
    ...(enumValues && enumValues.length ? { enumValues } : {}),
    ...(typeof patternRaw === 'string' ? { pattern: patternRaw } : {}),
    ...(typeof raw.default === 'string' ? { default: raw.default } : {}),
    ...(parseIntOrUndefined(raw.min) !== undefined ? { min: parseIntOrUndefined(raw.min) } : {}),
    ...(parseIntOrUndefined(raw.max) !== undefined ? { max: parseIntOrUndefined(raw.max) } : {}),
  };
}

function parseJsonSchema(text: string): Schema {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new SchemaError('Invalid JSON contract');
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed))
    throw new SchemaError('JSON contract must be an object');
  const root = parsed as Record<string, unknown>;
  const container =
    (root.variables && typeof root.variables === 'object' && !Array.isArray(root.variables)
      ? (root.variables as Record<string, unknown>)
      : undefined) ??
    (root.vars && typeof root.vars === 'object' && !Array.isArray(root.vars)
      ? (root.vars as Record<string, unknown>)
      : undefined) ??
    (root.contract && typeof root.contract === 'object' && !Array.isArray(root.contract)
      ? (root.contract as Record<string, unknown>)
      : undefined) ??
    (root.schema && typeof root.schema === 'object' && !Array.isArray(root.schema)
      ? (root.schema as Record<string, unknown>)
      : undefined) ??
    root;
  const vars = new Map<string, VarSpec>();
  for (const [key, raw] of Object.entries(container)) {
    if (key.startsWith('$')) continue;
    if (!KEY_RE.test(key)) throw new SchemaError(`Invalid variable name ${key}`);
    if (typeof raw === 'string') {
      const type = normaliseType(raw, key);
      if (type === 'enum' || type === 'regex')
        throw new SchemaError(`Complex type for ${key} requires an object`);
      vars.set(key, { key, type, required: true, secret: type === 'secret' });
    } else if (raw && typeof raw === 'object' && !Array.isArray(raw)) {
      vars.set(key, specFromObject(key, raw as Record<string, unknown>));
    } else {
      throw new SchemaError(`Invalid contract entry for ${key}`);
    }
  }
  return { vars, source: 'json' };
}

function stripInlineComment(raw: string): { value: string; comment: string } {
  let quote: string | null = null;
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (quote) {
      if (ch === '\\' && quote === '"') {
        i++;
        continue;
      }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (ch === '#' && (i === 0 || /\s/.test(raw[i - 1]))) {
      return { value: raw.slice(0, i).trim(), comment: raw.slice(i + 1).trim() };
    }
  }
  return { value: raw.trim(), comment: '' };
}

function unquoteSchemaValue(raw: string): string {
  if (raw.length >= 2 && raw.startsWith('"') && raw.endsWith('"'))
    return unescapeDouble(raw.slice(1, -1));
  if (raw.length >= 2 && raw.startsWith("'") && raw.endsWith("'")) return raw.slice(1, -1);
  return raw;
}

function inferExampleType(key: string, value: string): VarType {
  const v = value.trim();
  if (/^postgres(?:ql)?:\/\//i.test(v)) return 'postgres_url';
  if (/^rediss?:\/\//i.test(v)) return 'redis_url';
  if (/^https:\/\//i.test(v)) return 'https_url';
  if (/^http:\/\//i.test(v)) return 'url';
  if (/^(?:true|false|1|0|yes|no|on|off)$/i.test(v)) return 'bool';
  if (/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(v)) return 'email';
  if ((key === 'PORT' || /_PORT$/.test(key)) && /^\d{1,5}$/.test(v)) return 'port';
  if (/^[+-]?\d+$/.test(v)) return 'int';
  if (isSecretKeyName(key)) return 'secret';
  return 'string';
}

/** Parse .env.schema or .env.example into a typed contract. */
export function parseSchema(text: string, _filename?: string): Schema {
  const trimmed = text.trim();
  if (trimmed.startsWith('{')) return parseJsonSchema(text);
  const lines = text.split(/\r\n|\n|\r/);
  const vars = new Map<string, VarSpec>();
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const start = line.replace(/^\s+/, '');
    if (!start || start.startsWith('#')) continue;
    const body = start.replace(/^export\s+/, '');
    const match = /^([A-Za-z_][A-Za-z0-9_]*)\s*(?:=|:)\s*(.*)$/.exec(body);
    if (!match) throw new SchemaError(`Invalid schema line ${i + 1}`);
    const key = match[1];
    const { value: rawValue, comment } = stripInlineComment(match[2]);
    let value = unquoteSchemaValue(rawValue);
    // Consume multiline quoted example values so they do not look like schema lines.
    if (
      (rawValue.startsWith('"') && !rawValue.slice(1).includes('"')) ||
      (rawValue.startsWith("'") && !rawValue.slice(1).includes("'"))
    ) {
      while (i + 1 < lines.length) {
        i++;
        if (lines[i].includes(rawValue[0])) break;
      }
    }
    const annotationType = /@type=([a-z_]+)/i.exec(comment)?.[1]?.toLowerCase();
    const annotationEnum = /@enum=([^\s#]+)/i.exec(comment)?.[1];
    const annotationRegex = /@regex=([^\s#]+)/i.exec(comment)?.[1];
    const annotationRequired = /@required=(true|false)/i.exec(comment)?.[1];
    const annotationSecret = /@secret=(true|false)/i.exec(comment)?.[1];
    const optional = /\boptional\b/i.test(comment) || annotationRequired === 'false';

    let type: VarType | undefined;
    let enumValues: string[] | undefined;
    let pattern: string | undefined;
    const typeToken = /^(enum|regex):(.+)$/i.exec(value);
    if (typeToken) {
      const kind = typeToken[1].toLowerCase();
      const rest = typeToken[2];
      if (kind === 'enum') {
        type = 'enum';
        enumValues = rest
          .split(/[|,]/)
          .map((s) => s.trim())
          .filter(Boolean);
      } else {
        type = 'regex';
        pattern = rest;
      }
    } else if ((VAR_TYPES as readonly string[]).includes(value)) {
      type = value as VarType;
    }
    if (annotationEnum) {
      type = 'enum';
      enumValues = annotationEnum.split(/[|,]/).map((s) => s.trim()).filter(Boolean);
    }
    if (annotationRegex) {
      type = 'regex';
      pattern = annotationRegex;
    }
    if (annotationType) {
      type = normaliseType(annotationType, key);
    }
    if (!type) type = inferExampleType(key, value);
    if (type === 'enum' && (!enumValues || !enumValues.length))
      throw new SchemaError(`Enum type for ${key} requires values`);
    if (type === 'regex' && !pattern) throw new SchemaError(`Regex type for ${key} requires a pattern`);
    if (pattern && pattern.length > 500) throw new SchemaError(`Regex pattern for ${key} is too long`);
    if (pattern) {
      try {
        new RegExp(pattern);
      } catch {
        throw new SchemaError(`Invalid regex for ${key}`);
      }
    }
    const secret =
      annotationSecret === 'true' ||
      type === 'secret' ||
      isSecretKeyName(key);
    vars.set(key, {
      key,
      type,
      required: !optional,
      secret,
      ...(enumValues && enumValues.length ? { enumValues } : {}),
      ...(pattern ? { pattern } : {}),
      line: i + 1,
    });
  }
  return { vars, source: 'env' };
}

export interface ValueCheck {
  ok: boolean;
  rule?: 'EG003' | 'EG004';
  message?: string;
}

function parseUrl(value: string): URL | null {
  try {
    return new URL(value);
  } catch {
    return null;
  }
}

/** Validate a value against a schema type. Never includes the value in messages. */
export function validateValue(spec: VarSpec, value: string): ValueCheck {
  if (value === '') return { ok: true };
  switch (spec.type) {
    case 'string':
    case 'secret':
      return { ok: true };
    case 'int': {
      if (!/^[+-]?\d+$/.test(value)) return { ok: false, rule: 'EG003', message: 'Expected an integer' };
      const num = Number(value);
      if (!Number.isSafeInteger(num)) return { ok: false, rule: 'EG003', message: 'Expected a safe integer' };
      if (spec.min !== undefined && num < spec.min)
        return { ok: false, rule: 'EG003', message: `Expected an integer >= ${spec.min}` };
      if (spec.max !== undefined && num > spec.max)
        return { ok: false, rule: 'EG003', message: `Expected an integer <= ${spec.max}` };
      return { ok: true };
    }
    case 'port': {
      if (!/^\d{1,5}$/.test(value)) return { ok: false, rule: 'EG003', message: 'Expected a TCP port (1–65535)' };
      const num = Number(value);
      if (num < 1 || num > 65535) return { ok: false, rule: 'EG003', message: 'Expected a TCP port (1–65535)' };
      return { ok: true };
    }
    case 'bool':
      if (!/^(?:true|false|1|0|yes|no|on|off)$/i.test(value))
        return { ok: false, rule: 'EG003', message: 'Expected a boolean (true/false)' };
      return { ok: true };
    case 'url': {
      const url = parseUrl(value);
      if (!url || !['http:', 'https:'].includes(url.protocol) || !url.hostname)
        return { ok: false, rule: 'EG003', message: 'Expected a valid http(s) URL' };
      return { ok: true };
    }
    case 'https_url': {
      const url = parseUrl(value);
      if (!url || !url.hostname)
        return { ok: false, rule: 'EG003', message: 'Expected a valid HTTPS URL' };
      if (url.protocol === 'http:')
        return { ok: false, rule: 'EG004', message: 'Insecure http:// URL where HTTPS is required' };
      if (url.protocol !== 'https:')
        return { ok: false, rule: 'EG003', message: 'Expected a valid HTTPS URL' };
      return { ok: true };
    }
    case 'email': {
      if (value.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(value))
        return { ok: false, rule: 'EG003', message: 'Expected a valid email address' };
      return { ok: true };
    }
    case 'enum': {
      if (!spec.enumValues || !spec.enumValues.includes(value))
        return {
          ok: false,
          rule: 'EG003',
          message: spec.secret
            ? `Expected one of ${(spec.enumValues ?? []).length} configured enum values`
            : `Expected one of: ${(spec.enumValues ?? []).join(', ')}`,
        };
      return { ok: true };
    }
    case 'postgres_url': {
      const url = parseUrl(value);
      if (!url || !url.hostname || !['postgres:', 'postgresql:'].includes(url.protocol))
        return { ok: false, rule: 'EG003', message: 'Expected a postgres:// connection URL' };
      return { ok: true };
    }
    case 'redis_url': {
      const url = parseUrl(value);
      if (!url || !url.hostname || !['redis:', 'rediss:'].includes(url.protocol))
        return { ok: false, rule: 'EG003', message: 'Expected a redis:// or rediss:// connection URL' };
      return { ok: true };
    }
    case 'regex': {
      if (!spec.pattern) return { ok: false, rule: 'EG003', message: 'Schema regex is missing' };
      if (spec.pattern.length > 256 || /\([^)]*[+*][^)]*\)[+*{]/.test(spec.pattern))
        return { ok: false, rule: 'EG003', message: 'Schema regex is too complex or unsafe' };
      let re: RegExp;
      try {
        re = new RegExp(spec.pattern);
      } catch {
        return { ok: false, rule: 'EG003', message: 'Schema regex is invalid' };
      }
      if (value.length > 4096 || !re.test(value))
        return { ok: false, rule: 'EG003', message: 'Value does not match the required pattern' };
      return { ok: true };
    }
    default:
      return { ok: true };
  }
}

export const parseEnvFile = parseEnv;
export const parseSchemaFile = parseSchema;
export const validateEnvValue = validateValue;

export function escapeHtml(value: string): string {
  return String(value)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}
