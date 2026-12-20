import {
  hasUrlCredentials,
  isSecretSpec,
  isWeakSecret,
  matchLiveCredential,
  parseEnv,
  parseSchema,
  validateValue,
  type ParsedEnv,
  type Schema,
  type VarSpec,
  type VarType,
} from './env.ts';

export type RuleId =
  | 'EG001'
  | 'EG002'
  | 'EG003'
  | 'EG004'
  | 'EG005'
  | 'EG006'
  | 'EG007'
  | 'EG008'
  | 'EG009'
  | 'EG010'
  | 'EG011'
  | 'EG012'
  | 'EG013'
  | 'EG014';

export interface RuleInfo {
  id: RuleId;
  slug: string;
  title: string;
  severity: 'error' | 'warning';
  summary: string;
  why: string;
  fix: string;
}

export const rules: Record<RuleId, RuleInfo> = {
  EG001: {
    id: 'EG001',
    slug: 'missing-required-variable',
    title: 'Missing required variable',
    severity: 'error',
    summary: 'A variable declared required in the contract is absent or empty.',
    why: 'Boot-time failures and partial deploys happen when a required setting is missing from one environment.',
    fix: 'Add the variable to the environment with a valid value, or mark it optional in the contract.',
  },
  EG002: {
    id: 'EG002',
    slug: 'undeclared-stray-variable',
    title: 'Undeclared stray variable',
    severity: 'error',
    summary: 'The environment contains a variable that is not declared in the contract.',
    why: 'Stray variables cause config drift, typo bugs and undocumented dependencies between environments.',
    fix: 'Declare the variable with a type in the contract or remove it from the environment file.',
  },
  EG003: {
    id: 'EG003',
    slug: 'invalid-type-port-url',
    title: 'Invalid type, port or URL',
    severity: 'error',
    summary: 'A value does not satisfy its declared type (int, port, bool, url, email, enum, regex or connection URL).',
    why: 'Invalid typed values fail late at runtime after deployment instead of failing the pull request.',
    fix: 'Correct the value to match the declared type or fix the schema declaration if the type changed.',
  },
  EG004: {
    id: 'EG004',
    slug: 'insecure-http-production-url',
    title: 'Insecure http:// production URL',
    severity: 'error',
    summary: 'A URL uses plaintext http:// in production or where https_url is required.',
    why: 'Plaintext origins leak credentials, cookies and tokens and break secure-cookie and callback assumptions.',
    fix: 'Use an https:// URL (or rediss:// for Redis) and terminate TLS at the edge.',
  },
  EG005: {
    id: 'EG005',
    slug: 'weak-placeholder-secret',
    title: 'Weak or placeholder secret',
    severity: 'error',
    summary: 'A secret-like key uses a weak, default or placeholder value.',
    why: 'Placeholder secrets copied from examples are routinely deployed unchanged and become trivial takeover paths.',
    fix: 'Generate a high-entropy secret from your secret manager and rotate any placeholder that reached an environment.',
  },
  EG006: {
    id: 'EG006',
    slug: 'live-credential-in-env-example',
    title: 'Live credential pattern in .env.example',
    severity: 'error',
    summary: 'A template or schema file contains a value matching a live AWS, GitHub, Stripe, Polar or PEM private key credential.',
    why: 'Example files are committed and shared widely; a real-looking credential pattern invites immediate abuse.',
    fix: 'Replace the value with a clearly synthetic placeholder and rotate the real credential immediately.',
  },
  EG007: {
    id: 'EG007',
    slug: 'duplicate-key-override',
    title: 'Duplicate key override',
    severity: 'error',
    summary: 'The same key is defined more than once and the later line silently overrides the earlier one.',
    why: 'The effective configuration depends on line order, which is invisible in diffs and reviews.',
    fix: 'Keep a single definition per key and delete the stale duplicate.',
  },
  EG008: {
    id: 'EG008',
    slug: 'trailing-whitespace-crlf-hazard',
    title: 'Trailing whitespace or CRLF hazard',
    severity: 'error',
    summary: 'A line has trailing whitespace or the file uses CRLF line endings that some dotenv loaders retain.',
    why: 'Unexpected spaces or carriage returns inside secrets and URLs cause authentication and signature mismatches.',
    fix: 'Trim trailing whitespace and save the file with LF line endings.',
  },
  EG009: {
    id: 'EG009',
    slug: 'unquoted-shell-metacharacters',
    title: 'Unquoted shell metacharacters',
    severity: 'error',
    summary: 'An unquoted value contains shell metacharacters such as semicolons, pipes, redirection, ampersands or dollar signs.',
    why: 'Shell-sourced env files and naive loaders can truncate values or execute command substitutions.',
    fix: 'Wrap the value in single or double quotes and avoid shell expansion in env files.',
  },
  EG010: {
    id: 'EG010',
    slug: 'production-debug-misconfiguration',
    title: 'Production NODE_ENV or DEBUG misconfiguration',
    severity: 'error',
    summary: 'DEBUG is enabled in production, or NODE_ENV is not production in a production environment.',
    why: 'Debug mode leaks stack traces, SQL, tokens and request details and can change security defaults.',
    fix: 'Set DEBUG=false and NODE_ENV=production in production environments.',
  },
  EG011: {
    id: 'EG011',
    slug: 'missing-tls-sslmode-disable',
    title: 'Missing TLS with sslmode=disable',
    severity: 'error',
    summary: 'A database connection URL explicitly disables TLS with sslmode=disable.',
    why: 'Unencrypted database connections expose credentials and data on the network path.',
    fix: 'Use sslmode=require or stronger (verify-full where supported) for production databases.',
  },
  EG012: {
    id: 'EG012',
    slug: 'reused-secret-value',
    title: 'Secret value reused across keys',
    severity: 'error',
    summary: 'The same secret value is assigned to more than one environment key.',
    why: 'Shared secrets collapse blast-radius boundaries and make independent rotation impossible.',
    fix: 'Generate a distinct secret for each key and rotate the reused value.',
  },
  EG013: {
    id: 'EG013',
    slug: 'compose-undefined-variable',
    title: 'Docker Compose undefined variable',
    severity: 'error',
    summary: 'Docker Compose interpolates a variable that is not declared in the environment contract.',
    why: 'Compose silently substitutes an empty string for undefined variables, producing broken or insecure services.',
    fix: 'Declare the variable in the contract, provide a safe default, or remove the unused interpolation.',
  },
  EG014: {
    id: 'EG014',
    slug: 'kubernetes-configmap-secret',
    title: 'Kubernetes ConfigMap stores a secret',
    severity: 'error',
    summary: 'A Kubernetes ConfigMap contains a secret-like key or a value matching a live credential pattern.',
    why: 'ConfigMaps are readable by broad RBAC roles and are not encrypted at rest like Secrets.',
    fix: 'Move the value to a Kubernetes Secret and reference it with secretKeyRef.',
  },
};

export const ruleList: RuleInfo[] = (Object.keys(rules) as RuleId[]).map((id) => rules[id]);
export const RULES = ruleList;
export const RULE_IDS: RuleId[] = Object.keys(rules) as RuleId[];
export function rulePath(id: RuleId): string {
  return `/rules/${rules[id].id.toLowerCase()}-${rules[id].slug}`;
}

export interface Finding {
  rule: RuleId;
  severity: 'error' | 'warning';
  file: string;
  key?: string;
  line?: number;
  message: string;
}

export interface ReportSummary {
  total: number;
  errors: number;
  warnings: number;
  rules: RuleId[];
}

export interface Report {
  product: 'envguard';
  version: '1.0.0';
  filename: string;
  schemaFilename?: string;
  production: boolean;
  redacted: true;
  findings: Finding[];
  byRule: Partial<Record<RuleId, number>>;
  summary: ReportSummary;
  checked: {
    variables: number;
    declared: number;
    duplicates: number;
  };
}

export interface ValidateOptions {
  filename?: string;
  schemaFilename?: string;
  production?: boolean;
  compose?: string;
  composeName?: string;
  kubernetes?: string;
  kubernetesName?: string;
  scanSecrets?: boolean;
}

function basename(path: string): string {
  const at = Math.max(path.lastIndexOf('/'), path.lastIndexOf('\\'));
  return at === -1 ? path : path.slice(at + 1);
}
function isExampleFilename(filename: string): boolean {
  return /(?:example|sample|template)/i.test(basename(filename)) || /^\.env\.(?:example|sample|template)$/i.test(basename(filename));
}
function isProductionFilename(filename: string): boolean {
  const base = basename(filename);
  return /(?:^|[._-])prod(?:uction)?(?:[._-]|$)/i.test(base);
}

function scanSchemaForLiveSecrets(
  schemaText: string,
  schemaFilename: string,
  add: (rule: RuleId, key: string | undefined, line: number | undefined, message: string, file?: string) => void,
): void {
  if (schemaText.trim().startsWith('{')) return;
  const parsed = parseEnv(schemaText);
  for (const entry of parsed.entries) {
    const label = matchLiveCredential(entry.value);
    if (label)
      add(
        'EG006',
        entry.key,
        entry.line,
        `${entry.key} contains a live ${label} pattern in the contract example; replace it with a synthetic placeholder`,
        schemaFilename,
      );
  }
}

function scanCompose(
  compose: string,
  schema: Schema | undefined,
  composeName: string,
  add: (rule: RuleId, key: string | undefined, line: number | undefined, message: string, file?: string) => void,
): void {
  if (!schema) return;
  const lines = compose.split(/\r\n|\n|\r/);
  const seen = new Set<string>();
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (line.trimStart().startsWith('#')) continue;
    const re = /\$\$|\$\{([A-Za-z_][A-Za-z0-9_]*)(?:[^{}]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)/g;
    let match: RegExpExecArray | null;
    while ((match = re.exec(line))) {
      if (match[0] === '$$') continue;
      const name = match[1] ?? match[2];
      if (!name || schema.vars.has(name)) continue;
      const key = `${name}:${i + 1}`;
      if (seen.has(key)) continue;
      seen.add(key);
      add(
        'EG013',
        name,
        i + 1,
        `${name} is referenced in ${composeName} but not declared in the contract`,
        composeName,
      );
    }
  }
}

function scanKubernetes(
  manifest: string,
  manifestName: string,
  add: (rule: RuleId, key: string | undefined, line: number | undefined, message: string, file?: string) => void,
): void {
  const lines = manifest.split(/\r\n|\n|\r/);
  let kind = '';
  let docName = '';
  let inMetadata = false;
  let metadataIndent = 0;
  let inData = false;
  let dataIndent = 0;
  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i];
    const trimmed = raw.trim();
    const indent = raw.length - raw.trimStart().length;
    if (trimmed === '---') {
      kind = '';
      docName = '';
      inMetadata = false;
      inData = false;
      continue;
    }
    if (!trimmed || trimmed.startsWith('#')) continue;
    const kindMatch = /^kind:\s*([A-Za-z]+)\s*(?:#.*)?$/.exec(trimmed);
    if (kindMatch && indent === 0) {
      kind = kindMatch[1];
      inData = false;
      inMetadata = false;
      continue;
    }
    if (kind === 'ConfigMap') {
      if (/^metadata:\s*$/.test(trimmed)) {
        inMetadata = true;
        metadataIndent = indent;
        continue;
      }
      if (inMetadata) {
        if (indent <= metadataIndent && !/^metadata:/.test(trimmed)) inMetadata = false;
        else {
          const nameMatch = /^name:\s*["']?([A-Za-z0-9_.-]+)["']?\s*(?:#.*)?$/.exec(trimmed);
          if (nameMatch) docName = nameMatch[1];
        }
      }
      if (/^data:\s*$/.test(trimmed)) {
        inData = true;
        dataIndent = indent;
        continue;
      }
      if (inData) {
        if (indent <= dataIndent) {
          inData = false;
        } else {
          const entry = /^([A-Za-z0-9_.-]+):\s*(.*)$/.exec(trimmed);
          if (entry) {
            const dataKey = entry[1];
            let value = entry[2].trim();
            if (
              (value.startsWith('"') && value.endsWith('"')) ||
              (value.startsWith("'") && value.endsWith("'"))
            )
              value = value.slice(1, -1);
            const label = matchLiveCredential(value);
            if (isSecretSpec(undefined, dataKey) || label) {
              add(
                'EG014',
                dataKey,
                i + 1,
                `ConfigMap ${docName || '(unnamed)'} stores secret-like key ${dataKey}; use a Kubernetes Secret and secretKeyRef`,
                manifestName,
              );
            }
          }
        }
      }
    }
  }
}

export function validateEnvContract(
  envText: string,
  schemaText?: string,
  options: ValidateOptions = {},
): Report {
  const filename = options.filename || '.env';
  const schemaFilename =
    options.schemaFilename || (schemaText !== undefined ? '.env.example' : undefined);
  const parsed: ParsedEnv = parseEnv(envText ?? '');
  const schema: Schema | undefined =
    schemaText !== undefined && schemaText.trim() !== ''
      ? parseSchema(schemaText, schemaFilename)
      : undefined;
  const findings: Finding[] = [];
  const seen = new Set<string>();
  const add = (
    rule: RuleId,
    key: string | undefined,
    line: number | undefined,
    message: string,
    file = filename,
  ) => {
    const id = `${rule}|${file}|${key ?? ''}|${line ?? ''}|${message}`;
    if (seen.has(id)) return;
    seen.add(id);
    findings.push({
      rule,
      severity: rules[rule].severity,
      file,
      ...(key ? { key } : {}),
      ...(line ? { line } : {}),
      message,
    });
  };

  const effective = parsed.byKey;
  const nodeEnv = effective.get('NODE_ENV')?.value.trim().toLowerCase();
  const production =
    options.production === true ||
    nodeEnv === 'production' ||
    isProductionFilename(filename);
  // When validating a Compose or Kubernetes input with no .env target, do not
  // report every declared variable as missing from an empty env string.
  const envSupplied =
    envText.trim() !== '' || (options.compose === undefined && options.kubernetes === undefined);

  if (schema && envSupplied) {
    for (const spec of schema.vars.values()) {
      const entry = effective.get(spec.key);
      if (!entry || entry.value === '') {
        if (spec.required)
          add(
            'EG001',
            spec.key,
            entry?.line,
            `${spec.key} is required by the contract but is missing or empty`,
          );
        continue;
      }
      const check = validateValue(spec, entry.value);
      if (!check.ok) {
        add(
          check.rule ?? 'EG003',
          spec.key,
          entry.line,
          `${spec.key}: ${check.message ?? 'value does not match its declared type'}`,
        );
      } else if (
        spec.type === 'url' &&
        production &&
        /^http:\/\//i.test(entry.value.trim())
      ) {
        add(
          'EG004',
          spec.key,
          entry.line,
          `${spec.key} uses an insecure http:// URL in production; use HTTPS`,
        );
      }
    }
    for (const entry of effective.values()) {
      if (!schema.vars.has(entry.key))
        add('EG002', entry.key, entry.line, `${entry.key} is not declared in the contract`);
    }
  }

  // Weak or placeholder secret values.
  for (const entry of effective.values()) {
    if (!entry.value) continue;
    const spec: VarSpec | undefined = schema?.vars.get(entry.key);
    if (isSecretSpec(spec, entry.key) && isWeakSecret(entry.value))
      add('EG005', entry.key, entry.line, `${entry.key} uses a weak or placeholder secret value`);
  }

  // Live credential patterns in example/template targets and in the contract itself.
  if (isExampleFilename(filename) || options.scanSecrets === true) {
    for (const entry of effective.values()) {
      const label = matchLiveCredential(entry.value);
      if (label)
        add(
          'EG006',
          entry.key,
          entry.line,
          `${entry.key} contains a live ${label} pattern; replace it with a synthetic placeholder`,
        );
    }
  }
  if (schemaText !== undefined && schemaFilename && schemaText.trim() && !schemaText.trim().startsWith('{'))
    scanSchemaForLiveSecrets(schemaText, schemaFilename, add);

  // Duplicate keys.
  for (const duplicate of parsed.duplicates)
    add(
      'EG007',
      duplicate.key,
      duplicate.line,
      `Duplicate key ${duplicate.key} overrides the earlier definition on line ${duplicate.previousLine}`,
    );

  // Trailing whitespace / CRLF.
  if (parsed.crlf)
    add(
      'EG008',
      undefined,
      1,
      'File uses CRLF line endings; dotenv loaders may retain carriage returns in values',
    );
  for (const entry of parsed.entries) {
    if (entry.trailingWhitespace)
      add(
        'EG008',
        entry.key,
        entry.line,
        `Trailing whitespace after the value for ${entry.key} can leak into URLs and secrets`,
      );
  }

  // Unquoted shell metacharacters (angle-bracket placeholders are reported as EG005 instead).
  for (const entry of parsed.entries) {
    if (
      entry.quote === 'none' &&
      !/^<[^>]+>$/.test(entry.value) &&
      /[;&|<>$`]/.test(entry.value)
    )
      add(
        'EG009',
        entry.key,
        entry.line,
        `Unquoted value for ${entry.key} contains shell metacharacters; wrap it in quotes`,
      );
  }

  // Production debug / NODE_ENV misconfiguration.
  if (production) {
    for (const key of ['DEBUG', 'APP_DEBUG']) {
      const entry = effective.get(key);
      if (entry && /^(?:true|1|yes|on)$/i.test(entry.value.trim()))
        add('EG010', key, entry.line, `${key} is enabled in a production environment`);
    }
    const envEntry = effective.get('NODE_ENV');
    const forcedProduction = options.production === true || isProductionFilename(filename);
    if (envEntry && forcedProduction && envEntry.value.trim().toLowerCase() !== 'production')
      add('EG010', 'NODE_ENV', envEntry.line, 'NODE_ENV should be production in a production environment');
  }

  // Plaintext database TLS.
  for (const entry of effective.values()) {
    if (/sslmode\s*=\s*disable/i.test(entry.value))
      add('EG011', entry.key, entry.line, `${entry.key} disables database TLS with sslmode=disable`);
  }

  // Secret reuse across distinct keys.
  const byValue = new Map<string, { key: string; line: number; secret: boolean }[]>();
  for (const entry of effective.values()) {
    if (!entry.value) continue;
    const spec = schema?.vars.get(entry.key);
    const secret =
      isSecretSpec(spec, entry.key) || matchLiveCredential(entry.value) !== null;
    const group = byValue.get(entry.value) ?? [];
    group.push({ key: entry.key, line: entry.line, secret });
    byValue.set(entry.value, group);
  }
  for (const group of byValue.values()) {
    if (group.length < 2) continue;
    if (!group.some((item) => item.secret)) continue;
    const names = group.map((item) => item.key);
    const last = group[group.length - 1];
    add(
      'EG012',
      last.key,
      last.line,
      `Secret value is reused across keys ${names.join(', ')}; use distinct secrets`,
    );
  }

  if (options.compose !== undefined)
    scanCompose(options.compose, schema, options.composeName || 'docker-compose.yml', add);
  if (options.kubernetes !== undefined)
    scanKubernetes(options.kubernetes, options.kubernetesName || 'kubernetes.yaml', add);

  const byRule: Partial<Record<RuleId, number>> = {};
  for (const finding of findings) byRule[finding.rule] = (byRule[finding.rule] ?? 0) + 1;
  const errors = findings.filter((f) => f.severity === 'error').length;
  const warnings = findings.length - errors;
  return {
    product: 'envguard',
    version: '1.0.0',
    filename,
    ...(schemaFilename ? { schemaFilename } : {}),
    production,
    redacted: true,
    findings,
    byRule,
    summary: {
      total: findings.length,
      errors,
      warnings,
      rules: (Object.keys(byRule) as RuleId[]).sort(),
    },
    checked: {
      variables: effective.size,
      declared: schema ? schema.vars.size : 0,
      duplicates: parsed.duplicates.length,
    },
  };
}

export interface DriftEntry {
  key: string;
  status: 'missing' | 'extra' | 'changed' | 'type_drift';
  expectedType?: VarType;
  actualType?: VarType;
  expectedValue?: string;
  actualValue?: string;
  redacted: boolean;
  line?: number;
  reason: string;
}

export interface DriftReport {
  base: string;
  target: string;
  redacted: true;
  entries: DriftEntry[];
  missing: string[];
  extra: string[];
  changed: string[];
  typeDrift: string[];
  unchanged: number;
}

export interface DiffOptions {
  baseName?: string;
  targetName?: string;
  filename?: string;
  production?: boolean;
}

function inferActualType(key: string, value: string): VarType {
  if (/^postgres(?:ql)?:\/\//i.test(value)) return 'postgres_url';
  if (/^rediss?:\/\//i.test(value)) return 'redis_url';
  if (/^https:\/\//i.test(value)) return 'https_url';
  if (/^http:\/\//i.test(value)) return 'url';
  if (/^(?:true|false|1|0|yes|no|on|off)$/i.test(value)) return 'bool';
  if (/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(value)) return 'email';
  if ((key === 'PORT' || /_PORT$/.test(key)) && /^\d{1,5}$/.test(value)) return 'port';
  if (/^[+-]?\d+$/.test(value)) return 'int';
  return 'string';
}

/** Compare a production contract (.env.example) against a target env with secret-safe redaction. */
export function diffContracts(
  exampleText: string,
  envText: string,
  options: DiffOptions = {},
): DriftReport {
  const schema = parseSchema(exampleText, options.baseName);
  const baseParsed = parseEnv(exampleText);
  const targetParsed = parseEnv(envText);
  const baseName = options.baseName || 'production .env.example';
  const targetName = options.targetName || options.filename || 'staging .env';
  const entries: DriftEntry[] = [];
  const missing: string[] = [];
  const extra: string[] = [];
  const changed: string[] = [];
  const typeDrift: string[] = [];
  let unchanged = 0;

  const keys: string[] = [];
  const seen = new Set<string>();
  for (const key of baseParsed.byKey.keys()) {
    keys.push(key);
    seen.add(key);
  }
  for (const key of schema.vars.keys()) {
    if (!seen.has(key)) {
      keys.push(key);
      seen.add(key);
    }
  }
  for (const key of targetParsed.byKey.keys()) {
    if (!seen.has(key)) {
      keys.push(key);
      seen.add(key);
    }
  }

  // Collect all secret values across both files so aliases under neutral keys are also redacted.
  const secretValues = new Set<string>();
  for (const parsed of [baseParsed, targetParsed]) {
    for (const [k, entry] of parsed.byKey.entries()) {
      const sp = schema.vars.get(k);
      if (entry.value && (isSecretSpec(sp, k) || matchLiveCredential(entry.value) || hasUrlCredentials(entry.value))) {
        secretValues.add(entry.value);
      }
    }
  }
  const hasSecretQuery = (val: string | undefined): boolean =>
    Boolean(val && /[?&](?:token|key|api_?key|secret|password|passwd|auth|sig|signature|access_token)=/i.test(val));

  for (const key of keys) {
    const spec = schema.vars.get(key);
    const baseEntry = baseParsed.byKey.get(key);
    const targetEntry = targetParsed.byKey.get(key);
    const baseKnown = Boolean(baseEntry || spec);
    const baseValue = baseEntry?.value;
    const targetValue = targetEntry?.value;
    const sensitive = Boolean(
      isSecretSpec(spec, key) ||
        (baseValue !== undefined && (matchLiveCredential(baseValue) || hasUrlCredentials(baseValue) || hasSecretQuery(baseValue) || secretValues.has(baseValue))) ||
        (targetValue !== undefined && (matchLiveCredential(targetValue) || hasUrlCredentials(targetValue) || hasSecretQuery(targetValue) || secretValues.has(targetValue))),
    );
    const redact = (value: string | undefined): string | undefined =>
      value === undefined ? undefined : sensitive ? '[REDACTED]' : value;

    if (!targetEntry) {
      if (baseKnown) {
        missing.push(key);
        entries.push({
          key,
          status: 'missing',
          ...(spec ? { expectedType: spec.type } : {}),
          ...(redact(baseValue) !== undefined ? { expectedValue: redact(baseValue) } : {}),
          redacted: sensitive,
          reason: 'Declared in the production contract but absent from the target environment',
        });
      }
      continue;
    }
    if (!baseKnown) {
      extra.push(key);
      entries.push({
        key,
        status: 'extra',
        actualType: spec ? spec.type : inferActualType(key, targetValue ?? ''),
        ...(redact(targetValue) !== undefined ? { actualValue: redact(targetValue) } : {}),
        redacted: sensitive,
        line: targetEntry.line,
        reason: 'Present in the target environment but not declared in the production contract',
      });
      continue;
    }
    if (spec && targetValue !== '') {
      const check = validateValue(spec, targetValue ?? '');
      if (!check.ok) {
        typeDrift.push(key);
        entries.push({
          key,
          status: 'type_drift',
          expectedType: spec.type,
          actualType: inferActualType(key, targetValue ?? ''),
          ...(redact(baseValue) !== undefined ? { expectedValue: redact(baseValue) } : {}),
          ...(redact(targetValue) !== undefined ? { actualValue: redact(targetValue) } : {}),
          redacted: sensitive,
          line: targetEntry.line,
          reason: check.message ?? 'Target value does not match the declared type',
        });
        continue;
      }
    }
    if (baseValue !== targetValue) {
      changed.push(key);
      entries.push({
        key,
        status: 'changed',
        ...(spec ? { expectedType: spec.type } : {}),
        actualType: spec ? spec.type : inferActualType(key, targetValue ?? ''),
        ...(redact(baseValue) !== undefined ? { expectedValue: redact(baseValue) } : {}),
        ...(redact(targetValue) !== undefined ? { actualValue: redact(targetValue) } : {}),
        redacted: sensitive,
        line: targetEntry.line,
        reason: 'Value differs from the production contract example',
      });
    } else {
      unchanged++;
    }
  }

  return {
    base: baseName,
    target: targetName,
    redacted: true,
    entries,
    missing,
    extra,
    changed,
    typeDrift,
    unchanged,
  };
}

/** Scan an example/template env file for live credentials and weak placeholders. */
export function scanEnvExampleSecrets(
  content: string,
  filename = '.env.example',
): Report {
  return validateEnvContract(content, undefined, { filename, scanSecrets: true });
}

export function validateCompose(
  composeText: string,
  schemaText: string,
  options: { composeName?: string; schemaFilename?: string } = {},
): Report {
  return validateEnvContract('', schemaText, {
    filename: options.schemaFilename || '.env',
    schemaFilename: options.schemaFilename || '.env.example',
    compose: composeText,
    composeName: options.composeName || 'docker-compose.yml',
  });
}

export function validateKubernetes(
  manifestText: string,
  options: { manifestName?: string } = {},
): Report {
  return validateEnvContract('', undefined, {
    filename: '.env',
    kubernetes: manifestText,
    kubernetesName: options.manifestName || 'kubernetes.yaml',
  });
}
