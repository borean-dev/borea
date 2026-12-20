import { buildHeaderChecks, parseHeaderInput } from './headers.ts';
import {
  findBypassHosts,
  getDirective,
  getEffectiveObjectSources,
  getEffectiveScriptSources,
  hasKeyword,
  parseCsp,
  tokenIsScheme,
} from './parser.ts';
import { RULE_BY_ID } from './rules.ts';
import { buildStrictCsp, generateNonce } from './strict.ts';
import type {
  AuditDiff,
  AuditOptions,
  AuditResult,
  Finding,
  FindingCounts,
  GradeResult,
  HeaderCheck,
  ParsedDirective,
  RuleMetadata,
  Severity,
} from './types.ts';

const PENALTY_BY_SEVERITY: Record<Severity, number> = {
  critical: 30,
  high: 16,
  medium: 8,
  low: 3,
};

const HEADER_PENALTY: Record<string, number> = {
  'strict-transport-security': 2,
  'x-frame-options': 5,
  'referrer-policy': 4,
  'permissions-policy': 3,
  'cross-origin-opener-policy': 3,
  'cross-origin-embedder-policy': 2,
};

const DEFAULT_PLACEHOLDER_NONCE = 'REPLACE_WITH_PER_RESPONSE_NONCE';

function finding(ruleId: string, message: string, directive?: string, evidence?: string): Finding {
  const rule = RULE_BY_ID[ruleId] as RuleMetadata;
  return {
    id: rule.id,
    ruleId: rule.id,
    slug: rule.slug,
    title: rule.title,
    severity: rule.severity,
    category: rule.category,
    ...(directive ? { directive } : {}),
    message,
    ...(evidence ? { evidence } : {}),
    remediation: rule.remediation,
    reference: rule.reference,
  };
}

function countFindings(findings: Finding[]): FindingCounts {
  const counts: FindingCounts = { critical: 0, high: 0, medium: 0, low: 0, total: findings.length };
  for (const item of findings) counts[item.severity] += 1;
  return counts;
}

function computeGrade(findings: Finding[], headerChecks: HeaderCheck[]): GradeResult {
  let penalty = 0;
  for (const item of findings) penalty += PENALTY_BY_SEVERITY[item.severity];
  for (const check of headerChecks) {
    if (!check.scored || check.status === 'pass') continue;
    penalty += HEADER_PENALTY[check.key] ?? 2;
  }
  const score = Math.max(0, Math.min(100, 100 - penalty));
  let letter: GradeResult['letter'];
  let label: string;
  if (score >= 90) {
    letter = 'A';
    label = 'Strong policy';
  } else if (score >= 80) {
    letter = 'B';
    label = 'Good, with gaps';
  } else if (score >= 65) {
    letter = 'C';
    label = 'Needs hardening';
  } else if (score >= 50) {
    letter = 'D';
    label = 'Weak';
  } else {
    letter = 'F';
    label = 'Critical exposure';
  }
  return { letter, score, label };
}

function directiveDisplay(name: string, values: string[]): string {
  return values.length ? `${name} ${values.join(' ')}` : name;
}

const MAX_DUPLICATE_FINDINGS = 50;
// Two previews plus " | ignored: " fit in 200 characters. Never join a long
// first directive again for every ignored definition.
const PREVIEW_LENGTH = 94;

function directivePreview({ name, values }: ParsedDirective): string {
  let text = name;
  for (const value of values) {
    if (text.length > PREVIEW_LENGTH) break;
    text += ' ' + value.slice(0, PREVIEW_LENGTH - text.length);
  }
  return text.length > PREVIEW_LENGTH ? `${text.slice(0, PREVIEW_LENGTH - 1)}…` : text;
}

export function auditCsp(input: string | Record<string, unknown>, options: AuditOptions = {}): AuditResult {
  const parsedHeaders = parseHeaderInput(input);
  const combinedCsp = parsedHeaders.cspHeaders.join(', ');
  const parsedCsp = parseCsp(combinedCsp);
  const headerChecks = buildHeaderChecks(parsedHeaders.headers);
  const findings: Finding[] = [];

  const scriptSources = getEffectiveScriptSources(parsedCsp);
  const scriptTokens = scriptSources?.tokens ?? [];
  const scriptName = scriptSources?.name ?? 'script-src';
  const attributes = getEffectiveScriptSources(parsedCsp, 'attr');
  const evaluation = getEffectiveScriptSources(parsedCsp, 'eval');

  // CS001: report a shared fallback once, but inspect both independent overrides.
  const shared = scriptSources?.name === attributes?.name;
  for (const source of [scriptSources, shared ? undefined : attributes]) {
    if (!source || !hasKeyword(source.tokens, 'unsafe-inline')) continue;
    const scope = shared ? 'inline scripts and event handlers' : source === attributes ? 'event handlers' : 'inline scripts';
    findings.push(
      finding(
        'CS001',
        `${source.name} contains 'unsafe-inline' for ${scope}. Injected code can run in browsers that honor this keyword.`,
        source.name,
        directiveDisplay(source.name, source.directive.values),
      ),
    );
  }

  // CS002: script-src-elem and script-src-attr do not govern eval().
  if (evaluation && hasKeyword(evaluation.tokens, 'unsafe-eval')) {
    findings.push(
      finding(
        'CS002',
        `'unsafe-eval' is allowed by ${evaluation.name}, so eval(), new Function(), and string-to-code sinks can execute attacker-controlled strings.`,
        evaluation.name,
        directiveDisplay(evaluation.name, evaluation.directive.values),
      ),
    );
  }

  // CS003: wildcard * or https:/http: scheme source in script-src/default-src.
  // default-src is checked even when script-src exists because default-src still
  // governs every fetch directive that lacks an explicit override.
  const broadScopes: { name: string; tokens: string[] }[] = [];
  if (scriptSources) {
    const broad = scriptTokens.filter(
      (token) => token.kind === 'wildcard' || tokenIsScheme(token, 'https:') || tokenIsScheme(token, 'http:'),
    );
    if (broad.length > 0 && scriptSources.name !== 'default-src') {
      broadScopes.push({ name: scriptSources.name, tokens: broad.map((token) => token.raw) });
    } else if (broad.length > 0) {
      broadScopes.push({ name: 'default-src', tokens: broad.map((token) => token.raw) });
    }
  }
  const defaultDirective = getDirective(parsedCsp, 'default-src');
  if (
    defaultDirective &&
    !broadScopes.some((scope) => scope.name === 'default-src')
  ) {
    const broad = defaultDirective.tokens.filter(
      (token) => token.kind === 'wildcard' || tokenIsScheme(token, 'https:') || tokenIsScheme(token, 'http:'),
    );
    if (broad.length > 0) {
      broadScopes.push({ name: 'default-src', tokens: broad.map((token) => token.raw) });
    }
  }
  if (broadScopes.length > 0) {
    findings.push(
      finding(
        'CS003',
        `${broadScopes.map((scope) => `${scope.name} uses ${scope.tokens.join(', ')}`).join('; ')}. A wildcard or https:/http: scheme allows resources from arbitrary hosts, including attacker-controlled origins.`,
        broadScopes.map((scope) => scope.name).join(', '),
        broadScopes.map((scope) => `${scope.name} ${scope.tokens.join(' ')}`).join('; '),
      ),
    );
  }

  // CS004: data: URI in script-src or object-src
  const dataLocations: string[] = [];
  const dataEvidence: string[] = [];
  const objectSources = getEffectiveObjectSources(parsedCsp);
  for (const source of [scriptSources, objectSources]) {
    if (!source) continue;
    const dataTokens = source.tokens.filter((token) => token.kind === 'scheme' && token.lower === 'data:');
    if (dataTokens.length > 0) {
      if (!dataLocations.includes(source.name)) dataLocations.push(source.name);
      dataEvidence.push(...dataTokens.map((token) => `${source.name} ${token.raw}`));
    }
  }
  if (dataLocations.length > 0) {
    findings.push(
      finding(
        'CS004',
        `data: URIs are allowed in ${dataLocations.join(' and ')}. An attacker can embed a complete script or document in a data: URL and execute it from an injection point.`,
        dataLocations.join(', '),
        dataEvidence.join('; '),
      ),
    );
  }

  // CS005: known JSONP/AngularJS/CDN bypass hosts in script-src
  if (scriptSources) {
    for (const match of findBypassHosts(scriptSources.tokens)) {
      findings.push(
        finding(
          'CS005',
          `${match.token.raw} allows ${match.bypass.label} (${match.bypass.host}) in ${scriptSources.name}. ${match.bypass.gadget}`,
          scriptName,
          match.token.raw,
        ),
      );
    }
  }

  // CS006: missing object-src 'none'
  const objectDirective = getDirective(parsedCsp, 'object-src');
  if (!objectDirective) {
    findings.push(
      finding(
        'CS006',
        "object-src 'none' is missing. The browser falls back to default-src or leaves plugin/object loading available, increasing the attack surface.",
        'object-src',
        objectSources?.directive ? directiveDisplay(objectSources.directive.name, objectSources.directive.values) : undefined,
      ),
    );
  } else if (!(hasKeyword(objectDirective.tokens, 'none') && objectDirective.tokens.length === 1)) {
    findings.push(
      finding(
        'CS006',
        objectDirective.tokens.length === 0 || !hasKeyword(objectDirective.tokens, 'none')
          ? "object-src is present but does not contain 'none'. Legacy object/embed/plugin content remains loadable."
          : "object-src combines 'none' with other sources; emit exactly object-src 'none'.",
        'object-src',
        directiveDisplay('object-src', objectDirective.values),
      ),
    );
  }

  // CS007: missing base-uri 'none'/'self'
  const baseUri = getDirective(parsedCsp, 'base-uri');
  if (!baseUri) {
    findings.push(
      finding(
        'CS007',
        "base-uri is missing. base-uri does not fall back to default-src, so an injected <base href> can redirect relative scripts and forms to an attacker origin.",
        'base-uri',
      ),
    );
  } else {
    const hasNone = hasKeyword(baseUri.tokens, 'none');
    const hasSelf = hasKeyword(baseUri.tokens, 'self');
    const hasWildcard = baseUri.tokens.some((token) => token.kind === 'wildcard');
    if ((!hasNone && !hasSelf) || hasWildcard || (hasNone && baseUri.tokens.length > 1)) {
      findings.push(
        finding(
          'CS007',
          "base-uri is not restricted to 'none' or 'self'. Use base-uri 'none' (recommended) or base-uri 'self'.",
          'base-uri',
          directiveDisplay('base-uri', baseUri.values),
        ),
      );
    }
  }

  // CS008: missing frame-ancestors (clickjacking)
  const frameAncestors = getDirective(parsedCsp, 'frame-ancestors');
  if (!frameAncestors) {
    findings.push(
      finding(
        'CS008',
        "frame-ancestors is missing. The page can be framed by other origins for clickjacking and UI-redress attacks; X-Frame-Options is not a complete modern substitute.",
        'frame-ancestors',
      ),
    );
  } else {
    const weak =
      frameAncestors.tokens.length === 0 ||
      frameAncestors.tokens.some(
        (token) => token.kind === 'wildcard' || tokenIsScheme(token, 'https:') || tokenIsScheme(token, 'http:'),
      );
    if (weak) {
      findings.push(
        finding(
          'CS008',
          "frame-ancestors is present but allows all or broad origins. Use frame-ancestors 'none' (or a precise allowlist).",
          'frame-ancestors',
          directiveDisplay('frame-ancestors', frameAncestors.values),
        ),
      );
    }
  }

  // CS009: missing default-src
  if (!getDirective(parsedCsp, 'default-src')) {
    findings.push(
      finding(
        'CS009',
        "default-src is missing. Any fetch directive that is not listed has no restriction, so the policy fails open for new or forgotten resource types.",
        'default-src',
      ),
    );
  }

  // CS010: duplicate CSP directives (first wins, browser ignores second)
  const duplicateCount = Math.min(parsedCsp.duplicates.length, MAX_DUPLICATE_FINDINGS);
  const omitted = parsedCsp.duplicates.length - duplicateCount;
  for (let i = 0; i < duplicateCount; i++) {
    const { first, ignored, name } = parsedCsp.duplicates[i];
    const summary = omitted && i === duplicateCount - 1 ? ` ${omitted} more duplicates omitted.` : '';
    const directive = name.slice(0, PREVIEW_LENGTH);
    findings.push(
      finding(
        'CS010',
        `Duplicate directive '${directive}' (positions ${first.index + 1} and ${ignored.index + 1}). Browsers keep the first definition and ignore the second.${summary}`,
        directive,
        `${directivePreview(first)} | ignored: ${directivePreview(ignored)}`,
      ),
    );
  }

  // CS011: insecure http:// mixed-content source
  const seenHttp = new Set<string>();
  for (const policy of parsedCsp.policies) {
    for (const directive of policy.directives) {
      if (directive.duplicate) continue;
      for (const token of directive.tokens) {
        const isScriptScope =
          directive.name === 'script-src' || directive.name === 'script-src-elem' || directive.name === 'default-src';
        const insecure =
          token.lower.startsWith('http://') ||
          (token.kind === 'scheme' && token.lower === 'http:' && !isScriptScope);
        if (!insecure) continue;
        const key = `${directive.name}|${token.raw}`;
        if (seenHttp.has(key)) continue;
        seenHttp.add(key);
        findings.push(
          finding(
            'CS011',
            `Insecure http:// source ${token.raw} in ${directive.name} permits mixed-content loading that can be tampered with in transit.`,
            directive.name,
            `${directive.name} ${token.raw}`,
          ),
        );
      }
    }
  }

  // CS012: missing upgrade-insecure-requests
  if (!getDirective(parsedCsp, 'upgrade-insecure-requests')) {
    findings.push(
      finding(
        'CS012',
        'upgrade-insecure-requests is missing. Legacy http:// subresource references are not automatically upgraded to HTTPS.',
        'upgrade-insecure-requests',
      ),
    );
  }

  // CS013: missing or weak HSTS
  const hsts = headerChecks.find((check) => check.key === 'strict-transport-security');
  if (hsts && (hsts.status === 'missing' || hsts.status === 'fail')) {
    findings.push(
      finding(
        'CS013',
        `${hsts.summary} HSTS must be present with max-age of at least 31536000 seconds.`,
        'Strict-Transport-Security',
        hsts.value ?? undefined,
      ),
    );
  }

  // CS014: missing X-Content-Type-Options: nosniff
  const nosniff = headerChecks.find((check) => check.key === 'x-content-type-options');
  if (nosniff && (nosniff.status === 'missing' || nosniff.status === 'fail')) {
    findings.push(
      finding(
        'CS014',
        `${nosniff.summary} Send X-Content-Type-Options: nosniff on every response to prevent MIME sniffing.`,
        'X-Content-Type-Options',
        nosniff.value ?? undefined,
      ),
    );
  }

  // CS015: nonce without strict-dynamic or broken by unsafe-inline fallback
  if (scriptSources) {
    const nonces = scriptTokens.filter((token) => token.kind === 'nonce');
    const hasStrictDynamic = hasKeyword(scriptTokens, 'strict-dynamic');
    const hasUnsafeInline = hasKeyword(scriptTokens, 'unsafe-inline');
    if (nonces.length > 0 && (!hasStrictDynamic || hasUnsafeInline)) {
      const reasons: string[] = [];
      if (hasUnsafeInline) {
        reasons.push("'unsafe-inline' is present, so CSP2 browsers ignore the nonce and allow all inline script");
      }
      if (!hasStrictDynamic) {
        reasons.push("'strict-dynamic' is absent, so host allowlists remain active and can load injected scripts");
      }
      findings.push(
        finding(
          'CS015',
          `${scriptSources.name} contains nonce ${nonces.map((token) => token.raw).join(', ')} but ${reasons.join('; ')}.`,
          scriptName,
          directiveDisplay(scriptName, scriptSources.directive.values),
        ),
      );
    }
  }

  // CS016: Report-Only policies are not part of the enforcing policy list.
  if (!parsedCsp.policies.some((policy) => policy.directives.length > 0)) {
    findings.push(
      finding(
        'CS016',
        parsedHeaders.cspReportOnly.length
          ? 'Only a Report-Only policy was found. It reports violations but does not block them.'
          : 'No enforcing Content-Security-Policy was found. Scripts are unrestricted by CSP.',
        'Content-Security-Policy',
      ),
    );
  }

  const counts = countFindings(findings);
  const grade = computeGrade(findings, headerChecks);
  const hardenedNonce = options.nonce ?? DEFAULT_PLACEHOLDER_NONCE;
  const strict = buildStrictCsp({ nonce: hardenedNonce });
  const notes = [...strict.notes];
  if (!options.nonce) {
    notes.unshift(
      'The hardened rewrite uses a placeholder nonce for output; generate a fresh 128-bit random nonce for every response.',
    );
  }

  return {
    input: {
      kind: parsedHeaders.kind,
      cspHeaders: parsedHeaders.cspHeaders,
      headerNames: Object.keys(parsedHeaders.headers).sort(),
    },
    parsed: {
      policies: parsedCsp.policies.length,
      directives: parsedCsp.policies
        .flatMap((policy) => policy.directives)
        .map((directive) => ({
          name: directive.name,
          values: directive.values,
          duplicate: directive.duplicate,
        })),
      duplicates: parsedCsp.duplicates.map((duplicate) => ({
        directive: duplicate.name,
        ignoredIndex: duplicate.ignored.index,
        firstIndex: duplicate.first.index,
      })),
      invalidSegments: parsedCsp.policies.flatMap((policy) => policy.invalidSegments),
    },
    headerChecks,
    findings,
    counts,
    grade,
    hardened: {
      nonce: strict.nonce,
      policy: strict.policy,
      directives: strict.directives,
      headers: strict.headers,
      headerBlock: strict.headerBlock,
      notes,
    },
  };
}

export const auditCspHeaders = auditCsp;
export const auditPolicy = auditCsp;
export const auditHeaders = auditCsp;

export function auditWithFreshNonce(input: string | Record<string, unknown>): AuditResult {
  return auditCsp(input, { nonce: generateNonce() });
}

function findingKey(item: Finding): string {
  return `${item.ruleId}|${item.directive ?? ''}|${item.evidence ?? ''}|${item.message}`;
}

export function diffAudits(before: AuditResult, after: AuditResult): AuditDiff {
  const beforeKeys = new Set(before.findings.map(findingKey));
  const afterKeys = new Set(after.findings.map(findingKey));
  const newFindings = after.findings.filter((item) => !beforeKeys.has(findingKey(item)));
  const resolvedFindings = before.findings.filter((item) => !afterKeys.has(findingKey(item)));
  const persistentFindings = after.findings.filter((item) => beforeKeys.has(findingKey(item)));
  return {
    gradeBefore: before.grade.letter,
    gradeAfter: after.grade.letter,
    scoreBefore: before.grade.score,
    scoreAfter: after.grade.score,
    newFindings,
    resolvedFindings,
    persistentFindings,
    changed:
      newFindings.length > 0 ||
      resolvedFindings.length > 0 ||
      before.grade.letter !== after.grade.letter,
  };
}
