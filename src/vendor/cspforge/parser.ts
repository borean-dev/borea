import { BYPASS_HOSTS, type BypassHost } from './rules.ts';
import type {
  CspToken,
  DuplicateDirective,
  ParsedCsp,
  ParsedDirective,
  ParsedPolicy,
} from './types.ts';

const KEYWORDS: Record<string, true> = {
  self: true,
  none: true,
  'unsafe-inline': true,
  'unsafe-eval': true,
  'strict-dynamic': true,
  'unsafe-hashes': true,
  'report-sample': true,
  'wasm-unsafe-eval': true,
  'inline-speculation-rules': true,
  'unsafe-allow-redirects': true,
};

const DIRECTIVE_NAME = /^[a-z][a-z0-9-]*$/i;
const SCHEME = /^[a-z][a-z0-9+.-]*:$/i;
const HOST_SOURCE = /^(?:[a-z0-9-]+\.)+[a-z0-9-]+(?::\d+)?(?:\/.*)?$/i;

function stripWholeQuotes(value: string): string {
  const trimmed = value.trim();
  if (trimmed.length >= 2) {
    const first = trimmed[0];
    const last = trimmed[trimmed.length - 1];
    if ((first === '"' || first === "'") && first === last && /[;\s]/.test(trimmed.slice(1, -1))) {
      return trimmed.slice(1, -1);
    }
  }
  return trimmed;
}

export function splitOutsideQuotes(value: string, delimiter: string): string[] {
  const parts: string[] = [];
  let current = '';
  let quote: string | null = null;
  for (let i = 0; i < value.length; i++) {
    const ch = value[i];
    if (quote) {
      current += ch;
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      current += ch;
      continue;
    }
    if (ch === delimiter) {
      parts.push(current);
      current = '';
      continue;
    }
    current += ch;
  }
  parts.push(current);
  return parts;
}

export function splitTokens(input: string): string[] {
  const tokens: string[] = [];
  let current = '';
  let quote: string | null = null;
  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    if (quote) {
      current += ch;
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      current += ch;
      continue;
    }
    if (/\s/.test(ch)) {
      if (current) {
        tokens.push(current);
        current = '';
      }
      continue;
    }
    current += ch;
  }
  if (current) tokens.push(current);
  return tokens;
}

export function classifyToken(raw: string): CspToken {
  let value = raw;
  let quoted = false;
  let quote: "'" | '"' | undefined;
  if (raw.length >= 2) {
    const first = raw[0];
    const last = raw[raw.length - 1];
    if ((first === "'" || first === '"') && first === last) {
      quoted = true;
      quote = first;
      value = raw.slice(1, -1);
    }
  }
  const lower = value.toLowerCase();
  if (quoted) {
    if (KEYWORDS[lower]) {
      return { raw, value, lower, kind: 'keyword', quoted, quote };
    }
    if (/^nonce-[A-Za-z0-9+/_=-]+$/i.test(value)) {
      return { raw, value, lower, kind: 'nonce', quoted, quote };
    }
    if (/^sha(?:256|384|512)-[A-Za-z0-9+/_=-]+=*$/i.test(value)) {
      return { raw, value, lower, kind: 'hash', quoted, quote };
    }
    return { raw, value, lower, kind: 'other', quoted, quote };
  }
  if (value === '*') {
    return { raw, value, lower, kind: 'wildcard', quoted, quote };
  }
  if (SCHEME.test(value)) {
    return { raw, value, lower, kind: 'scheme', quoted, quote };
  }
  if (
    /^[a-z][a-z0-9+.-]*:\/\//i.test(value) ||
    value.startsWith('//') ||
    value.startsWith('*.') ||
    HOST_SOURCE.test(value)
  ) {
    return { raw, value, lower, kind: 'host', quoted, quote };
  }
  return { raw, value, lower, kind: 'other', quoted, quote };
}

export function tokenizeSourceList(input: string): CspToken[] {
  return splitTokens(input).map(classifyToken);
}

export function parsePolicy(rawPolicy: string, policyIndex = 0): ParsedPolicy {
  const raw = stripWholeQuotes(rawPolicy);
  const directives: ParsedDirective[] = [];
  const map: Record<string, ParsedDirective> = Object.create(null);
  const duplicates: DuplicateDirective[] = [];
  const invalidSegments: string[] = [];
  const segments = splitOutsideQuotes(raw, ';');
  let index = 0;

  for (const segment of segments) {
    const trimmed = segment.trim();
    if (!trimmed) continue;
    const match = /^(\S+)(?:\s+([\s\S]*))?$/.exec(trimmed);
    const rawName = match?.[1] ?? '';
    if (!match || !DIRECTIVE_NAME.test(rawName)) {
      invalidSegments.push(trimmed);
      continue;
    }
    const name = rawName.toLowerCase();
    const tokens = tokenizeSourceList(match[2] ?? '');
    const directive: ParsedDirective = {
      name,
      rawName,
      values: tokens.map((token) => token.raw),
      tokens,
      index: index++,
      duplicate: false,
    };
    if (map[name]) {
      directive.duplicate = true;
      duplicates.push({ name, first: map[name], ignored: directive, policyIndex });
    } else {
      map[name] = directive;
    }
    directives.push(directive);
  }

  return { raw, directives, map, duplicates, invalidSegments };
}

export function parseCsp(input: string): ParsedCsp {
  const cleaned = String(input ?? '').replace(/^\uFEFF/, '').trim();
  const rawPolicies = cleaned ? splitOutsideQuotes(cleaned, ',').map((p) => p.trim()).filter(Boolean) : [];
  const policies = rawPolicies.map((policy, index) => parsePolicy(policy, index));
  const primary = policies[0];
  return {
    raw: cleaned,
    policies,
    directives: primary?.map ?? {},
    duplicates: policies.flatMap((policy) => policy.duplicates),
    hasPolicy: policies.length > 0,
  };
}

export const parseCspPolicy = parseCsp;
export const parseCspHeader = parseCsp;
export const parseCSP = parseCsp;

export function getDirective(parsed: ParsedCsp, name: string): ParsedDirective | undefined {
  return parsed.directives[name.toLowerCase()];
}

export function hasKeyword(tokens: CspToken[], keyword: string): boolean {
  const normalized = keyword.replace(/^['"]|['"]$/g, '').toLowerCase();
  return tokens.some((token) => token.kind === 'keyword' && token.lower === normalized);
}

export interface EffectiveSources {
  /** Directive name the tokens came from. */
  name: string;
  directive: ParsedDirective;
  tokens: CspToken[];
  fallback: boolean;
}

const NO_FALLBACK: Record<string, true> = {
  'base-uri': true,
  'frame-ancestors': true,
  'form-action': true,
  'report-uri': true,
  'report-to': true,
  sandbox: true,
  'upgrade-insecure-requests': true,
  'block-all-mixed-content': true,
  'require-trusted-types-for': true,
  'trusted-types': true,
  'navigate-to': true,
};

export function getEffectiveSources(parsed: ParsedCsp, name: string, fallback = true): EffectiveSources | undefined {
  const lower = name.toLowerCase();
  const own = parsed.directives[lower];
  if (own) return { name: lower, directive: own, tokens: own.tokens, fallback: false };
  if (fallback && !NO_FALLBACK[lower]) {
    const fallbackDirective = parsed.directives['default-src'];
    if (fallbackDirective) {
      return { name: 'default-src', directive: fallbackDirective, tokens: fallbackDirective.tokens, fallback: true };
    }
  }
  return undefined;
}

/** Elements and handlers have separate overrides. String compilation uses neither. */
export function getEffectiveScriptSources(
  parsed: ParsedCsp,
  context: 'elem' | 'attr' | 'eval' = 'elem',
): EffectiveSources | undefined {
  if (context !== 'eval') {
    const override = getEffectiveSources(parsed, `script-src-${context}`, false);
    if (override) return override;
  }
  return getEffectiveSources(parsed, 'script-src');
}

export function getEffectiveObjectSources(parsed: ParsedCsp): EffectiveSources | undefined {
  return getEffectiveSources(parsed, 'object-src');
}

export function sourceHost(token: CspToken): string | null {
  if (token.kind === 'wildcard') return '*';
  if (token.kind !== 'host') return null;
  let value = token.lower.trim();
  value = value.replace(/^[a-z][a-z0-9+.-]*:\/\//i, '');
  value = value.replace(/^\/\//, '');
  const slash = value.indexOf('/');
  if (slash >= 0) value = value.slice(0, slash);
  const at = value.lastIndexOf('@');
  if (at >= 0) value = value.slice(at + 1);
  value = value.replace(/:\d+$/, '').replace(/\.$/, '');
  return value || null;
}

function tokenAllowsKnownHost(tokenHost: string, knownHost: string): boolean {
  if (tokenHost === '*') return false;
  if (knownHost.startsWith('*.')) {
    const base = knownHost.slice(2);
    if (tokenHost === knownHost) return true;
    if (tokenHost.startsWith('*.')) {
      const tokenBase = tokenHost.slice(2);
      return tokenBase === base || tokenBase.endsWith(`.${base}`);
    }
    return tokenHost.endsWith(`.${base}`);
  }
  if (tokenHost === knownHost) return true;
  if (tokenHost.startsWith('*.')) {
    return knownHost.endsWith(`.${tokenHost.slice(2)}`);
  }
  return false;
}

export interface MatchedBypass {
  token: CspToken;
  host: string;
  bypass: BypassHost;
}

export function findBypassHosts(tokens: CspToken[]): MatchedBypass[] {
  const matches: MatchedBypass[] = [];
  const seen = new Set<string>();
  for (const token of tokens) {
    const host = sourceHost(token);
    if (!host || host === '*') continue;
    for (const bypass of BYPASS_HOSTS) {
      if (tokenAllowsKnownHost(host, bypass.host)) {
        const key = `${token.raw}|${bypass.host}`;
        if (seen.has(key)) continue;
        seen.add(key);
        matches.push({ token, host, bypass });
      }
    }
  }
  return matches;
}

export function tokenIsScheme(token: CspToken, scheme: string): boolean {
  const normalized = scheme.toLowerCase().replace(/:?$/, ':');
  return token.kind === 'scheme' && token.lower === normalized;
}

export function tokenIsHttpUrl(token: CspToken): boolean {
  return token.lower.startsWith('http://') || (token.kind === 'scheme' && token.lower === 'http:');
}

export function directiveValueSummary(directive: ParsedDirective): string {
  return directive.values.length ? `${directive.name} ${directive.values.join(' ')}` : directive.name;
}
