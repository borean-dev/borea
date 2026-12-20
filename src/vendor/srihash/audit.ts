import { inspectIntegrityToken } from './hash.ts';
import {
  getAttr,
  hasAttr,
  inspectUrl,
  isExecutableScript,
  isStylesheetLink,
  parseHtml,
  relTokens,
  type HtmlTag,
  type UrlInfo,
} from './parser.ts';
import { patchHtml } from './patch.ts';
import {
  RULE_BY_ID,
  detectPaymentPage,
  hostAllowed,
  isSensitiveInput,
  unpinnedReason,
} from './rules.ts';
import type {
  AuditOptions,
  AuditResult,
  ExternalAsset,
  Finding,
  FindingCounts,
  GradeLetter,
  GradeResult,
  IntegrityStatus,
  Severity,
} from './types.ts';

export const WAIVER_RULES = ['SR001', 'SR002', 'SR003', 'SR004', 'SR005', 'SR006', 'SR007', 'SR008', 'SR009', 'SR010', 'SR011', 'SR012', 'SR013', 'SR014'];

function gradeFor(findings: Finding[]): GradeResult {
  let deduction = 0;
  for (const item of findings) {
    if (item.waived) continue;
    if (item.severity === 'critical') deduction += 25;
    else if (item.severity === 'high') deduction += 15;
    else if (item.severity === 'medium') deduction += 7;
    else deduction += 3;
  }
  const score = Math.max(0, 100 - deduction);
  let letter: GradeLetter = 'F';
  let label = 'Critical PCI DSS 6.4.3 script-inventory gaps';
  if (score >= 90) {
    letter = 'A';
    label = 'Hardened supply chain';
  } else if (score >= 80) {
    letter = 'B';
    label = 'Good with minor gaps';
  } else if (score >= 65) {
    letter = 'C';
    label = 'Needs remediation';
  } else if (score >= 50) {
    letter = 'D';
    label = 'High supply-chain risk';
  }
  return { letter, score, label };
}

function countFindings(findings: Finding[]): FindingCounts {
  const counts: FindingCounts = { critical: 0, high: 0, medium: 0, low: 0, total: findings.length };
  for (const item of findings) counts[item.severity] += 1;
  return counts;
}

interface IntegrityAnalysis {
  status: IntegrityStatus;
  algorithms: string[];
  issues: string[];
  sha256Only: boolean;
}

export function analyzeIntegrityAttribute(integrity: string | undefined, paymentPage: boolean): IntegrityAnalysis {
  if (!integrity || !integrity.trim()) {
    return { status: 'missing', algorithms: [], issues: [], sha256Only: false };
  }
  const tokens = integrity.trim().split(/\s+/).filter(Boolean);
  const checked = tokens.map((token) => inspectIntegrityToken(token));
  const algorithms = checked.map((item) => item.algorithm).filter(Boolean);
  const issues: string[] = [];
  let malformed = false;
  let weak = false;
  let hasStrong = false;
  let hasSha256 = false;

  for (const item of checked) {
    if (!item.validFormat || !item.validBase64 || !item.validLength || (item.algorithm !== 'sha256' && item.algorithm !== 'sha384' && item.algorithm !== 'sha512')) {
      malformed = true;
      issues.push(`"${item.token.slice(0, 48)}" is not a valid base64 sha384-/sha512- digest`);
      continue;
    }
    if (item.algorithm === 'sha256') {
      hasSha256 = true;
      weak = true;
      issues.push(
        paymentPage
          ? 'uses deprecated sha256 on a payment page (use sha384 or sha512)'
          : 'uses sha256 instead of sha384/sha512',
      );
      continue;
    }
    if (item.weak) {
      weak = true;
      issues.push(`uses weak ${item.algorithm}`);
      continue;
    }
    hasStrong = true;
  }

  let status: IntegrityStatus = 'valid-strong';
  if (malformed) status = 'malformed';
  else if (weak) status = hasSha256 && !hasStrong ? 'valid-sha256' : 'weak';
  else if (!hasStrong) status = 'malformed';
  return { status, algorithms, issues, sha256Only: hasSha256 && !hasStrong && !malformed };
}

function addFinding(
  findings: Finding[],
  ruleId: string,
  tag: HtmlTag,
  message: string,
  evidence: string | undefined,
  severityOverride?: Severity,
): void {
  const rule = RULE_BY_ID[ruleId];
  findings.push({
    id: `${ruleId}:${tag.line}:${findings.length + 1}`,
    ruleId,
    slug: rule.slug,
    title: rule.title,
    severity: severityOverride ?? rule.severity,
    category: rule.category,
    line: tag.line,
    tag: tag.name,
    message,
    ...(evidence ? { evidence } : {}),
    remediation: rule.remediation,
    reference: rule.reference,
    pci: rule.pci,
    cwe: rule.cwe,
  });
}

function tagSnippet(tag: HtmlTag, limit = 220): string {
  const attrs = tag.attrs
    .slice(0, 6)
    .map((attr) => (attr.hasValue ? `${attr.name}="${attr.value}"` : attr.name))
    .join(' ');
  const text = attrs ? `<${tag.name} ${attrs}>` : `<${tag.name}>`;
  return text.length > limit ? `${text.slice(0, limit - 3)}...` : text;
}

function checkIntegrityRule(
  findings: Finding[],
  tag: HtmlTag,
  integrity: string | undefined,
  paymentPage: boolean,
): void {
  if (!integrity || !integrity.trim()) return;
  const analysis = analyzeIntegrityAttribute(integrity, paymentPage);
  if (analysis.status === 'valid-strong') return;
  const detail = analysis.issues.join('; ');
  const severity: Severity = analysis.status === 'valid-sha256' && !paymentPage ? 'medium' : 'high';
  addFinding(
    findings,
    'SR007',
    tag,
    `The integrity attribute (${JSON.stringify(integrity)}) is weak or malformed: ${detail}.`,
    tagSnippet(tag),
    severity,
  );
}

function checkCommonExternalUrl(
  findings: Finding[],
  tag: HtmlTag,
  url: string,
  kind: 'script' | 'stylesheet',
  info: UrlInfo,
  reason: string | null,
): void {
  if (info.http) {
    addFinding(
      findings,
      'SR005',
      tag,
      `The external ${kind} uses insecure http:// (${url}). A network attacker can modify it in transit.`,
      url,
    );
  }
  if (info.protocolRelative) {
    addFinding(
      findings,
      'SR006',
      tag,
      `The ${kind} URL is protocol-relative (${url}). Replace it with an explicit https:// URL.`,
      url,
    );
  }
  if (reason) {
    addFinding(
      findings,
      'SR004',
      tag,
      `The ${kind} URL ${url} is not immutably pinned: it ${reason}. Pin an exact x.y.z version, tag, or commit SHA.`,
      url,
    );
  }
}

function analyzeCspMeta(tags: HtmlTag[]): { present: boolean; unsafe: { line: number; directive: string; value: string }[] } {
  const metas = tags.filter(
    (tag) =>
      tag.name === 'meta' &&
      (getAttr(tag, 'http-equiv') ?? '').trim().toLowerCase() === 'content-security-policy',
  );
  if (metas.length === 0) return { present: false, unsafe: [] };
  const unsafe: { line: number; directive: string; value: string }[] = [];
  const unsafeTokens: Record<string, true> = {
    "'unsafe-inline'": true,
    "'unsafe-eval'": true,
    '*': true,
    'http:': true,
    'data:': true,
  };
  for (const meta of metas) {
    const content = getAttr(meta, 'content') ?? '';
    const directives: Record<string, string> = {};
    for (const part of content.split(';')) {
      const trimmed = part.trim();
      if (!trimmed) continue;
      const [name, ...values] = trimmed.split(/\s+/);
      if (name && !(name.toLowerCase() in directives)) directives[name.toLowerCase()] = values.join(' ');
    }
    const effectiveName = 'script-src' in directives ? 'script-src' : 'default-src';
    const effective = directives[effectiveName] ?? '';
    const badTokens: string[] = [];
    for (const rawToken of effective.split(/\s+/)) {
      const token = rawToken.toLowerCase();
      if (token && unsafeTokens[token]) badTokens.push(token);
    }
    if (badTokens.length > 0) {
      unsafe.push({ line: meta.line, directive: effectiveName, value: badTokens.join(' ') });
    }
  }
  return { present: true, unsafe };
}

function detectSinks(innerText: string): string[] {
  const found: string[] = [];
  if (/\bdocument\.write(?:ln)?\s*\(/.test(innerText)) found.push('document.write');
  if (/\beval\s*\(/.test(innerText)) found.push('eval');
  if (/\.innerHTML\s*=/.test(innerText)) found.push('innerHTML');
  return found;
}

export function auditHtml(html: string, options: AuditOptions = {}): AuditResult {
  const parsed = parseHtml(html);
  const tags = parsed.tags;
  const allowedHosts = (options.allowedHosts ?? options.patch?.allowedHosts ?? []).map((host) => host.trim().toLowerCase()).filter(Boolean);
  const paymentPage = options.paymentPage ?? detectPaymentPage(html);
  const findings: Finding[] = [];
  const inventory: ExternalAsset[] = [];
  const unapprovedHosts = new Map<string, { tag: HtmlTag; urls: string[] }>();

  let cspMetaSeen = false;

  for (const tag of tags) {
    if (tag.name === 'script') {
      const src = tag.url;
      const integrity = getAttr(tag, 'integrity');
      const crossorigin = getAttr(tag, 'crossorigin') ?? null;
      if (src) {
        const info = inspectUrl(src);
        if (info.external) {
          const analysis = analyzeIntegrityAttribute(integrity, paymentPage);
          const reason = unpinnedReason(src, info);
          const approved = hostAllowed(info.hostname, allowedHosts);
          inventory.push({
            url: src,
            host: info.hostname,
            tag: 'script',
            rel: 'script',
            line: tag.line,
            pinned: reason === null,
            integrity: integrity ?? null,
            algorithms: analysis.algorithms,
            integrityStatus: analysis.status,
            crossorigin,
            approvedHost: approved,
          });
          if (!integrity || !integrity.trim()) {
            addFinding(
              findings,
              'SR001',
              tag,
              `External script ${src.trim()} loads without an integrity attribute. PCI DSS 4.0 Req 6.4.3 requires integrity controls for payment-page scripts.`,
              tagSnippet(tag),
            );
          }
          checkIntegrityRule(findings, tag, integrity, paymentPage);
          if (integrity && integrity.trim() && (crossorigin ?? '').toLowerCase() !== 'anonymous') {
            addFinding(
              findings,
              'SR003',
              tag,
              `External script ${src.trim()} has an integrity attribute but crossorigin is ${crossorigin ? `"${crossorigin}"` : 'missing'}. SRI requires crossorigin="anonymous".`,
              tagSnippet(tag),
            );
          }
          checkCommonExternalUrl(findings, tag, src, 'script', info, reason);
          if (!approved) {
            const entry = unapprovedHosts.get(info.hostname);
            if (entry) entry.urls.push(src);
            else unapprovedHosts.set(info.hostname, { tag, urls: [src] });
          }
        }
      } else if (isExecutableScript(tag)) {
        const nonce = getAttr(tag, 'nonce');
        if ((!nonce || !nonce.trim()) && !hasAttr(tag, 'integrity')) {
          addFinding(
            findings,
            'SR008',
            tag,
            `Inline script at line ${tag.line} has no nonce attribute or integrity hash. A strict CSP cannot authorize it without unsafe-inline.`,
            tagSnippet(tag),
          );
        }
        const sinks = detectSinks(tag.innerText);
        if (sinks.length > 0) {
          addFinding(
            findings,
            'SR009',
            tag,
            `Inline script at line ${tag.line} uses dangerous DOM sink${sinks.length === 1 ? '' : 's'}: ${sinks.join(', ')}.`,
            sinks.join(', '),
          );
        }
      }
    } else if (tag.name === 'link') {
      if (!isStylesheetLink(tag)) continue;
      const href = tag.url;
      if (!href) continue;
      const integrity = getAttr(tag, 'integrity');
      const crossorigin = getAttr(tag, 'crossorigin') ?? null;
      const info = inspectUrl(href);
      if (info.external) {
        const analysis = analyzeIntegrityAttribute(integrity, paymentPage);
        const reason = unpinnedReason(href, info);
        inventory.push({
          url: href,
          host: info.hostname,
          tag: 'link',
          rel: relTokens(tag).join(' '),
          line: tag.line,
          pinned: reason === null,
          integrity: integrity ?? null,
          algorithms: analysis.algorithms,
          integrityStatus: analysis.status,
          crossorigin,
          approvedHost: hostAllowed(info.hostname, allowedHosts),
        });
        if (!integrity || !integrity.trim()) {
          addFinding(
            findings,
            'SR002',
            tag,
            `External stylesheet ${href.trim()} loads without an integrity attribute. A compromised CSS file can exfiltrate input values or restyle payment UI.`,
            tagSnippet(tag),
          );
        }
        checkIntegrityRule(findings, tag, integrity, paymentPage);
        if (integrity && integrity.trim() && (crossorigin ?? '').toLowerCase() !== 'anonymous') {
          addFinding(
            findings,
            'SR003',
            tag,
            `External stylesheet ${href.trim()} has an integrity attribute but crossorigin is ${crossorigin ? `"${crossorigin}"` : 'missing'}. SRI requires crossorigin="anonymous".`,
            tagSnippet(tag),
          );
        }
        checkCommonExternalUrl(findings, tag, href, 'stylesheet', info, reason);
      }
    } else if (tag.name === 'iframe') {
      const sandbox = getAttr(tag, 'sandbox');
      const src = tag.url;
      if (sandbox !== undefined) {
        const tokens = sandbox.toLowerCase().split(/\s+/).filter(Boolean);
        if (tokens.includes('allow-scripts') && tokens.includes('allow-same-origin')) {
          addFinding(
            findings,
            'SR010',
            tag,
            `Iframe at line ${tag.line} combines sandbox="allow-scripts allow-same-origin". The framed page can remove its own sandbox and escape into the parent origin.`,
            tagSnippet(tag),
          );
        }
      }
      if (src) {
        const info = inspectUrl(src);
        if (info.protocolRelative) {
          addFinding(
            findings,
            'SR006',
            tag,
            `The iframe URL is protocol-relative (${src}). Replace it with an explicit https:// URL.`,
            src,
          );
        }
        if (info.http) {
          addFinding(
            findings,
            'SR005',
            tag,
            `The iframe loads over insecure http:// (${src}), exposing a payment frame to MITM injection.`,
            src,
          );
        }
      }
    } else if (tag.name === 'a') {
      const target = (getAttr(tag, 'target') ?? '').trim().toLowerCase();
      const href = tag.url;
      if (!href || target !== '_blank') continue;
      const info = inspectUrl(href);
      if (info.external) {
        const rel = relTokens(tag);
        const missing: string[] = [];
        if (!rel.includes('noopener')) missing.push('noopener');
        if (!rel.includes('noreferrer')) missing.push('noreferrer');
        if (missing.length > 0) {
          addFinding(
            findings,
            'SR011',
            tag,
            `External link ${href.trim()} opens with target="_blank" but rel is missing ${missing.join(' and ')}.`,
            tagSnippet(tag),
          );
        }
      }
      if (info.protocolRelative) {
        addFinding(
          findings,
          'SR006',
          tag,
          `The external link URL is protocol-relative (${href}). Use an explicit https:// URL.`,
          href,
        );
      }
    } else if (tag.name === 'form') {
      const action = tag.url;
      if (action) {
        const info = inspectUrl(action);
        if (info.http) {
          addFinding(
            findings,
            'SR005',
            tag,
            `Form action ${action.trim()} submits over insecure http://, exposing payment or token fields to interception.`,
            tagSnippet(tag),
          );
          addFinding(
            findings,
            'SR013',
            tag,
            `Form at line ${tag.line} posts over http:// (${action.trim()}). Payment and token forms must post to https:// only.`,
            tagSnippet(tag),
          );
        }
        if (info.protocolRelative) {
          addFinding(
            findings,
            'SR006',
            tag,
            `The form action is protocol-relative (${action}). Use an explicit https:// URL.`,
            action,
          );
        }
      }
    } else if (tag.name === 'input') {
      if (isSensitiveInput(tag)) {
        const autocomplete = (getAttr(tag, 'autocomplete') ?? '').trim().toLowerCase();
        if (autocomplete !== 'off') {
          addFinding(
            findings,
            'SR013',
            tag,
            `Sensitive input "${getAttr(tag, 'name') ?? getAttr(tag, 'id') ?? 'unnamed'}" at line ${tag.line} is missing autocomplete="off" (found ${autocomplete ? `"${autocomplete}"` : 'no autocomplete'}).`,
            tagSnippet(tag),
          );
        }
      }
    } else if (tag.name === 'meta') {
      if ((getAttr(tag, 'http-equiv') ?? '').trim().toLowerCase() === 'content-security-policy') {
        cspMetaSeen = true;
      }
    }
  }

  for (const [host, { tag, urls }] of unapprovedHosts) {
    addFinding(
      findings,
      'SR014',
      tag,
      `Third-party script host "${host}" is not in the approved PCI DSS 4.0 Req 6.4.3 script inventory allowlist (${urls.length} tag${urls.length === 1 ? '' : 's'}). Review, allowlist, or remove it.`,
      urls.join(', '),
    );
  }

  const csp = analyzeCspMeta(tags);
  if (!cspMetaSeen || !csp.present) {
    const firstTag: HtmlTag = tags[0] ?? {
      name: 'html',
      rawName: 'html',
      attrs: [],
      attrMap: {},
      start: 0,
      openEnd: 0,
      fullEnd: 0,
      selfClosing: false,
      line: 1,
      innerText: '',
      contentStart: 0,
      contentEnd: 0,
      hasClosing: false,
    };
    addFinding(
      findings,
      'SR012',
      firstTag,
      'No Content-Security-Policy meta tag was found. Add a strict CSP response header and meta fallback to constrain scripts alongside SRI.',
      '<meta http-equiv="Content-Security-Policy"> missing',
    );
  }
  for (const item of csp.unsafe) {
    const firstTag = tags.find((tag) => tag.line === item.line) ?? tags[0];
    if (firstTag) {
      addFinding(
        findings,
        'SR012',
        firstTag,
        `Content-Security-Policy at line ${item.line} allows unsafe script sources in ${item.directive}: ${item.value}.`,
        `${item.directive} ${item.value}`,
      );
    }
  }

  findings.sort((a, b) => a.line - b.line || a.ruleId.localeCompare(b.ruleId));
  findings.forEach((item, index) => {
    item.id = `${item.ruleId}:${item.line}:${index + 1}`;
  });

  const patchResult = patchHtml(parsed, { ...options.patch, allowedHosts });
  const counts = countFindings(findings);
  const grade = gradeFor(findings);
  const lines = html.length === 0 ? 0 : html.split('\n').length;

  return {
    input: {
      kind: 'html',
      bytes: new TextEncoder().encode(html).byteLength,
      lines,
      tagsScanned: tags.length,
      paymentPage,
      allowedHosts,
    },
    inventory,
    findings,
    counts,
    grade,
    patchedHtml: patchResult.html,
    patchNotes: patchResult.notes,
    hashes: patchResult.hashes,
  };
}

export interface WaiverRule {
  ruleId: string;
  reason: string;
}

export function applyWaivers(result: AuditResult, waivers: WaiverRule[]): AuditResult {
  if (waivers.length === 0) return result;
  const byRule: Record<string, string> = {};
  for (const waiver of waivers) {
    if (!byRule[waiver.ruleId]) byRule[waiver.ruleId] = waiver.reason;
  }
  for (const item of result.findings) {
    const reason = byRule[item.ruleId];
    if (reason !== undefined) {
      item.waived = true;
      item.waiverReason = reason;
    }
  }
  result.grade = gradeFor(result.findings);
  return result;
}
