import { sriHash, type HashAlgorithm } from './hash.ts';
import {
  escapeAttr,
  getAttr,
  inspectUrl,
  isExecutableScript,
  isStylesheetLink,
  parseHtml,
  type HtmlAttr,
  type HtmlTag,
  type ParsedHtml,
} from './parser.ts';
import { hostAllowed, isSensitiveInput } from './rules.ts';
import { InputError, type PatchNote, type PatchOptions, type PatchResult } from './types.ts';

function setAttr(attrs: HtmlAttr[], name: string, value: string): void {
  const index = attrs.findIndex((attr) => attr.name === name);
  if (index >= 0) {
    attrs[index] = { name, value, hasValue: true };
  } else {
    attrs.push({ name, value, hasValue: true });
  }
}

function renderTag(rawName: string, attrs: HtmlAttr[], selfClosing: boolean): string {
  const parts = attrs.map((attr) => ` ${attr.name}="${escapeAttr(attr.value)}"`);
  const tail = selfClosing ? ' />' : '>';
  return `<${rawName}${parts.join('')}${tail}`;
}

function patchSinks(innerText: string, notes: PatchNote[]): string {
  const sinks: string[] = [];
  if (/\bdocument\.write(?:ln)?\s*\(/.test(innerText)) sinks.push('document.write');
  if (/\beval\s*\(/.test(innerText)) sinks.push('eval');
  if (/\.innerHTML\s*=/.test(innerText)) sinks.push('innerHTML');
  if (sinks.length === 0) return innerText;
  notes.push({
    code: 'SR009',
    message: `Removed inline script using ${sinks.join(', ')} and replaced it with a safe placeholder; migrate logic to textContent and DOM APIs.`,
  });
  return '/* SRIHash: unsafe sink removed by patch; use textContent and DOM APIs. */';
}

function patchSandbox(tag: HtmlTag, attrs: HtmlAttr[], notes: PatchNote[]): boolean {
  if (tag.name !== 'iframe') return false;
  const sandbox = getAttr(tag, 'sandbox');
  if (sandbox === undefined) return false;
  const tokens = sandbox.split(/\s+/).filter(Boolean);
  const lower = tokens.map((token) => token.toLowerCase());
  if (!(lower.includes('allow-scripts') && lower.includes('allow-same-origin'))) return false;
  const kept = tokens.filter((token) => token.toLowerCase() !== 'allow-same-origin');
  setAttr(attrs, 'sandbox', kept.join(' '));
  notes.push({
    code: 'SR010',
    message: 'Removed allow-same-origin from the iframe sandbox to prevent sandbox escape.',
  });
  return true;
}

function patchTargetBlank(tag: HtmlTag, attrs: HtmlAttr[], notes: PatchNote[]): boolean {
  if (tag.name !== 'a') return false;
  if ((getAttr(tag, 'target') ?? '').toLowerCase() !== '_blank') return false;
  if (!tag.url || !inspectUrl(tag.url).external) return false;
  const rel = (getAttr(tag, 'rel') ?? '').split(/\s+/).filter(Boolean);
  const lower = rel.map((token) => token.toLowerCase());
  if (lower.includes('noopener') && lower.includes('noreferrer')) return false;
  if (!lower.includes('noopener')) rel.push('noopener');
  if (!lower.includes('noreferrer')) rel.push('noreferrer');
  setAttr(attrs, 'rel', rel.join(' '));
  notes.push({
    code: 'SR011',
    message: 'Added rel="noopener noreferrer" to an external target="_blank" link.',
  });
  return true;
}

function patchSensitiveInput(tag: HtmlTag, attrs: HtmlAttr[], notes: PatchNote[]): boolean {
  if (!isSensitiveInput(tag)) return false;
  if ((getAttr(tag, 'autocomplete') ?? '').toLowerCase() === 'off') return false;
  setAttr(attrs, 'autocomplete', 'off');
  notes.push({
    code: 'SR013',
    message: 'Set autocomplete="off" on a sensitive payment/token input.',
  });
  return true;
}

/** HTML hardening pass. */
export function patchHtml(input: string | ParsedHtml, options: PatchOptions = {}): PatchResult {
  if (options.nonce !== undefined &&
      (options.nonce.length > 128 || !/^[A-Za-z0-9+/_-]+={0,2}$/.test(options.nonce))) {
    throw new InputError('Expected a base64 CSP nonce of at most 128 characters');
  }
  const { html, tags } = typeof input === 'string' ? parseHtml(input) : input;
  const { assets = {}, rewrites = {}, allowedHosts = [] } = options;
  const algorithm: HashAlgorithm = options.algorithm === 'sha512' ? 'sha512' : 'sha384';
  const notes: PatchNote[] = [];
  const hashes: Record<string, string> = {};
  const digests = new Map<string, string>();
  const hasCsp = tags.some((tag) => tag.name === 'meta' &&
    getAttr(tag, 'http-equiv')?.trim().toLowerCase() === 'content-security-policy');
  // Never turn a previously blocked script into a nonce-authorized script under an existing policy.
  const nonce = hasCsp ? undefined : options.nonce;
  const scriptOrigins = new Set<string>();
  let needsNonce = false;
  let rewriteBudget = Math.max(1024 * 1024, html.length * 4);
  const first = tags[0]?.name === 'html' ? tags[1] : tags[0];
  const insertion = !hasCsp && first?.name === 'head' ? first.openEnd : 0;
  const pieces: string[] = [];
  let cursor = insertion;
  let applied = 0;

  for (const tag of tags) {
    const script = tag.name === 'script';
    const asset = script || isStylesheetLink(tag);
    if (!asset && tag.name !== 'iframe' && tag.name !== 'form' && tag.name !== 'a' && tag.name !== 'input') continue;
    const attrs = tag.attrs.slice();
    let modified = false;
    let inner = tag.innerText;

    if (tag.url && tag.name !== 'a') {
      const key = tag.name === 'link' ? 'href' : tag.name === 'form' ? 'action' : 'src';
      const raw = tag.url;
      let url = raw;
      if (Object.hasOwn(rewrites, raw)) {
        url = rewrites[raw];
        rewriteBudget -= url.length;
        if (rewriteBudget < 0) throw new InputError('Rewritten HTML URLs are too large');
      }
      if (url.startsWith('//')) url = `https:${url}`;
      else if (/^http:\/\//i.test(url)) url = `https://${url.slice(7)}`;
      if (url !== getAttr(tag, key)) {
        setAttr(attrs, key, url);
        modified = true;
      }
      const info = inspectUrl(url);
      if (asset && info.external) {
        if (script && !hasCsp && /^[a-z0-9.-]+$/i.test(info.hostname) && hostAllowed(info.hostname, allowedHosts)) {
          const origin = URL.parse(url);
          if (origin?.protocol === 'https:') scriptOrigins.add(origin.origin);
        }
        const source = Object.hasOwn(assets, url) ? url : raw;
        let integrity = getAttr(tag, 'integrity');
        if (Object.hasOwn(assets, source)) {
          let digest = digests.get(source);
          if (digest === undefined) {
            digest = sriHash(assets[source], algorithm);
            digests.set(source, digest);
          }
          hashes[url] = digest;
          if (integrity !== digest) {
            setAttr(attrs, 'integrity', digest);
            integrity = digest;
            modified = true;
          }
        }
        // A weak or mixed pin can still be enforced by browsers. Never remove it without bytes.
        if (!integrity?.trim()) {
          notes.push({
            code: script ? 'SR001' : 'SR002',
            message: `Provide the exact bytes for ${url} to compute its ${algorithm} integrity hash.`,
          });
        }
        if ((script || integrity) && getAttr(tag, 'crossorigin')?.toLowerCase() !== 'anonymous') {
          setAttr(attrs, 'crossorigin', 'anonymous');
          modified = true;
        }
      }
    } else if (script && isExecutableScript(tag)) {
      inner = patchSinks(inner, notes);
      if (nonce && getAttr(tag, 'nonce') !== nonce) {
        setAttr(attrs, 'nonce', nonce);
        modified = true;
      } else if (!nonce && !getAttr(tag, 'nonce')?.trim()) {
        needsNonce = true;
      }
    }

    if (tag.name === 'iframe' && patchSandbox(tag, attrs, notes)) modified = true;
    if (tag.name === 'a' && patchTargetBlank(tag, attrs, notes)) modified = true;
    if (tag.name === 'input' && patchSensitiveInput(tag, attrs, notes)) modified = true;
    if (!modified && inner === tag.innerText) continue;
    pieces.push(html.slice(cursor, tag.start));
    pieces.push(modified ? renderTag(tag.rawName, attrs, tag.selfClosing) : html.slice(tag.start, tag.openEnd));
    cursor = tag.openEnd;
    if (inner !== tag.innerText) {
      pieces.push(inner);
      cursor = tag.contentEnd;
    }
    applied++;
  }

  if (needsNonce) {
    notes.push({ code: 'SR008', message: 'Authorize reviewed inline scripts with a fresh per-response nonce and matching CSP, or move them to external files.' });
  }
  pieces.push(html.slice(cursor));
  if (!hasCsp) {
    const scripts = ["script-src 'self'"];
    if (nonce) scripts.push(`'nonce-${nonce}'`);
    scripts.push(...scriptOrigins);
    const policy = `default-src 'self'; ${scripts.join(' ')}; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; form-action 'self'; upgrade-insecure-requests`;
    const meta = `<meta http-equiv="Content-Security-Policy" content="${escapeAttr(policy)}">`;
    pieces.unshift(html.slice(0, insertion), insertion ? '\n  ' : '', meta, '\n');
    applied++;
    notes.push({ code: 'SR012', message: 'Inserted a restrictive CSP meta tag. Review blocked resources and send the policy as an HTTP header.' });
  } else {
    notes.push({ code: 'SR012', message: 'Preserved the existing CSP. Review its directives before deployment.' });
  }
  return { html: pieces.join(''), changed: applied > 0, applied, notes, hashes };
}
