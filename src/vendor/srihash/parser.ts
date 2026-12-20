import { HTML_ENTITIES } from './entities.ts';
import { InputError } from './types.ts';

export interface HtmlAttr {
  name: string;
  value: string;
  hasValue: boolean;
}

export interface HtmlTag {
  name: string;
  rawName: string;
  attrs: HtmlAttr[];
  attrMap: Record<string, string>;
  /** Decoded src, href or action, resolved against the document's external base. */
  url?: string;
  /** Offset of `<`. */
  start: number;
  /** Offset just after the open tag's `>`. */
  openEnd: number;
  /** Offset just after the closing tag for text elements, otherwise the open tag. */
  fullEnd: number;
  selfClosing: boolean;
  line: number;
  innerText: string;
  contentStart: number;
  contentEnd: number;
  hasClosing: boolean;
}

export interface ParsedHtml {
  html: string;
  tags: HtmlTag[];
}

// HTML maps numeric references in the C1 range through Windows-1252.
const C1 = '€\u0081‚ƒ„…†‡ˆ‰Š‹Œ\u008dŽ\u008f\u0090‘’“”•–—˜™š›œ\u009džŸ';

export function decodeHtmlEntities(value: string): string {
  if (!value.includes('&')) return value;
  return value.replace(/&#(?:[xX]([\da-fA-F]+)|(\d+));?|&[a-zA-Z][a-zA-Z0-9]*(?:;|(?![a-zA-Z0-9=]))/g, (match, hex, decimal) => {
    if (match[1] !== '#') return HTML_ENTITIES[match] ?? match;
    const code = hex ? Number.parseInt(hex, 16) : Number.parseInt(decimal, 10);
    if (!code || code > 0x10ffff || (code >= 0xd800 && code <= 0xdfff)) return '\ufffd';
    if (code >= 0x80 && code <= 0x9f) return C1[code - 0x80];
    return String.fromCodePoint(code);
  });
}

export function escapeAttr(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/"/g, '&quot;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

function countNewlines(text: string, from: number, to: number): number {
  let count = 0;
  for (let i = from; i < to; i++) {
    if (text.charCodeAt(i) === 10) count += 1;
  }
  return count;
}

function skipTagLike(html: string, from: number): number {
  const gt = html.indexOf('>', from);
  return gt < 0 ? html.length : gt + 1;
}

const TEXT_END: Record<string, RegExp> = Object.fromEntries(
  ['script', 'textarea', 'title', 'xmp', 'style', 'noscript', 'iframe', 'noembed', 'noframes'].map(
    (name) => [name, new RegExp(`</${name}(?=[\\t\\n\\f\\r />])`, 'ig')],
  ),
);

// WHATWG URL preprocessing precedes scheme detection. For special schemes
// backslashes at the start of a network-path reference also act as slashes.
function cleanUrl(value: string): string {
  let start = 0;
  let end = value.length;
  while (start < end && value.charCodeAt(start) <= 32) start++;
  while (end > start && value.charCodeAt(end - 1) <= 32) end--;
  return value.slice(start, end).replace(/[\t\n\r]/g, '').replace(/^[\\/]{2}/, '//');
}

function resolveUrls(tags: HtmlTag[], inputLength: number): void {
  const baseTag = tags.find((tag) => tag.name === 'base' && hasAttr(tag, 'href'));
  const href = baseTag && cleanUrl(baseTag.attrMap.href);
  const base = href && URL.parse(href.startsWith('//') ? `https:${href}` : href);
  const externalBase = base && (base.protocol === 'https:' || base.protocol === 'http:') ? base : null;
  // A long base repeated across many short relative links must not multiply the input unboundedly.
  let budget = Math.max(1024 * 1024, inputLength * 4);
  for (const tag of tags) {
    const raw = tag.name === 'script' || tag.name === 'iframe' ? tag.attrMap.src :
      tag.name === 'link' || tag.name === 'a' ? tag.attrMap.href :
      tag.name === 'form' ? tag.attrMap.action : undefined;
    if (!raw) continue;
    const url = cleanUrl(raw);
    if (externalBase && url && !url.startsWith('//')) {
      tag.url = URL.parse(url, externalBase)?.href ?? url;
      budget -= tag.url.length;
      if (budget < 0) throw new InputError('Resolved HTML URLs are too large');
    } else {
      tag.url = url;
    }
  }
}

export function parseHtml(html: string): ParsedHtml {
  const tags: HtmlTag[] = [];
  const len = html.length;
  let i = 0;
  let line = 1;

  while (i < len) {
    const lt = html.indexOf('<', i);
    if (lt < 0) break;
    line += countNewlines(html, i, lt);
    i = lt;

    if (html.startsWith('<!--', i)) {
      const end = html.indexOf('-->', i + 4);
      const next = end < 0 ? len : end + 3;
      line += countNewlines(html, i, next);
      i = next;
      continue;
    }
    if (html.startsWith('<!', i) || html.startsWith('<?', i)) {
      const next = skipTagLike(html, i);
      line += countNewlines(html, i, next);
      i = next;
      continue;
    }
    if (html.startsWith('</', i)) {
      const next = skipTagLike(html, i);
      line += countNewlines(html, i, next);
      i = next;
      continue;
    }

    const nameMatch = /^[A-Za-z][A-Za-z0-9:-]*/.exec(html.slice(i + 1, i + 80));
    if (!nameMatch) {
      i += 1;
      continue;
    }
    const rawName = nameMatch[0];
    const name = rawName.toLowerCase();
    let pos = i + 1 + rawName.length;
    const attrs: HtmlAttr[] = [];
    const attrMap: Record<string, string> = Object.create(null);
    let selfClosing = false;

    while (pos < len) {
      while (pos < len && /\s/.test(html[pos])) pos += 1;
      if (pos >= len) break;
      if (html[pos] === '>') {
        pos += 1;
        break;
      }
      if (html[pos] === '/' && html[pos + 1] === '>') {
        selfClosing = true;
        pos += 2;
        break;
      }
      if (html[pos] === '/') {
        pos += 1;
        continue;
      }
      let nameEnd = pos;
      while (nameEnd < len && !/[\s=/>]/.test(html[nameEnd])) nameEnd += 1;
      if (nameEnd === pos) {
        pos += 1;
        continue;
      }
      const attrRawName = html.slice(pos, nameEnd);
      const attrName = attrRawName.toLowerCase();
      pos = nameEnd;
      while (pos < len && /\s/.test(html[pos])) pos += 1;
      let value = '';
      let hasValue = false;
      if (html[pos] === '=') {
        hasValue = true;
        pos += 1;
        while (pos < len && /\s/.test(html[pos])) pos += 1;
        const quote = html[pos];
        if (quote === '"' || quote === "'") {
          pos += 1;
          const close = html.indexOf(quote, pos);
          const end = close < 0 ? len : close;
          value = html.slice(pos, end);
          pos = close < 0 ? len : close + 1;
        } else {
          let end = pos;
          while (end < len && !/[\s>]/.test(html[end])) end += 1;
          value = html.slice(pos, end);
          pos = end;
        }
      }
      const decoded = decodeHtmlEntities(value);
      attrs.push({ name: attrName, value: decoded, hasValue });
      if (!(attrName in attrMap)) attrMap[attrName] = decoded;
    }

    const openEnd = pos;
    let fullEnd = openEnd;
    let innerText = '';
    const contentStart = openEnd;
    let contentEnd = openEnd;
    let hasClosing = false;

    const endTag = Object.hasOwn(TEXT_END, name) && TEXT_END[name];
    if (endTag) {
      // In HTML the self-closing flag on a non-void element is ignored.
      selfClosing = false;
      endTag.lastIndex = openEnd;
      const close = endTag.exec(html);
      contentEnd = close?.index ?? len;
      fullEnd = close ? skipTagLike(html, endTag.lastIndex) : len;
      hasClosing = close !== null;
      innerText = html.slice(contentStart, contentEnd);
    }

    tags.push({
      name,
      rawName,
      attrs,
      attrMap,
      start: i,
      openEnd,
      fullEnd,
      selfClosing,
      line,
      innerText,
      contentStart,
      contentEnd,
      hasClosing,
    });

    line += countNewlines(html, i, fullEnd);
    i = fullEnd;
  }

  resolveUrls(tags, len);
  return { html, tags };
}

export function getAttr(tag: HtmlTag, name: string): string | undefined {
  return tag.attrMap[name.toLowerCase()];
}

export function hasAttr(tag: HtmlTag, name: string): boolean {
  return name.toLowerCase() in tag.attrMap;
}

export function relTokens(tag: HtmlTag): string[] {
  return (getAttr(tag, 'rel') ?? '')
    .toLowerCase()
    .split(/\s+/)
    .filter(Boolean);
}

export function isStylesheetLink(tag: HtmlTag): boolean {
  if (tag.name !== 'link') return false;
  const tokens = relTokens(tag);
  if (tokens.includes('stylesheet')) return true;
  return tokens.includes('preload') && (getAttr(tag, 'as') ?? '').toLowerCase() === 'style';
}

export function isExecutableScript(tag: HtmlTag): boolean {
  if (tag.name !== 'script') return false;
  const type = (getAttr(tag, 'type') ?? '').trim().toLowerCase();
  if (!type) return true;
  return (
    type === 'module' ||
    type === 'text/javascript' ||
    type === 'application/javascript' ||
    type === 'text/ecmascript' ||
    type === 'application/ecmascript' ||
    type === 'text/jscript'
  );
}

export interface UrlInfo {
  raw: string;
  protocolRelative: boolean;
  scheme: string;
  external: boolean;
  http: boolean;
  https: boolean;
  host: string;
  path: string;
  hostname: string;
  isRelative: boolean;
}

export function inspectUrl(rawInput: string): UrlInfo {
  const raw = cleanUrl(rawInput);
  const protocolRelative = raw.startsWith('//');
  const schemeMatch = /^([a-zA-Z][a-zA-Z0-9+.-]*):/.exec(raw);
  const scheme = schemeMatch ? schemeMatch[1].toLowerCase() : '';
  const isRelative = !protocolRelative && !scheme;
  const external = protocolRelative || scheme === 'http' || scheme === 'https';
  const http = scheme === 'http';
  const https = scheme === 'https' || protocolRelative;
  let host = '';
  let hostname = '';
  let path = raw;
  if (external) {
    const probe = protocolRelative ? `https:${raw}` : raw;
    try {
      const parsed = new URL(probe);
      host = parsed.host;
      hostname = parsed.hostname.toLowerCase();
      path = parsed.pathname + parsed.search;
    } catch {
      const withoutScheme = probe.replace(/^https?:\/\//, '');
      const slash = withoutScheme.search(/[/?#]/);
      host = slash < 0 ? withoutScheme : withoutScheme.slice(0, slash);
      hostname = host.toLowerCase();
      path = slash < 0 ? '' : withoutScheme.slice(slash);
    }
  }
  return { raw, protocolRelative, scheme, external, http, https, host, path, hostname, isRelative };
}

export function isExternalUrl(raw: string | undefined): boolean {
  return typeof raw === 'string' && inspectUrl(raw).external;
}

export function encodeAttrValue(value: string): string {
  return escapeAttr(value);
}
