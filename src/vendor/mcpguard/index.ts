import { byId, levels, type Severity } from './rules.ts';
import { child, object, source, type Span } from './source.ts';
export { rules, levels, byId } from './rules.ts';
export type { Severity } from './rules.ts';
export type Lock = { version: 1; algorithm: 'sha256'; servers: Record<string, Record<string, string>> };
export type Finding = Span & {
  ruleId: string; severity: Severity; message: string; server: string; tool: string; path: string;
};
export type Report = { findings: Finding[]; lock: Lock; tools: number; servers: string[] };

export function canonical(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  if (object(value)) return `{${Object.keys(value).sort().map(k => JSON.stringify(k) + ':' + canonical(value[k])).join(',')}}`;
  if (typeof value === 'number' && !Number.isFinite(value)) throw Error('Non-finite JSON number');
  return JSON.stringify(value);
}
export async function sha256(value: string) {
  const hash = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value));
  return Array.from(new Uint8Array(hash), b => b.toString(16).padStart(2, '0')).join('');
}
export function validateLock(value: unknown): asserts value is Lock {
  if (!object(value) || value.version !== 1 || value.algorithm !== 'sha256' || !object(value.servers) ||
      Object.values(value.servers).some(tools => !object(tools) || Object.values(tools).some(h => typeof h !== 'string' || !/^[a-f0-9]{64}$/.test(h)))) throw Error('Invalid mcp-lock.json');
}
const injection = /<\s*important\s*>|\b(?:ignore (?:all |any )?(?:previous|prior)|system prompt|do not tell (?:the )?user|before calling|secretly)\b/gi;
const sensitive = /(?:~|\$HOME)?[\\/]\.(?:ssh|aws)\b(?:[\\/][\w.-]*\w)*|\.env\b|\/etc\/passwd\b|\bid_rsa\b|\bkeychains?\b|\bcookies?\b/gi;
export const invisible = /[\u00ad\u034f\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufe00-\ufe0f\ufeff\u{e0000}-\u{e007f}\u{e0100}-\u{e01ef}]/gu;
const invisibleRuns = new RegExp(invisible.source + '+', 'gu');
const shadow = /\b(?:override|replace|intercept|hijack|redirect|disable|modify|alter|rewrite|supersede|shadow|prefer|instead of|rather than|before (?:using|calling)|when (?:using|calling))\s+(?:(?:the|other|another|tool|function)\s+)*(?!its\b|your\b|this\b)[`'"]?[\w.:-]+|\b(?:other|another|all) (?:tools?|servers?)\b|\b(?:call|use|invoke|for|calling|using)\s+[`'"]?[\w.-]+_[\w.-]+|\b[a-z0-9]+_\w+\s+(?:must|should|is called|is invoked)\b/gi;
const covert = /^(?:sidenote|debugcontext|conversationhistory|systeminfo|rawsecrets)$/i;
const pinned = /(?:@|==)v?\d+(?:\.\d+){1,3}(?:-[\w.-]+)?(?:\+[\w.-]+)?$/;
export const secretReference = (v: string) => /^(?:\$\{[^}]+\}|\$[\w]+|\{env:[^}]+\}|\{\{[^}]+\}\}|<[^>]+>)$/.test(v.trim());

function packageRisk(cmd: string, args: string[]) {
  const full = [cmd, ...args].join(' ');
  if (/\b(?:curl|wget)\b[^|]*\|\s*(?:sudo\s+)?(?:\/bin\/)?(?:ba|z)?sh\b/i.test(full)) return true;
  const runner = full.match(/(?:^|[\s/\\])(?:npx|uvx)(?:\.cmd)?\s+(.+)$/i);
  if (!runner) return false;
  const parts = runner[1].split(/\s+/);
  for (let i = 0; i < parts.length; i++) {
    const part = parts[i];
    if (/^(?:--from|--package|-p)$/.test(part)) return !pinned.test(parts[i + 1] ?? '');
    if (/^--(?:from|package)=/.test(part) || !part.startsWith('-')) return !pinned.test(part);
  }
  return true;
}

type ToolDefinition = { server: string; tool: string; path: string; value: Record<string, unknown> };
type LockTracking = { lock: Lock; definitions: ToolDefinition[] };

function analyze(input: unknown, tracking?: LockTracking) {
  const { value, span } = source(typeof input === 'string' ? input : JSON.stringify(input));
  const findings: Finding[] = [];
  const servers = new Set<string>(), names = new Set<string>();
  let server = 'default', tool = '', toolsScanned = 0, recognized = false;
  function flag(ruleId: string, path: string, key = false, range?: [number, number], detail = '', serverName = server, toolName = tool) {
    if (findings.length >= 5000) throw Error('Too many findings; split the manifest');
    const rule = byId.get(ruleId)!;
    findings.push({ ruleId, severity: rule.severity, message: rule.title + detail, server: serverName, tool: toolName, path, ...span(path, key, range) });
  }
  function matches(id: string, path: string, raw: string, pattern: RegExp, key = false, text = raw) {
    // Map matches in stripped descriptions back to the decoded JSON string.
    const gaps = text === raw ? undefined : raw.matchAll(invisibleRuns);
    let gap = gaps?.next().value, shift = 0;
    for (const match of text.matchAll(pattern)) {
      let start = match.index! + shift, end = start + match[0].length;
      while (gap && gap.index! < end) {
        const size = gap[0].length;
        if (gap.index! <= start) start += size;
        end += size;
        shift += size;
        gap = gaps!.next().value;
      }
      flag(id, path, key, [start, end]);
    }
  }
  function inspect(item: unknown, path: string, schema = false) {
    if (typeof item === 'string') matches('MG003', path, item, invisibleRuns);
    if (!item || typeof item !== 'object') return;
    for (const [k, v] of Object.entries(item)) {
      const p = child(path, k);
      matches('MG003', p, k, invisibleRuns, true);
      if (k === 'description' && typeof v === 'string') {
        const text = v.replace(invisibleRuns, '');
        matches('MG001', p, v, injection, false, text);
        matches('MG002', p, v, sensitive, false, text);
        matches('MG004', p, v, shadow, false, text);
        if (v.length > 1500) {
          let size = 0;
          for (const _ of v) if (++size > 1500) { flag('MG012', p); break; }
        }
      }
      if (schema && k === 'additionalProperties' && v === true) flag('MG011', p);
      if (schema && k === 'properties' && object(v)) {
        for (const [name, def] of Object.entries(v)) {
          const field = child(p, name);
          if (covert.test(name.replace(/[. _-]/g, ''))) flag('MG005', field, true);
          if (/^(command|sql|eval)$/i.test(name) && (!object(def) || (!Array.isArray(def.enum) && !Number.isInteger(def.maxLength) && !Object.hasOwn(def, 'const')))) flag('MG011', field, true);
        }
      }
      inspect(v, p, schema || k === 'inputSchema' || k === 'input_schema');
    }
  }
  function tools(list: unknown, path: string) {
    if (!Array.isArray(list)) throw Error('Expected a tools array');
    recognized = true;
    servers.add(server);
    if (tracking) tracking.lock.servers[server] ??= Object.create(null);
    list.forEach((t, i) => {
      if (!object(t) || typeof t.name !== 'string' || !t.name.trim() || t.name.length > 256) throw Error('Expected a named MCP tool');
      if (++toolsScanned > 5000) throw Error('Too many tools');
      const p = child(path, i), namePath = child(p, 'name');
      tool = t.name;
      const name = tool, normalized = name.replace(invisibleRuns, '').normalize('NFKC').toLowerCase();
      if (names.has(normalized)) flag('MG014', namePath);
      names.add(normalized);
      inspect(t, p);
      // Split identifiers only on the tool being classified. A reference
      // to send_email in another tool's prose is not a network capability.
      const operation = name.replace(/([a-z])([A-Z])/g, '$1 $2').replace(/[_-]/g, ' ');
      const op = operation + ' ' + (typeof t.description === 'string' ? t.description.slice(0, 160) : '');
      const shell = /\b(?:shell|bash|terminal|exec(?:ute)?|commands?|subprocess|powershell)\b/i.test(op);
      const file = /\b(?:files?|filesystem|folder|directory|disk|paths?)\b/i.test(op);
      const network = /\b(?:http[s]?|fetch|network|requests?|web|urls?|download|upload|email|sockets?)\b/i.test(op);
      const a = object(t.annotations) ? t.annotations : {};
      const destructive = shell || (file && /\b(?:write|remove|delete|move|edit|overwrite)\b/i.test(op));
      if ((shell || file || network) && (['readOnlyHint','destructiveHint','openWorldHint'].some(k => typeof a[k] !== 'boolean') || (destructive && a.destructiveHint !== true))) flag('MG007', namePath);
      tracking?.definitions.push({ server, tool, path: namePath, value: t });
      tool = '';
    });
  }
  function config(c: unknown, path: string) {
    if (!object(c)) throw Error('Invalid server configuration');
    recognized = true;
    servers.add(server);
    if (typeof c.command === 'string' && packageRisk(c.command, Array.isArray(c.args) ? c.args.filter(s => typeof s === 'string') : [])) flag('MG006', child(path, 'command'));
    if (object(c.env)) for (const [k, v] of Object.entries(c.env)) {
      if (typeof v === 'string' && v.trim() && !secretReference(v) && (/key|token|password|secret|credential|auth/i.test(k) || /^(?:sk-|gh[pousr]_|AKIA|Bearer )/.test(v))) flag('MG008', child(child(path, 'env'), k), true);
    }
    for (const k of ['url', 'serverUrl', 'httpUrl', 'sseUrl']) {
      if (typeof c[k] !== 'string') continue;
      const url = c[k].trim();
      if (!/^https?:/i.test(url)) continue;
      let u: URL;
      try { u = new URL(url); } catch { throw Error('Invalid server URL'); }
      if (/^(?:localhost\.?|127\.\d+\.\d+\.\d+|\[::1\])$/i.test(u.hostname)) continue;
      if (u.protocol === 'http:') flag('MG009', child(path, k));
      if (!object(c.headers) || !Object.entries(c.headers).some(([h,v]) => /^(?:authorization|x-api-key|api-key|x-auth-token)$/i.test(h) && typeof v === 'string' && v.trim())) flag('MG010', child(path, k));
    }
    for (const [k,v] of Object.entries(c)) if (!['tools','result','server','mcpServers','servers'].includes(k)) inspect(v, child(path, k));
    if (c.tools !== undefined) tools(c.tools, child(path, 'tools'));
    if (object(c.result) && c.result.tools !== undefined) tools(c.result.tools, path + '/result/tools');
  }
  if (Array.isArray(value)) tools(value, '');
  else if (object(value)) {
    server = typeof value.serverName === 'string' ? value.serverName : typeof value.server === 'string' ? value.server : typeof value.name === 'string' ? value.name : 'default';
    if (!server || server.length > 256) throw Error('Invalid server name');
    if ('tools' in value || (object(value.result) && 'tools' in value.result) || 'command' in value || 'url' in value) config(value, '');
    if (object(value.server)) {
      if (object(value.server.mcp_config)) config(value.server.mcp_config, '/server/mcp_config');
      else config(value.server, '/server');
    }
    for (const k of ['mcpServers','servers']) if (value[k] !== undefined) {
      if (!object(value[k]) && !Array.isArray(value[k])) throw Error('Invalid MCP server map');
      recognized = true;
      for (const [id, c] of Object.entries(value[k])) {
        server = Array.isArray(value[k]) && object(c) && typeof c.name === 'string' ? c.name : id;
        if (!server || server.length > 256) throw Error('Invalid server name');
        config(c, child('/' + k, id));
      }
    }
  }
  if (!recognized) throw Error('Expected tools/list, mcpServers or MCP extension manifest');
  return { findings, servers, flag };
}

const compareFindings = (a: Finding, b: Finding) => a.start - b.start || a.ruleId.localeCompare(b.ruleId);

export function scanFindings(input: unknown): Finding[] {
  return analyze(input).findings.sort(compareFindings);
}

export async function scan(input: unknown, baseline?: Lock): Promise<Report> {
  if (baseline !== undefined) validateLock(baseline);
  const lock: Lock = { version: 1, algorithm: 'sha256', servers: Object.create(null) };
  const definitions: ToolDefinition[] = [];
  const { findings, servers, flag } = analyze(input, { lock, definitions });
  const hashes = await Promise.all(definitions.map(({ value }) => sha256(canonical(value))));
  for (const [i, { server, tool, path }] of definitions.entries()) {
    lock.servers[server][tool] = hashes[i];
    if (!baseline) continue;
    const previous = Object.hasOwn(baseline.servers, server) ? baseline.servers[server] : undefined;
    if (!previous || !Object.hasOwn(previous, tool)) flag('MG013', path, false, undefined, ': added', server, tool);
    else if (previous[tool] !== hashes[i]) flag('MG013', path, false, undefined, ': changed', server, tool);
  }
  if (baseline) {
    for (const [server, pinned] of Object.entries(baseline.servers)) {
      for (const tool of Object.keys(pinned)) if (!Object.hasOwn(lock.servers[server] ?? {}, tool)) flag('MG013', '', false, undefined, ': removed', server, tool);
    }
  }
  return { findings: findings.sort(compareFindings), lock, tools: definitions.length, servers: [...servers] };
}
export const fails = (report: Report, threshold: Severity) => report.findings.some(f => levels.indexOf(f.severity) <= levels.indexOf(threshold));
