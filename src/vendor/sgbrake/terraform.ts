import { cidr, describe, transport, type Document, type Permission } from './model.ts';

interface Token {
  text: string;
  start: number;
  end: number;
  line: number;
  children?: Token[];
}

// Balance delimiters before interpreting blocks. Quoted strings, comments and
// heredocs cannot introduce (or close) a resource.
function tokenize(input: string) {
  const lex = /\s+|#[^\n]*|\/\/[^\n]*|\/\*[\s\S]*?\*\/|"(?:\\.|[^"\\])*"|<<-?([\w-]+)\r?\n[\s\S]*?^\s*\1\s*$|[\w.-]+|./gmy;
  let line = 1;
  function scan(close = '', depth = 0): Token[] {
    if (depth > 128) throw new Error('Too many nested blocks');
    const tokens: Token[] = [];
    while (lex.lastIndex < input.length) {
      const start = lex.lastIndex;
      const text = lex.exec(input)![0];
      const token: Token = { text, line, start, end: lex.lastIndex };
      for (let i = start; i < token.end; i++) if (input[i] === '\n') line++;
      if (/^(?:\s|#|\/\/|\/\*)/.test(text)) continue;
      if (text === close) return tokens;
      if ('}])"'.includes(text) || input.startsWith('/*', start)) throw new Error(`Unexpected token on line ${line}`);
      const opener = '{[('.indexOf(text);
      if (opener !== -1) {
        token.children = scan('}])'[opener], depth + 1);
        token.end = lex.lastIndex;
      }
      tokens.push(token);
    }
    if (close) throw new Error(`Missing ${close}`);
    return tokens;
  }
  return scan();
}

function literal(token: Token) {
  return token.text.startsWith('"') ? token.text.slice(1, -1) : token.text;
}

interface Body {
  attrs: Map<string, Token[]>;
  blocks: { key: Token; value: Token }[];
  get(name: string, fallback?: string): string;
  list(name: string): string[];
}

function body(block: Token): Body {
  const attrs = new Map<string, Token[]>();
  const blocks: { key: Token; value: Token }[] = [];
  const tokens = block.children!;
  for (let i = 0; i < tokens.length;) {
    const key = tokens[i++];
    if (key.text === ',') continue;
    const name = literal(key);
    if (name === 'dynamic') throw new Error(`Expand dynamic blocks before scanning (line ${key.line})`);
    const next = tokens[i++];
    if (next?.text === '{') {
      blocks.push({ key, value: next });
    } else if (next?.text === '=') {
      const start = i;
      while (i < tokens.length && tokens[i].text !== ',' &&
        !(i > start && ['=', '{'].includes(tokens[i + 1]?.text))) i++;
      if (start === i || attrs.has(name)) throw new Error(`Invalid ${name} on line ${key.line}`);
      attrs.set(name, tokens.slice(start, i));
    } else throw new Error(`Expected an attribute or block on line ${key.line}`);
  }
  function get(name: string, fallback = '') {
    const parts = attrs.get(name);
    if (!parts) return fallback;
    if (parts.length !== 1 || parts[0].children) throw new Error(`Expected a literal ${name} on line ${block.line}`);
    return literal(parts[0]);
  }
  function list(name: string) {
    const parts = attrs.get(name);
    if (!parts) return [];
    if (parts.length !== 1 || parts[0].text !== '[') throw new Error(`Expected a literal ${name} list on line ${block.line}`);
    return parts[0].children!.filter(t => t.text !== ',').map(literal);
  }
  return { attrs, blocks, get, list };
}

type Edit = { start: number; end: number; text: string };

export function terraform(input: string): Document {
  const tokens = tokenize(input);
  const resources = [];
  const inline = new Set<string>();
  const types = ['aws_security_group', 'aws_default_security_group', 'aws_security_group_rule',
    'aws_vpc_security_group_ingress_rule', 'aws_vpc_security_group_egress_rule', 'google_compute_firewall'];
  for (let i = 0; i < tokens.length; i++) {
    const start = tokens[i];
    if (start.text !== 'resource' || !tokens[i + 1]) continue;
    const type = literal(tokens[i + 1]);
    if (!types.includes(type)) continue;
    const block = tokens[i + 3];
    if (block?.text !== '{') throw new Error(`Invalid resource on line ${start.line}`);
    const name = `${type}.${literal(tokens[i + 2])}`;
    const fields = body(block);
    const group = type === 'aws_security_group' || type === 'aws_default_security_group';
    if (group && (fields.blocks.some(b => ['ingress', 'egress'].includes(b.key.text)) ||
        fields.attrs.has('ingress') || fields.attrs.has('egress'))) inline.add(name);
    resources.push({ start, type, name, fields, group, block });
    i += 3;
  }
  if (!resources.length) throw new Error('No supported Terraform firewall resources found');
  const permissions: Permission[] = [];
  const targets: { start: Token; block: Token; fields: Body; rules: Permission[]; google?: boolean; inlineKey?: string }[] = [];
  for (const { start, type, name, fields, group, block } of resources) {
    if (fields.attrs.get('count')?.length === 1 && fields.get('count') === '0') continue;
    if (type === 'google_compute_firewall') {
      if (fields.get('disabled') === 'true') continue;
      const direction = fields.get('direction', 'INGRESS').toLowerCase();
      if (direction !== 'ingress' && direction !== 'egress') throw new Error('Invalid firewall direction');
      const sources = fields.list(direction === 'ingress' ? 'source_ranges' : 'destination_ranges').map(cidr);
      if (!sources.length) sources.push(direction === 'ingress' && (fields.attrs.has('source_tags') ||
        fields.attrs.has('source_service_accounts')) ? 'selected clients' : '0.0.0.0/0');
      const rules: Permission[] = [];
      for (const { key, value } of fields.blocks) {
        if (key.text !== 'allow') continue;
        const allow = body(value);
        const ranges = allow.list('ports');
        if (!ranges.length) ranges.push('0-65535');
        for (const range of ranges) {
          if (!/^\d+(-\d+)?$/.test(range)) throw new Error('Expected literal Google firewall ports');
          const [from, to = from] = range.split('-');
          const spec = transport(allow.get('protocol'), from, to);
          for (const source of sources) rules.push({ resource: name, line: key.line, direction,
            ...spec, source, description: fields.get('description') });
        }
      }
      permissions.push(...rules);
      targets.push({ start, block, fields, rules, google: true });
      continue;
    }
    function add(key: Token, value: Token, rule: Body, direction: string) {
      if (direction !== 'ingress' && direction !== 'egress') throw new Error(`Invalid direction on line ${key.line}`);
      const spec = transport(rule.get('protocol', rule.get('ip_protocol')), rule.get('from_port'), rule.get('to_port'));
      const peers = [...rule.list('cidr_blocks'), ...rule.list('ipv6_cidr_blocks')];
      for (const attr of ['cidr_ipv4', 'cidr_ipv6']) if (rule.attrs.has(attr)) peers.push(rule.get(attr));
      const sources = peers.map(cidr);
      const ref = group ? name : rule.get('security_group_id').replace(/^\$\{(.+)\}$/, '$1').replace(/\.id$/, '');
      const peer = rule.get('source_security_group_id', rule.get('referenced_security_group_id'));
      const self = rule.get('self') === 'true' || (!!peer && peer.replace(/\.id$/, '') === ref);
      if (self) sources.push('self');
      if ((!self && peer) || ['security_groups', 'prefix_list_ids', 'prefix_list_id']
        .some(k => rule.attrs.has(k))) sources.push('selected peers');
      if (!sources.length) throw new Error(`Missing rule peer on line ${key.line}`);
      const rules: Permission[] = sources.map(source => ({ resource: name, line: key.line, direction,
        ...spec, source, self: source === 'self', description: rule.get('description'), mixed: !group && inline.has(ref),
        defaultGroup: ref.startsWith('aws_default_security_group.') || (group && fields.get('name') === 'default') }));
      permissions.push(...rules);
      targets.push({ start: key, block: value, fields: rule, rules, inlineKey: group && key !== value ? `${name}:${direction}` : undefined });
    }
    if (!group) {
      add(start, block, fields, type === 'aws_security_group_rule' ? fields.get('type') :
        type === 'aws_vpc_security_group_ingress_rule' ? 'ingress' : 'egress');
      continue;
    }
    for (const direction of ['ingress', 'egress']) {
      const array = fields.attrs.get(direction);
      if (array) {
        if (array.length !== 1 || array[0].text !== '[') throw new Error(`Expand ${direction} before scanning`);
        for (const item of array[0].children!) {
          if (item.text === ',') continue;
          if (item.text !== '{') throw new Error(`Expected ${direction} objects`);
          add(item, item, body(item), direction);
        }
      }
      for (const { key, value } of fields.blocks) if (key.text === direction) add(key, value, body(value), direction);
    }
  }
  return { format: 'terraform', permissions, rewrite(changes) {
    const edits: Edit[] = [];
    function set(block: Token, fields: Body, key: string, text: string) {
      const attr = fields.attrs.get(key);
      if (attr) edits.push({ start: attr[0].start, end: attr.at(-1)!.end, text });
      else edits.push({ start: block.start + 1, end: block.start + 1, text: `\n    ${key} = ${text}\n` });
    }
    // Omitting the last inline block can leave remote rules unmanaged.
    // Explicitly clear that direction once, but only if no block survives.
    const clear = new Map<string, Edit>();
    const kept = new Set<string>();
    for (const { start, block, fields, rules, google, inlineKey } of targets) {
      if (rules.some(p => changes.get(p) === 'remove')) {
        if (google) set(block, fields, 'disabled', 'true');
        else if (start.text === 'resource' && !fields.attrs.has('for_each')) set(block, fields, 'count', '0');
        else {
          let end = block.end;
          if (start === block) {
            const comma = /^\s*,/.exec(input.slice(end));
            if (comma) end += comma[0].length;
          }
          const edit = { start: start.start, end, text: '' };
          if (inlineKey) clear.set(inlineKey, edit);
          edits.push(edit);
        }
      } else {
        if (inlineKey) kept.add(inlineKey);
        if (rules.some(p => changes.get(p) === 'describe')) set(block, fields, 'description', JSON.stringify(describe(rules[0])));
      }
    }
    for (const [key, edit] of clear) if (!kept.has(key)) edit.text = `${key.split(':').at(-1)} = []`;
    let output = '';
    let offset = 0;
    for (const edit of edits.sort((a, b) => a.start - b.start)) {
      output += input.slice(offset, edit.start) + edit.text;
      offset = edit.end;
    }
    return output + input.slice(offset);
  } };
}
