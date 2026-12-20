export type Field = {
  name: string;
  number: number;
  type: string;
  label: string;
  line: number;
  oneof?: string;
  key?: string;
  jsonName: string;
  options: Map<string, string>;
};
export type Range = { start: number; end: number; line: number };
export type Declaration = {
  name: string;
  line: number;
  kind: 'message' | 'enum';
  fields: Map<number, Field>;
  values: Map<string, { number: number; line: number }>;
  ranges: Range[];
  reservedNames: Map<string, number>;
};
export type Rpc = {
  name: string;
  line: number;
  request: string;
  response: string;
  clientStream: boolean;
  serverStream: boolean;
};
export type Service = { name: string; line: number; methods: Map<string, Rpc> };
export type Schema = {
  syntax: string;
  package: string;
  packageLine: number;
  imports: string[];
  options: Map<string, string>;
  types: Map<string, Declaration>;
  services: Map<string, Service>;
};

const identifier = /^[A-Za-z_]\w*$/;
const mapKey = /^(?:(?:s?fixed|u?int|sint)(?:32|64)|string|bool)$/;
const separators: Record<string, string> = { '{': '}', '[': ']', '(': ')', '<': '>' };
const isString = (s: string) => s.startsWith('"') || s.startsWith("'");
function unquote(s: string) {
  return s
    .slice(1, -1)
    .replace(/\\(x[\da-f]{1,2}|[0-7]{1,3}|u[\da-f]{4}|U[\da-f]{8}|.)/gi, (_, c: string) => {
      if (c.length > 1 || /\d/.test(c))
        return String.fromCodePoint(/^\d/.test(c) ? parseInt(c, 8) : parseInt(c.slice(1), 16));
      return (
        ({ n: '\n', r: '\r', t: '\t', a: '\x07', b: '\b', f: '\f', v: '\v' } as Record<string, string>)[c] ??
        c
      );
    });
}

// Scan on demand: only the current token and the declarations survive a parse.
export function parseProto(source: string): Schema {
  const schema: Schema = {
    syntax: 'proto2',
    package: '',
    packageLine: 1,
    imports: [],
    options: new Map(),
    types: new Map(),
    services: new Map(),
  };
  const lex =
    /\s+|\/\/[^\r\n]*|\/\*[\s\S]*?\*\/|"(?:\\.|[^"\\\r\n])*"|'(?:\\.|[^'\\\r\n])*'|[A-Za-z_]\w*|0[xX][a-fA-F\d]+|\d+|./y;
  let pos = 0,
    line = 1,
    token = '';
  function fail(message: string): never {
    throw new SyntaxError(`Line ${line}: ${message}`);
  }
  function advance() {
    const old = token;
    token = '';
    while (pos < source.length) {
      lex.lastIndex = pos;
      const s = lex.exec(source)![0];
      pos = lex.lastIndex;
      if (/^\s|^\//.test(s)) {
        if (s === '/') fail('Invalid or unterminated comment');
        for (let i = 0; i < s.length; i++) if (s[i] === '\n' || (s[i] === '\r' && s[i + 1] !== '\n')) line++;
        continue;
      }
      if (s.length === 1 && isString(s)) fail('Unterminated string');
      token = s;
      break;
    }
    return old;
  }
  const at = (s: string) => token === s;
  function take(s: string) {
    if (!at(s)) return false;
    advance();
    return true;
  }
  function need(s: string) {
    if (!take(s)) fail(`Expected ${s}`);
  }
  function id() {
    if (!identifier.test(token)) fail('Expected identifier');
    return advance();
  }
  function str() {
    if (!isString(token)) fail('Expected string');
    return unquote(advance());
  }
  function qualified() {
    let name = (take('.') ? '.' : '') + id();
    while (take('.')) name += '.' + id();
    return name;
  }
  function integer(enumeration: boolean) {
    const sign = enumeration && take('-') ? -1 : 1;
    if (!/^(?:0[xX][\da-fA-F]+|0[0-7]*|[1-9]\d*)$/.test(token)) fail('Expected integer');
    const s = advance();
    const n = sign * (/^0\d/.test(s) ? parseInt(s, 8) : Number(s));
    if (enumeration ? n < -2147483648 || n > 2147483647 : n < 1 || n > 536870911) fail('Number out of range');
    return n;
  }
  // Options may contain aggregates and extensions with their own delimiters.
  function until(stops: string[]) {
    let result = '';
    const stack: string[] = [];
    while (stack.length || !stops.includes(token)) {
      if (!token) fail('Unexpected end of option or block');
      if (Object.hasOwn(separators, token)) stack.push(separators[token]);
      else if (['}', ']', ')', '>'].includes(token) && stack.pop() !== token) fail('Mismatched delimiter');
      result += advance();
    }
    return result;
  }
  function option(options?: Map<string, string>) {
    const key = until(['=', ';']);
    need('=');
    const value = until([';']);
    need(';');
    if (!key || !value) fail('Incomplete option');
    options?.set(key, value);
  }
  function fieldOptions() {
    const options = new Map<string, string>();
    if (take('[')) {
      do {
        const key = until(['=', ']']);
        need('=');
        const value = until([',', ']']);
        if (!key || !value) fail('Incomplete option');
        options.set(key, value);
      } while (take(','));
      need(']');
    }
    need(';');
    return options;
  }
  function reserve(d: Declaration) {
    const names = isString(token),
      enumeration = d.kind === 'enum';
    do {
      const startLine = line;
      if (names) d.reservedNames.set(str(), startLine);
      else {
        const start = integer(enumeration);
        let end = start;
        if (take('to')) end = take('max') ? (enumeration ? 2147483647 : 536870911) : integer(enumeration);
        if (end < start) fail('Reversed reserved range');
        d.ranges.push({ start, end, line: startLine });
      }
    } while (take(','));
    need(';');
  }
  function field(d: Declaration, names: Set<string>, oneof?: string) {
    const start = line;
    let label = '',
      key: string | undefined,
      type: string;
    if (['optional', 'required', 'repeated'].includes(token)) label = advance();
    if (take('map')) {
      if (label || oneof) fail('Invalid map label');
      need('<');
      key = id();
      if (!mapKey.test(key)) fail('Invalid map key');
      need(',');
      type = qualified();
      need('>');
      label = 'map';
    } else type = qualified();
    if (oneof && label) fail('Invalid oneof label');
    if (schema.syntax === 'proto3' && label === 'required') fail('Required fields need proto2');
    const name = id();
    need('=');
    const number = integer(false);
    if (number >= 19000 && number <= 19999) fail('Implementation-reserved field number');
    if (d.fields.has(number) || names.has(name)) fail(`Duplicate field ${name} or tag ${number}`);
    const options = fieldOptions();
    const json = options.get('json_name');
    if (json !== undefined && !isString(json)) fail('Expected quoted json_name');
    const jsonName = json ? unquote(json) : name.replace(/_+([^_]?)/g, (_, c) => c.toUpperCase());
    d.fields.set(number, { name, number, type, label, key, line: start, oneof, jsonName, options });
    names.add(name);
  }
  function declaration(prefix: string, depth: number) {
    if (depth > 100) fail('Nesting exceeds 100 levels');
    const start = line,
      kind = advance() as Declaration['kind'],
      name = prefix + id();
    if (schema.types.has(name) || schema.services.has(name)) fail(`Duplicate type ${name}`);
    const d: Declaration = {
      kind,
      name,
      line: start,
      fields: new Map(),
      values: new Map(),
      ranges: [],
      reservedNames: new Map(),
    };
    schema.types.set(name, d);
    const names = new Set<string>();
    need('{');
    while (!take('}')) {
      if (take(';')) continue;
      if (take('option')) option();
      else if (take('reserved')) reserve(d);
      else if (kind === 'enum') {
        const valueLine = line,
          value = id();
        need('=');
        const number = integer(true);
        fieldOptions();
        if (d.values.has(value)) fail(`Duplicate enum value ${value}`);
        d.values.set(value, { number, line: valueLine });
      } else if (at('message') || at('enum')) declaration(name + '.', depth + 1);
      else if (take('oneof')) {
        const group = id();
        need('{');
        while (!take('}')) {
          if (take(';')) continue;
          if (take('option')) option();
          else field(d, names, group);
        }
      } else if (take('extensions')) {
        until([';']);
        need(';');
      } else field(d, names);
    }
    d.ranges.sort((a, b) => a.start - b.start);
    // Normalize adjacent intervals without enumerating `to max`.
    let count = 0;
    for (const r of d.ranges) {
      const last = d.ranges[count - 1];
      if (last && last.end + 1 >= r.start) last.end = Math.max(last.end, r.end);
      else d.ranges[count++] = r;
    }
    d.ranges.length = count;
  }
  function service() {
    const start = line;
    need('service');
    const name = id();
    if (schema.services.has(name) || schema.types.has(name)) fail(`Duplicate service ${name}`);
    const methods = new Map<string, Rpc>();
    schema.services.set(name, { name, line: start, methods });
    need('{');
    while (!take('}')) {
      if (take(';')) continue;
      if (take('option')) {
        option();
        continue;
      }
      const rpcLine = line;
      need('rpc');
      const method = id();
      need('(');
      const clientStream = take('stream'),
        request = qualified();
      need(')');
      need('returns');
      need('(');
      const serverStream = take('stream'),
        response = qualified();
      need(')');
      if (take('{')) {
        until(['}']);
        need('}');
      } else need(';');
      if (methods.has(method)) fail(`Duplicate RPC ${method}`);
      methods.set(method, { name: method, line: rpcLine, clientStream, request, serverStream, response });
    }
  }
  advance();
  if (take('syntax')) {
    need('=');
    schema.syntax = str();
    need(';');
    if (!['proto2', 'proto3'].includes(schema.syntax)) fail('Expected proto2 or proto3');
  }
  while (token) {
    if (take(';')) continue;
    if (take('package')) {
      schema.packageLine = line;
      schema.package = qualified();
      need(';');
    } else if (take('import')) {
      if (at('public') || at('weak')) advance();
      schema.imports.push(str());
      need(';');
    } else if (take('option')) option(schema.options);
    else if (at('message') || at('enum')) declaration('', 0);
    else if (at('service')) service();
    else fail('Expected a schema declaration');
  }
  return schema;
}
