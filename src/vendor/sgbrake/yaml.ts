// CloudFormation block-style YAML subset. Refuse unsupported syntax rather
// than treating a partially parsed security group as an empty one.
export function parseTemplate(input: string, lines: WeakMap<object, number>) {
  const rows: { indent: number; text: string; line: number }[] = [];
  for (const [index, raw] of input.split(/\r?\n/).entries()) {
    const text = raw.replace(/(?:^|\s)#.*$/, '').trim();
    if (!text || text === '---') continue;
    let indent = raw.search(/\S/);
    if (text.startsWith('- ')) {
      rows.push({ indent, text: '-', line: index + 1 });
      indent += text.search(/[^\s-]/);
    }
    rows.push({ indent, text: text.replace(/^-\s+/, ''), line: index + 1 });
  }
  function scalar(value: string): unknown {
    if (/^["[{]/.test(value)) return JSON.parse(value);
    if (value.startsWith("'") && value.endsWith("'")) return value.slice(1, -1).replaceAll("''", "'");
    if (value.startsWith('!Ref ')) return { Ref: value.slice(5).trim() };
    if (/^[!&*|>'%]/.test(value)) throw new Error('Use JSON for complex YAML templates');
    if (/^-?\d+$/.test(value)) return Number(value);
    if (value === 'true' || value === 'false') return value === 'true';
    return value;
  }
  let i = 0;
  function parse(depth: number): unknown {
    if (depth > 100 || !rows[i]) throw new Error('Invalid CloudFormation YAML');
    const { indent, line, text } = rows[i];
    const array = text === '-';
    if (!array && !/^[\w.:-]+:(?: |$)/.test(text)) { i++; return scalar(text); }
    const result: Record<string, unknown> = Object.create(null);
    const items: unknown[] = [];
    lines.set(result, line);
    while (rows[i]?.indent === indent && (rows[i].text === '-') === array) {
      const row = rows[i++];
      if (array) {
        if (!(rows[i]?.indent > indent)) throw new Error(`Missing item on line ${row.line}`);
        items.push(parse(depth + 1));
      } else {
        const match = /^([\w.:-]+):(?:\s+(.*))?$/.exec(row.text);
        if (!match || Object.hasOwn(result, match[1])) throw new Error(`Invalid YAML on line ${row.line}`);
        if (!match[2] && !(rows[i]?.indent > indent || (rows[i]?.indent === indent && rows[i].text === '-'))) {
          throw new Error(`Missing value on line ${row.line}`);
        }
        result[match[1]] = match[2] ? scalar(match[2]) : parse(depth + 1);
      }
    }
    return array ? items : result;
  }
  const template = parse(0);
  if (i !== rows.length) throw new Error(`Unsupported YAML on line ${rows[i].line}`);
  return template;
}
