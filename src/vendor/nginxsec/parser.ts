export interface Token {
  value: string
  start: number
  end: number
  line: number
}
export interface Directive extends Token {
  args: Token[]
  children?: Directive[]
  open: number
}

export function parse(source: string): Directive[] {
  const root: Directive[] = [],
    stack: Directive[] = []
  let nodes = root,
    words: Token[] = [],
    i = 0,
    line = 1
  function fail(message: string): never {
    throw new SyntaxError(`Line ${line}: ${message}`)
  }
  const step = () => {
    if (source[i++] === '\n') line++
  }
  while (i < source.length) {
    const c = source[i]
    if (/\s/.test(c)) {
      step()
      continue
    }
    if (c === '#') {
      while (i < source.length && source[i] !== '\n') step()
      continue
    }
    if (c === '}') {
      if (words.length) fail('expected ; before }')
      const block = stack.pop()
      if (!block) fail('unexpected }')
      block.end = ++i
      nodes = stack.at(-1)?.children ?? root
      continue
    }
    if (c === ';' || c === '{') {
      if (!words.length) fail(`unexpected ${c}`)
      const [head, ...args] = words
      const directive: Directive = { ...head, args, open: i, end: ++i }
      nodes.push(directive)
      if (c === '{') {
        if (stack.length >= 128) fail('blocks nested too deeply')
        stack.push(directive)
        nodes = directive.children = []
      }
      words = []
      continue
    }
    const start = i,
      firstLine = line
    let value = '',
      quote = ''
    while (i < source.length) {
      const ch = source[i]
      if (!quote && /[\s;{}]/.test(ch)) break
      if (ch === '\\') {
        step()
        if (i === source.length) fail('unfinished escape')
        value += ch + source[i]
        step()
        continue
      }
      if (quote && ch === quote) {
        quote = ''
        step()
        continue
      }
      if (!quote && (ch === '"' || ch === "'")) {
        quote = ch
        step()
        continue
      }
      if (!quote && ch === '$' && source[i + 1] === '{') {
        const variable = /^\$\{\w+\}/.exec(source.slice(i))?.[0]
        if (!variable) fail('invalid variable')
        value += variable
        i += variable.length
        continue
      }
      value += ch
      step()
    }
    if (quote) fail('unterminated quote')
    words.push({ start, end: i, value, line: firstLine })
  }
  if (words.length) fail('expected ;')
  if (stack.length) fail(`unclosed ${stack.at(-1)!.value} block`)
  return root
}
