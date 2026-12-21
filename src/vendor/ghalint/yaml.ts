// Workflow YAML subset. Keep mapping keys and physical scalar lines separate:
// a run: | diagnostic belongs on the offending command, not the block header.
import { YamlReferences, yamlAnchor, type ChargeYamlExpansion } from '../yaml-references.ts'

export type Node = {
  line: number
  value: string | Map<string, Node> | Node[]
  lines?: number[]
  folds?: Map<number,number[]>
  quoted?: boolean
  block?: string
}
export const scalar = (value: string, line = 0): Node => ({ value, line })
export const map = (line = 0): Node => ({ value: new Map<string, Node>(), line })
export const text = (n?: Node) => typeof n?.value === 'string' ? n.value : ''
export const items = (n?: Node) => Array.isArray(n?.value) ? n.value : []
export const entries = (n?: Node) => n?.value instanceof Map ? n.value : [] as const
export function get(n: Node | undefined, ...path: string[]): Node | undefined {
  for (const k of path) n = n?.value instanceof Map ? n.value.get(k) : undefined
  return n
}
export function set(n: Node, k: string, v?: Node) {
  if (!(n.value instanceof Map)) throw new Error(`Expected mapping at line ${n.line}`)
  if (v) n.value.set(k, v)
  else n.value.delete(k)
}
function fail(line: number, reason: string): never {
  throw new Error(`Workflow YAML line ${line}: ${reason}`)
}
const aliasedScripts = new WeakSet<Node>()

function copyAlias(node: Node, line: number, charge: ChargeYamlExpansion, depth: number): Node {
  const { value } = node
  charge(typeof value === 'string' ? value.length : 0, depth)
  if (typeof value === 'string') {
    const copy = { value, line, quoted: node.quoted, block: node.block }
    if (value.includes('\n')) aliasedScripts.add(copy)
    return copy
  }
  if (Array.isArray(value)) {
    const children: Node[] = []
    for (const child of value) children.push(copyAlias(child, line, charge, depth+1))
    return { line, value: children }
  }
  const children = new Map<string, Node>()
  for (const [key, child] of value) {
    charge(key.length, depth)
    children.set(key, copyAlias(child, line, charge, depth+1))
  }
  return { line, value: children }
}

export function sourceLine(node: Node, offset: number, column: number) {
  if (aliasedScripts.has(node)) return node.line
  let line = node.lines?.[offset] ?? node.line + offset
  const folds = node.folds?.get(offset)
  if (folds) for (const start of folds) {
    if (start > column) break
    line++
  }
  return line
}

function unquote(s: string, line: number): string {
  if (s.startsWith('"')) {
    try { return JSON.parse(s) } catch { fail(line, 'invalid double-quoted scalar') }
  }
  if (s.startsWith("'")) {
    if (!/^'(?:[^']|'')*'$/.test(s)) fail(line, 'invalid single-quoted scalar')
    return s.slice(1, -1).replaceAll("''", "'")
  }
  if (/^[&*!]/.test(s) || s === '<<') fail(line, 'unsupported YAML tag, merge or mapping key')
  return s
}
// Delimiters inside quotes, nested flow collections and expressions are data.
function scan(s: string, delimiter: string, flow = false, state?: { quote: string; depth: number }) {
  let quote = state?.quote ?? '', depth = state?.depth ?? 0
  for (let i = 0; i < s.length; i++) {
    const c = s[i]
    if (quote) {
      if (c === '\\' && quote === '"') i++
      else if (c === quote) {
        if (s[i + 1] === "'" && quote === "'") i++
        else quote = ''
      }
    } else if ((c === '"' || c === "'") && (!i || /[\s,:[{]/.test(s[i-1]))) quote = c
    else if (c === '#' && (!i || /\s/.test(s[i-1]))) return delimiter === '#' ? i : -1
    else if (c === '[' || c === '{') depth++
    else if (c === ']' || c === '}') depth--
    else if (depth === 0 && c === delimiter && (c !== ':' || flow || !s[i+1] || /\s/.test(s[i+1]))) return i
  }
  if (state) {
    state.quote = quote
    state.depth = depth
  }
  return -1
}
function add(obj: Node, key: string, value: Node) {
  if (!key || get(obj, key)) fail(value.line, 'empty or duplicate mapping key')
  set(obj, key, value)
}
function leadingLines(s: string) {
  let lines = 0
  for (const c of s) {
    if (c === '\n') lines++
    else if (!/\s/.test(c)) break
  }
  return lines
}
function inline(s: string, line: number, depth: number, refs: YamlReferences<Node>): Node {
  if (depth > 80) fail(line, 'excessive nesting')
  const anchor = yamlAnchor(s, line, fail)
  if (anchor) return refs.anchor(anchor.name, line, () => inline(anchor.rest, line, depth, refs))
  if (s.startsWith('*')) return refs.aliasToken(s, line)
  const obj = s.startsWith('{'), list = s.startsWith('[')
  if (!obj && !list) {
    const value = unquote(s,line), quoted = /^["']/.test(s)
    if (!quoted && value.includes('\n')) return fold(value.split('\n'),line)
    return { ...scalar(value, line), quoted }
  }
  if (!s.endsWith(obj ? '}' : ']')) fail(line, 'unterminated flow collection')
  const out: Node = obj ? map(line) : { value: [], line }
  let rest = s.slice(1, -1)
  while (rest.trim()) {
    const comma = scan(rest, ',')
    const raw = comma < 0 ? rest : rest.slice(0, comma)
    const part = raw.trim(), at = line + leadingLines(raw)
    if (obj) {
      const colon = scan(part, ':', true)
      if (colon < 0) fail(at, 'expected key: value')
      const value = part.slice(colon+1)
      add(out, unquote(part.slice(0, colon).trim(), at), inline(value.trim(), at + leadingLines(value), depth+1, refs))
    } else items(out).push(inline(part, at, depth+1, refs))
    if (comma < 0) break
    line += raw.split('\n').length - 1
    rest = rest.slice(comma+1)
  }
  return out
}
function clean(s: string) {
  const comment = scan(s, '#')
  return (comment < 0 ? s : s.slice(0, comment)).trimEnd()
}
// A blank between ordinary paragraphs consumes one break. More-indented
// block lines keep both adjacent breaks. Record where each joined line began.
function fold(content: string[], first: number): Node {
  const logical: string[] = [], lines: number[] = []
  const folds = new Map<number,number[]>()
  let previous = -1
  for (const [i,part] of content.entries()) {
    if (!part) continue
    const ordinary = previous >= 0 && !/^[ \t]/.test(part) && !/^[ \t]/.test(content[previous])
    if (ordinary && previous === i-1) {
      const index = logical.length-1
      if (!folds.has(index)) folds.set(index,[])
      folds.get(index)!.push(logical[index].length+1)
      logical[index] += ' '+part
    } else {
      const stop = ordinary ? i-1 : i
      for (let j=previous+1; j<stop; j++) {
        logical.push('')
        lines.push(first+j)
      }
      logical.push(part)
      lines.push(first+i)
    }
    previous = i
  }
  for (let i=previous+1; i<content.length; i++) logical.push('')
  return {value:logical.join('\n'), line:first, lines, folds}
}
export function parseDocument(source: string): Node {
  const lines = source.replace(/^\uFEFF/, '').split(/\r\n?|\n/)
  const refs = new YamlReferences(fail, copyAlias)
  let i = 0
  function peek() {
    while (i < lines.length) {
      const raw = lines[i], s = raw.trimStart()
      if (s && !s.startsWith('#')) {
        if (raw.slice(0, raw.length-s.length).includes('\t')) fail(i+1, 'tab indentation')
        return { indent: raw.length-s.length, s: clean(s) }
      }
      i++
    }
  }
  function readValue(s: string, line: number, indent: number, depth: number, indentless = true): Node {
    if (depth > 80) fail(line, 'excessive nesting')
    const anchor = yamlAnchor(s, line, fail)
    if (anchor) return refs.anchor(anchor.name, line, () => readValue(anchor.rest, line, indent, depth, indentless))
    if (!s) {
      const next = peek()
      if (next && (next.indent > indent || indentless && next.indent === indent && /^-(?:\s|$)/.test(next.s))) {
        if (next.indent > indent && !/^-(?:\s|$)/.test(next.s) && scan(next.s, ':') < 0) {
          i++
          return readValue(next.s, i, indent, depth+1, indentless)
        }
        const n = readBlock(next.indent, depth+1)
        n.line = line
        return n
      }
      return scalar('', line)
    }
    if (/^[|>][+-]?[1-9]?[+-]?$/.test(s)) {
      const start = i
      let base = Number(s.match(/\d/)?.[0]) + indent
      while (i < lines.length) {
        const ws = lines[i].search(/\S/)
        if (ws >= 0) {
          if (ws <= indent) break
          if (!base) base = ws
          if (ws < base) fail(i+1, 'invalid scalar indentation')
        }
        i++
      }
      const content = lines.slice(start, i).map(l => l.slice(base || 0))
      if (s.startsWith('>')) {
        if (s.includes('-')) while (content.at(-1) === '') content.pop()
        const n = fold(content,start+1)
        n.line = line
        n.block = s.replace('>','|')
        return n
      }
      return { value: content.join('\n'), line, block: s, lines: content.map((_, j) => start+j+1) }
    }
    if (/^[\[{"']/.test(s)) {
      const state = { quote: '', depth: 0 }
      scan(s, '', false, state)
      if (state.quote || state.depth > 0) {
        const parts = [s]
        while ((state.quote || state.depth > 0) && i < lines.length) {
          const next = clean(lines[i++].trim())
          parts.push(next)
          scan(next, '', false, state)
        }
        s = parts.join('\n')
      }
    } else {
      let last = line, next = peek()
      while (next && next.indent > indent) {
        if (scan(next.s, ':') >= 0) fail(i+1, 'unexpected indentation')
        s += '\n'.repeat(i+1-last) + next.s
        last = i+1
        i++
        next = peek()
      }
    }
    return inline(s, line, depth, refs)
  }
  function readBlock(indent: number, depth: number, first?: string): Node {
    if (depth > 80) fail(i+1, 'excessive nesting')
    const seq = !first && /^-(?:\s|$)/.test(peek()!.s)
    const out: Node = seq ? { line: i+1, value: [] } : map(first ? i : i+1)
    for (;;) {
      let s: string
      if (first) { s = first; first = undefined }
      else {
        const next = peek()
        if (!next || next.indent < indent || next.s === '...') break
        if (next.indent !== indent) fail(i+1, 'inconsistent indentation')
        s = next.s
        if (seq !== /^-(?:\s|$)/.test(s)) break
        i++
      }
      const line = i
      if (seq) {
        const value = s.slice(1).trimStart()
        const child = scan(value, ':') >= 0 ? readBlock(indent + s.length-value.length, depth+1, value)
          : value ? readValue(value, line, indent, depth, false) : readValue('', line, indent+1, depth)
        items(out).push(child)
      } else {
        const colon = scan(s, ':')
        if (colon < 0) fail(line, 'expected key: value')
        add(out, unquote(s.slice(0, colon).trim(), line), readValue(s.slice(colon+1).trim(), line, indent, depth))
      }
    }
    return out
  }
  if (peek()?.s === '---') i++
  const first = peek()
  if (!first) fail(1, 'empty workflow')
  const root = /^[{&]/.test(first.s) ? readValue(first.s, ++i, first.indent, 0) : readBlock(first.indent, 0)
  if (peek()?.s === '...') i++
  if (peek()) fail(i+1, 'unexpected trailing content')
  refs.mark(root)
  return root
}

export function parseWorkflow(source: string): Node {
  const root = parseDocument(source)
  const jobs = get(root, 'jobs')
  if (!(jobs?.value instanceof Map) || !jobs.value.size) fail(1, 'expected jobs mapping')
  for (const [,job] of entries(jobs)) {
    if (!(job.value instanceof Map)) fail(job.line, 'expected job mapping')
    const steps = get(job, 'steps')
    if (steps && !Array.isArray(steps.value)) fail(steps.line, 'expected steps sequence')
    for (const step of items(steps)) if (!(step.value instanceof Map)) fail(step.line, 'expected step mapping')
  }
  return root
}

function key(s: string) { return /^[\w.-]+$/.test(s) ? s : JSON.stringify(s) }
function render(n: Node, pad: string): string {
  if (typeof n.value === 'string') {
    const s = n.value
    if (n.block) return ' ' + n.block.replace(/\d/, '') + '\n' + s.split('\n').map(l => pad+l).join('\n')
    if (!s && !n.quoted) return ''
    return ' ' + (n.quoted || !s || /^[\s!&*?{}[\],#|>@`'"%]/.test(s) || /^-(\s|$)|:\s|:$|\s#|\s$|[\r\n\t]/.test(s) ? JSON.stringify(s) : s)
  }
  const lines: string[] = []
  if (Array.isArray(n.value)) {
    for (const child of n.value) lines.push('-' + render(child, pad+'  ').replace(/^\n +/, ' '))
    if (!lines.length) return ' []'
  } else {
    for (const [k,v] of n.value) lines.push(key(k) + ':' + render(v, pad+'  '))
    if (!lines.length) return ' {}'
  }
  return '\n' + pad + lines.join('\n'+pad)
}
export const stringify = (n: Node) => render(n, '').trimEnd() + '\n'
