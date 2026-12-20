// Kubernetes manifest subset. Reject unsupported YAML rather than auditing a partial grant.
import { YamlExpansionBudget, YamlReferences, yamlAnchor, yamlReferenceEnd, type ChargeYamlExpansion } from '../yaml-references.ts'
type MapValue = Record<string, unknown>
type Line = { n: number; indent: number; text: string }
function fail(line: number, reason: string): never { throw new Error(`Line ${line}: ${reason}`) }
const mapping = (v: unknown): v is MapValue => v !== null && typeof v === 'object' && !Array.isArray(v)
const locations = new WeakMap<object, number>()
export const lineOf = (v: object) => locations.get(v) ?? 1
function record(n: number): MapValue {
  const v = Object.create(null)
  locations.set(v, n)
  return v
}
function copyAlias(node: unknown, line: number, charge: ChargeYamlExpansion, depth: number): unknown {
  charge(typeof node === 'string' ? node.length : 0, depth)
  if (Array.isArray(node)) {
    const children: unknown[] = []
    for (const child of node) children.push(copyAlias(child, line, charge, depth+1))
    return children
  }
  if (!mapping(node)) return node
  const copy = record(line)
  for (const key in node) {
    charge(key.length, depth)
    copy[key] = copyAlias(node[key], line, charge, depth+1)
  }
  return copy
}
function put(target: MapValue, key: string, v: unknown, n: number) {
  if (!key || key === '<<' || Object.hasOwn(target, key)) fail(n, 'Missing, duplicate or merged key')
  target[key] = v
}
function scalar(s: string, n: number): unknown {
  if (s.startsWith('"')) {
    try { return JSON.parse(s) } catch { fail(n, 'Invalid quoted string') }
  }
  if (s.startsWith("'")) {
    if (!/^'(?:[^']|'')*'$/.test(s)) fail(n, 'Invalid quoted string')
    return s.slice(1, -1).replaceAll("''", "'")
  }
  if (/^[&!*%>|`@]/.test(s) || /:\s/.test(s)) fail(n, 'Unsupported scalar, tag, anchor or alias; quote wildcards')
  if (/^(true|false)$/i.test(s)) return s.toLowerCase() === 'true'
  if (/^(null|~)$/i.test(s)) return null
  return s
}
// Skip a quoted token without treating its commas, hashes or braces as syntax.
function quoted(s: string, start: number, n: number) {
  const q = s[start]
  for (let i = start + 1; i < s.length; i++) {
    if (q === '"' && s[i] === '\\') i++
    else if (s[i] === q) {
      if (q === "'" && s[i + 1] === q) i++
      else return i + 1
    }
  }
  return fail(n, 'Unterminated quote')
}
function flow(s: string, n: number, refs: YamlReferences<unknown>) {
  let i = 0
  function space() {
    while (i < s.length && /\s/.test(s[i])) if (s[i++] === '\n') n++
  }
  function atom(key: boolean) {
    const start = i, at = n
    if (s[i] === '"' || s[i] === "'") i = quoted(s, i, n)
    else while (i < s.length && !',]}[{'.includes(s[i]) && !(key && s[i] === ':')) {
      if (s[i++] === '\n') n++
    }
    const part = s.slice(start, i).trim().replaceAll('\n', ' ')
    if (!part) fail(at, 'Missing flow value')
    return scalar(part, at)
  }
  function value(depth: number): unknown {
    space()
    const at = n, c = s[i]
    if (depth > 64) fail(at, 'Nesting limit exceeded')
    if (c === '&' || c === '*') {
      const end = yamlReferenceEnd(s, i, at, fail), name = s.slice(i+1, end)
      i = end
      if (c === '*') return refs.alias(name, at)
      if (s[i] === '{' || s[i] === '[') fail(at, 'Expected whitespace after YAML anchor')
      return refs.anchor(name, at, () => {
        space()
        if (!s[i] || ',]}'.includes(s[i])) return null
        if (s[i] === '&' || s[i] === '*') fail(n, 'Invalid YAML anchor value')
        return value(depth)
      })
    }
    const list = c === '['
    if (!list && c !== '{') return atom(false)
    const end = list ? ']' : '}'
    i++; space()
    const out: unknown[] | MapValue = list ? [] : record(at)
    while (s[i] !== end) {
      if (Array.isArray(out)) out.push(value(depth + 1))
      else {
        const line = n, key = atom(true)
        space()
        if (typeof key !== 'string' || s[i++] !== ':') fail(n, 'Expected mapping key')
        put(out, key, value(depth + 1), line)
      }
      space()
      if (s[i] === end) break
      if (s[i++] !== ',') fail(n, 'Expected comma')
      space()
    }
    i++
    return out
  }
  const result = value(0)
  space()
  if (i !== s.length) fail(n, 'Trailing flow content')
  return result
}
function colon(s: string, n: number) {
  if (/^[\[{&*]/.test(s)) return -1
  const start = s[0] === '"' || s[0] === "'" ? quoted(s, 0, n) : 0
  for (let i = start; i < s.length; i++) if (s[i] === ':' && (!s[i+1] || /\s/.test(s[i+1]))) return i
  return -1
}
const dash = (s: string) => /^-(?:\s|$)/.test(s)
function block(lines: Line[], budget: YamlExpansionBudget) {
  let i = 0
  const refs = new YamlReferences(fail, copyAlias, budget)
  function readValue(text: string, n: number, indent: number, depth: number, indentless: boolean): unknown {
    const anchor = yamlAnchor(text, n, fail)
    if (anchor) return refs.anchor(anchor.name, n, () => readValue(anchor.rest, n, indent, depth, indentless))
    if (text.startsWith('*')) return refs.aliasToken(text, n)
    if (text[0] === '[' || text[0] === '{') return flow(text, n, refs)
    if (text) return scalar(text, n)
    const next = lines[i]
    if (next && (next.indent > indent || indentless && next.indent === indent && dash(next.text))) return parse(next.indent, depth+1)
    return null
  }
  function parse(indent: number, depth: number): unknown {
    const first = lines[i]
    if (depth > 64) fail(first.n, 'Nesting limit exceeded')
    const list = dash(first.text)
    const out: unknown[] | MapValue = list ? [] : record(first.n)
    while (i < lines.length && lines[i].indent === indent && dash(lines[i].text) === list) {
      const {n, text} = lines[i++]
      if (Array.isArray(out)) {
        const rest = text.slice(1).trimStart()
        if (rest && colon(rest, n) >= 0) {
          const offset = indent + text.length - rest.length
          lines[--i] = {indent: offset, text: rest, n}
          out.push(parse(offset, depth + 1))
        } else {
          if (!rest && !(lines[i]?.indent > indent)) fail(n, 'Empty list item')
          out.push(readValue(rest, n, indent, depth, false))
        }
      } else {
        const at = colon(text, n)
        if (at < 0) {
          if (first.text !== text || Object.keys(out).length) fail(n, 'Expected mapping')
          return readValue(text, n, indent, depth, false)
        }
        const key = scalar(text.slice(0, at).trim(), n)
        if (typeof key !== 'string') fail(n, 'Expected string key')
        put(out, key, readValue(text.slice(at+1).trim(), n, indent, depth, true), n)
      }
    }
    return out
  }
  const doc = parse(lines[0].indent, 0)
  if (i !== lines.length) fail(lines[i].n, 'Unexpected indentation or missing document separator')
  return doc
}
function documents(input: string) {
  const docs: unknown[] = []
  const budget = new YamlExpansionBudget()
  let lines: Line[] = []
  const finish = () => { if (lines.length) docs.push(block(lines, budget)); lines = [] }
  const raw = input.replace(/^\uFEFF/, '').split(/\r\n?|\n/)
  let balance = 0, literal: number | undefined, lastFlowLine = 0
  for (let j = 0; j < raw.length; j++) {
    const n = j+1, indent = raw[j].search(/\S/)
    if (indent < 0) continue
    if (literal !== undefined && indent > literal) continue
    literal = undefined
    if (/^ *\t/.test(raw[j])) fail(n, 'Tabs in indentation')
    let s = raw[j].trim(), continuation = balance > 0
    for (let k = 0; k < s.length; k++) {
      const c = s[k]
      if (c === '#' && (!k || /\s/.test(s[k-1]))) { s = s.slice(0,k).trimEnd(); break }
      if ((c === '"' || c === "'") && (!k || /[\s,:\[{]/.test(s[k-1]))) k = quoted(s,k,n)-1
      else if (c === '[' || c === '{') balance++
      else if (c === ']' || c === '}') balance--
      if (balance < 0) fail(n, 'Unmatched bracket')
    }
    if (!s) continue
    if (!indent && (s === '---' || s === '...')) { if (balance) fail(n,'Unclosed collection'); finish(); continue }
    if (continuation) {
      lines[lines.length-1].text += '\n'.repeat(n-lastFlowLine)+s
      lastFlowLine = n
      continue
    }
    const header = /[|>][+-]?\d?$/.exec(s)
    if (header && /:\s+(?:&[^\s,\[\]{}]+\s+)?$/.test(s.slice(0, header.index))) {
      literal = indent
      let end = j+1
      while (end < raw.length && (!raw[end].trim() || raw[end].search(/\S/) > indent)) end++
      s = s.slice(0, header.index)+JSON.stringify(raw.slice(j+1,end).map(x => x.trim()).join('\n'))
    }
    lines.push({n,indent,text:s})
    lastFlowLine = n
  }
  if (balance) fail(raw.length, 'Unclosed collection')
  finish()
  return docs
}
export type Grant = { apiGroups?: string[]; resources?: string[]; verbs: string[]; resourceNames?: string[]; nonResourceURLs?: string[] }
export type Resource = { kind: 'Role'|'ClusterRole'|'RoleBinding'|'ClusterRoleBinding'|'ServiceAccount'; metadata: {name:string; namespace?:string}; rules?: Grant[]; subjects?: {kind:string;name:string;namespace?:string}[]; roleRef?: {name:string;kind:string}; automountServiceAccountToken?: boolean }
const string = (s: unknown): s is string => typeof s === 'string' && s.length <= 1024 && !!s.trim() && !/[\r\n\0]/.test(s)
export function parse(input: string): Resource[] {
  if (typeof input !== 'string' || input.length > 524288 || input.length > 174762 && new TextEncoder().encode(input).length > 524288) throw new Error('Expected YAML up to 512 KiB')
  const resources: Resource[] = []
  function add(doc: unknown) {
    if (!mapping(doc) || !string(doc.kind)) fail(mapping(doc) ? lineOf(doc) : 1,'Expected Kubernetes object with kind')
    const n = lineOf(doc)
    if (doc.kind === 'List' || /^(Cluster)?Role(Binding)?List$|^ServiceAccountList$/.test(doc.kind)) {
      if (!Array.isArray(doc.items)) fail(n,'Expected items array')
      doc.items.forEach(add); return
    }
    if (!['ClusterRole','Role','ClusterRoleBinding','RoleBinding','ServiceAccount'].includes(doc.kind)) return
    if (!mapping(doc.metadata) || !string(doc.metadata.name) || doc.metadata.namespace != null && !string(doc.metadata.namespace)) fail(n,'Expected metadata.name and optional namespace')
    if (doc.kind.endsWith('Binding')) {
      const ref = doc.roleRef
      if (!mapping(ref) || !string(ref.name) || !(ref.kind === 'ClusterRole' || ref.kind === 'Role') || doc.kind === 'ClusterRoleBinding' && ref.kind !== 'ClusterRole') fail(n,'Invalid roleRef')
      if (doc.subjects != null && (!Array.isArray(doc.subjects) || doc.subjects.some((s:unknown) => !mapping(s) || !string(s.name) || !string(s.kind) || !['ServiceAccount','Group','User'].includes(s.kind) || s.namespace != null && !string(s.namespace)))) fail(n,'Invalid subjects')
    } else if (doc.kind.endsWith('Role')) {
      const grants = doc.rules ?? []
      if (!Array.isArray(grants)) fail(n,'Expected rules array')
      for (const grant of grants) {
        const array = (a:unknown, empty = false) => Array.isArray(a) && a.length && a.every((s:unknown) => string(s) || empty && s === '')
        if (!mapping(grant) || !array(grant.verbs) || (!array(grant.resources) && !array(grant.nonResourceURLs)) || grant.resources != null && !array(grant.resources) || grant.apiGroups != null && !array(grant.apiGroups,true) || grant.resourceNames != null && !(Array.isArray(grant.resourceNames) && grant.resourceNames.every(string))) fail(n,'Invalid PolicyRule; expected arrays of strings')
      }
    } else if (doc.automountServiceAccountToken != null && typeof doc.automountServiceAccountToken !== 'boolean') fail(n,'Expected boolean automountServiceAccountToken')
    // The supported Kubernetes fields were checked above; metadata extensions remain opaque.
    resources.push(doc as Resource)
  }
  documents(input).forEach(add)
  if (!resources.length) throw new Error('No supported Kubernetes RBAC or ServiceAccount objects found')
  return resources
}
