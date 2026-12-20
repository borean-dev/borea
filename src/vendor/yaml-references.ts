type Fail = (line: number, reason: string) => never
export type ChargeYamlExpansion = (characters: number, depth: number) => void

const documentsWithAliases = new WeakSet<object>()
export const hasYamlAliases = (document: object) => documentsWithAliases.has(document)
const referenceDelimiter = /[\s,[\]{}]/

// Whitespace and flow punctuation cannot occur in a YAML anchor name.
export function yamlReferenceEnd(source: string, start: number, line: number, fail: Fail) {
  let end = start + 1
  while (end < source.length && !referenceDelimiter.test(source[end])) end++
  if (end === start + 1) fail(line, 'missing YAML anchor or alias name')
  return end
}

export function yamlAnchor(source: string, line: number, fail: Fail) {
  if (source[0] !== '&') return
  const end = yamlReferenceEnd(source, 0, line, fail)
  if (end < source.length && !/\s/.test(source[end])) fail(line, 'expected whitespace after YAML anchor')
  const rest = source.slice(end).trimStart()
  if (/^[&*]/.test(rest)) fail(line, 'invalid YAML anchor value')
  return { name: source.slice(1, end), rest }
}

export class YamlExpansionBudget {
  nodes = 0
  characters = 0
}

export class YamlReferences<T> {
  private definitions?: Map<string, { value: T } | undefined>
  private expanded = false

  constructor(
    private fail: Fail,
    private copy: (node: T, line: number, charge: ChargeYamlExpansion, depth: number) => T,
    private budget = new YamlExpansionBudget(),
  ) {}

  anchor(name: string, line: number, read: () => T): T {
    const definitions = this.definitions ??= new Map()
    if (definitions.has(name)) this.fail(line, 'duplicate YAML anchor')
    definitions.set(name, undefined)
    const value = read()
    definitions.set(name, { value })
    return value
  }

  aliasToken(token: string, line: number): T {
    const end = yamlReferenceEnd(token, 0, line, this.fail)
    if (end !== token.length) this.fail(line, 'unexpected content after YAML alias')
    return this.alias(token.slice(1), line)
  }

  alias(name: string, line: number): T {
    const definition = this.definitions?.get(name)
    if (!definition) this.fail(line, this.definitions?.has(name) ? 'cyclic YAML alias' : 'unknown YAML alias')
    // Count work before allocating each copy. Limit scalar size as well as shape:
    // a single long shell block may be referenced thousands of times.
    this.expanded = true
    const budget = this.budget
    return this.copy(definition.value, line, (characters, depth) => {
      budget.characters += characters
      if (++budget.nodes > 50_000 || budget.characters > 2_097_152 || depth > 80)
        this.fail(line, 'YAML alias expansion limit exceeded')
    }, 0)
  }

  mark(document: object) {
    if (this.expanded) documentsWithAliases.add(document)
  }
}
