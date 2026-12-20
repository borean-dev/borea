export class PolicyError extends Error {}
export type Statement = {
  Sid?: string
  Effect: 'Allow' | 'Deny'
  Action?: string | string[]
  NotAction?: string | string[]
  Resource?: string | string[]
  NotResource?: string | string[]
  Principal?: string | Record<string, string | string[]>
  NotPrincipal?: Statement['Principal']
  Condition?: Record<string, Record<string, unknown>>
}
export type Policy = { Version?: string; Id?: string; Statement: Statement[] }
export const record = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === 'object' && !Array.isArray(v)
export const list = <T>(v: T | T[] | undefined): T[] => v === undefined ? [] : Array.isArray(v) ? v : [v]
const text = (v: unknown) => typeof v === 'string' && !!v.trim()
const strings = (v: unknown) => list(v).length > 0 && list(v).every(text)
function requireValid(ok: unknown, message: string): asserts ok {
  if (!ok) throw new PolicyError(message)
}

// JSON.parse accepts duplicate keys. Reject them and retain the statement source lines for CI.
function locations(json: string) {
  const stack: Set<string>[] = []
  let line = 1, statements = false
  const lines: number[] = []
  for (const match of json.matchAll(/"(?:[^"\\]|\\.)*"\s*:|"(?:[^"\\]|\\.)*"|[{}\[\]\n]/g)) {
    const token = match[0]
    if (token.endsWith(':')) {
      const key = JSON.parse(token.slice(0, -1))
      const keys = stack.at(-1)!
      requireValid(!keys.has(key), 'Duplicate JSON property')
      keys.add(key)
      if (stack.length === 1) statements = key === 'Statement'
    } else if (token === '{' || token === '[') {
      if (statements && token === '{' && (stack.length === 1 || (stack.length === 2 && !stack[1].size))) lines.push(line)
      stack.push(new Set())
    } else if (token === '}' || token === ']') stack.pop()
    line += token.split('\n').length - 1
  }
  return lines
}

export function parsePolicy(input: unknown): { policy: Policy; lines: number[] } {
  let raw = input, lines: number[] = []
  if (typeof input === 'string') {
    requireValid(input.length <= 262144, 'Policy is too large')
    try { raw = JSON.parse(input) } catch { throw new PolicyError('Expected a valid JSON policy') }
    lines = locations(input)
  }
  requireValid(record(raw), 'Expected a policy object')
  requireValid(Object.keys(raw).every(k => ['Statement', 'Version', 'Id'].includes(k)), 'Unknown policy property')
  requireValid(raw.Version === undefined || raw.Version === '2012-10-17' || raw.Version === '2008-10-17', 'Unsupported policy version')
  requireValid(raw.Id === undefined || text(raw.Id), 'Invalid Id')
  const statements = list(raw.Statement)
  requireValid(statements.length && statements.length <= 1024, 'Expected 1–1024 statements')
  for (const [i, s] of statements.entries()) {
    const msg = `Invalid Statement[${i}]`
    requireValid(record(s) && (s.Effect === 'Allow' || s.Effect === 'Deny'), `${msg} Effect`)
    requireValid(Object.keys(s).every(k => ['Sid','Effect','Action','NotAction','Resource','NotResource','Principal','NotPrincipal','Condition'].includes(k)), `${msg} property`)
    requireValid(s.Sid === undefined || typeof s.Sid === 'string', `${msg} Sid`)
    requireValid(('Action' in s) !== ('NotAction' in s), `${msg} Action/NotAction`)
    const actions = list('Action' in s ? s.Action : s.NotAction)
    requireValid(actions.length && actions.every(a => typeof a === 'string' && a.length <= 256 && /^(?:\*|(?:[\w-]+|\*):[\w*?]+)$/.test(a)), `${msg} action`)
    requireValid(!('Resource' in s && 'NotResource' in s) && !('Principal' in s && 'NotPrincipal' in s), `${msg} exclusions`)
    requireValid(['Resource','NotResource','Principal','NotPrincipal'].some(k => k in s), `${msg}: expected resource or principal`)
    for (const k of ['Resource','NotResource']) if (k in s) requireValid(strings(s[k]), `${msg} ${k}`)
    for (const k of ['Principal','NotPrincipal']) if (k in s) {
      const p = s[k]
      requireValid(text(p) || (record(p) && Object.keys(p).length && Object.values(p).every(strings)), `${msg} ${k}`)
    }
    if ('Condition' in s) requireValid(record(s.Condition) && Object.values(s.Condition).every(fields => record(fields) && Object.keys(fields).length && Object.values(fields).every(v => list(v).length && list(v).every(x => text(x) || typeof x === 'boolean' || typeof x === 'number'))), `${msg} Condition`)
  }
  // All statement fields and their mutually exclusive alternatives are checked above.
  return { policy: { ...raw, Statement: statements as Statement[] }, lines }
}
