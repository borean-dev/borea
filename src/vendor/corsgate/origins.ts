// Match the common origin-regex subset without executing a supplied program or
// backtracking over user-controlled repetitions. Each state is a string offset.
type Step = (s: string, positions: Set<number>) => Set<number>
function compile(pattern: string, insensitive: boolean): (s: string) => boolean {
  if (!pattern || pattern.length > 256) throw Error('Origin expression must contain 1–256 characters')
  let i = 0, budget = 250000
  const invalid = () => { throw Error('Invalid or unsupported origin expression. Use literals, groups, classes, anchors, |, *, + or ?.') }
  function group(depth: number): Step {
    if (depth > 8) invalid()
    const branches: Step[][] = [[]]
    while (i < pattern.length && pattern[i] !== ')') {
      const start = i, c = pattern[i++]
      if (c === '|') { branches.push([]); continue }
      let atom: Step
      if (c === '(') {
        if (pattern.startsWith('?:', i)) i += 2
        atom = group(depth + 1)
        if (pattern[i++] !== ')') invalid()
      } else if (c === '^' || c === '$') {
        atom = (s, offsets) => {
          const n = c === '^' ? 0 : s.length
          return new Set(offsets.has(n) ? [n] : [])
        }
      } else {
        if ('*+?{}'.includes(c)) invalid()
        if (c === '[') {
          while (i < pattern.length && pattern[i] !== ']') i += pattern[i] === '\\' ? 2 : 1
          if (pattern[i++] !== ']') invalid()
        } else if (c === '\\') {
          if (!pattern[i] || /[0-9bBkuxpP]/.test(pattern[i++])) invalid()
        }
        const char = new RegExp(pattern.slice(start, i), insensitive ? 'i' : '')
        atom = (s, offsets) => {
          const next = new Set<number>()
          for (const n of offsets) if (n < s.length && char.test(s[n])) next.add(n + 1)
          return next
        }
      }
      const repeat = pattern[i]
      if (!repeat || !'*+?'.includes(repeat)) branches.at(-1)!.push(atom)
      else {
        if (c === '^' || c === '$') invalid()
        i++
        branches.at(-1)!.push((s, offsets) => {
          const seen = repeat === '+' ? atom(s, offsets) : new Set(offsets)
          let pending = seen
          while (pending.size) {
            if (--budget < 0) throw Error('Origin expression is too complex')
            const next = atom(s, pending)
            for (const n of next) {
              if (seen.has(n)) next.delete(n)
              else seen.add(n)
            }
            if (repeat === '?') break
            pending = next
          }
          return seen
        })
      }
    }
    return (s, positions) => {
      const result = new Set<number>()
      for (const branch of branches) {
        let p = positions
        for (const step of branch) { if (!p.size) break; p = step(s, p) }
        for (const n of p) result.add(n)
      }
      return result
    }
  }
  const run = group(0)
  if (i !== pattern.length) invalid()
  return s => run(s, new Set(Array.from({ length: s.length + 1 }, (_, n) => n))).size > 0
}

export type Check = { kind: 'regex' | 'startsWith' | 'endsWith'; value: string; insensitive?: boolean }
export function expression(input: string): Check {
  const literal = input.match(/^\/(.*)\/([ig]*)$/)
  return { kind: 'regex', value: literal?.[1] ?? input, insensitive: literal?.[2].includes('i') }
}
export function testOrigins(check: Check, trustedOrigin?: string) {
  const { kind, value } = check
  const test = kind === 'regex' ? compile(value, !!check.insensitive) : (s: string) => s[kind](value)
  const plain = value.replace(/\\([./-])/g, '$1').replace(/\[.*?\][+*?]?/g, '').replace(/s\?:\/\//g, 's://')
  const host = plain.match(/[\w-]+(?:\.[\w-]+)+(?::\d+)?/)?.[0] ?? 'trusted.com'
  if ((trustedOrigin && trustedOrigin.length > 256) || host.length > 256) throw Error('Origin exceeds 256 characters')
  const trusted = new URL(trustedOrigin || `https://${host}`)
  if (!/^https?:$/.test(trusted.protocol) || trusted.username || trusted.password) throw Error('Expected an HTTP(S) origin')
  const base = trusted.origin
  const candidates = new Set([`${base}.evil.test`, `https://evil-${trusted.host}`, 'null', `http://${trusted.host}`, `https://sub.${trusted.host}`, 'https://evil.test', `${base}:8443`])
  for (const m of base.matchAll(/\./g)) candidates.add(base.slice(0, m.index) + 'x' + base.slice(m.index! + 1))
  const probes = [...candidates].filter(s => s !== base && (s === 'null' || URL.canParse(s) && new URL(s).origin === s)).map(origin => ({ origin, matches: test(origin) }))
  const bypass = probes.find(p => p.matches)?.origin
  return { trustedOrigin: base, trustedMatches: test(base), probes, bypass }
}
