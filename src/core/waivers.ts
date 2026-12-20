import type { EngineName, Finding } from './types.ts'

interface Waiver {
  rules: string[]
  reason: string
  expires?: string
}

// Accept only comment syntax, not a bare directive. String quotes are tracked so
// `"# borea-ignore: ..."` in a config value never authorizes a waiver.
function comment(line: string): string | undefined {
  let quote = ''
  for (let i = 0; i < line.length; i++) {
    const char = line[i]
    if (quote) {
      if (char === '\\' && quote !== "'") i++
      else if (char === quote) quote = ''
      continue
    }
    if (char === '"' || char === "'" || char === '`') {
      quote = char
      continue
    }
    // Bound comment starts to avoid treating URL slashes or command flags as comments.
    if (i && !/[\s;})\]>]/.test(line[i - 1])) continue
    const start = /^(#|\/\/|--)(?=\s*borea-ignore:)/i.exec(line.slice(i))
    if (start) return line.slice(i + start[1].length)
    if (line.startsWith('/*', i) || line.startsWith('<!--', i)) {
      const open = line.startsWith('/*', i) ? '/*' : '<!--'
      const close = open === '/*' ? '*/' : '-->'
      const end = line.indexOf(close, i + open.length)
      if (end >= 0) {
        const body = line.slice(i + open.length, end)
        if (/^\s*borea-ignore:/i.test(body)) return body
      }
    }
  }
}

function parse(line: string): Waiver | undefined {
  const value = comment(line)
  if (!value) return
  const match = /^\s*borea-ignore:\s*([\w/-]+(?:\s*,\s*[\w/-]+)*)\s+--\s+(.+?)\s*$/i.exec(value)
  if (!match) return
  const reasonText = match[2]
  const expiry = /(?:\s*\[expires=(\d{4}-\d{2}-\d{2})\]|\s+expires=(\d{4}-\d{2}-\d{2}))$/i.exec(reasonText)
  if (!expiry && /(?:\[|\s)expires=/i.test(reasonText)) return
  const expires = expiry?.[1] ?? expiry?.[2]
  if (expires) {
    const date = new Date(`${expires}T00:00:00.000Z`)
    if (Number.isNaN(date.valueOf()) || date.toISOString().slice(0, 10) !== expires) return
  }
  const reason = (expiry ? reasonText.slice(0, expiry.index) : reasonText).trim()
  if (reason) return { rules: match[1].toUpperCase().split(/\s*,\s*/), reason, expires }
}

export function findWaiver(lines: readonly string[], engine: EngineName, id: string, line: number, now: Date):
  { suppression: NonNullable<Finding['suppressed']>; line: number } | undefined {
  const rule = id.toUpperCase(), qualified = `${engine.toUpperCase()}/${rule}`
  for (let n = line; n >= Math.max(line - 1, 1); n--) {
    const text = lines[n - 1]
    if (!text || !/borea-ignore:/i.test(text)) continue
    const waiver = parse(text)
    if (waiver && (waiver.rules.includes(rule) || waiver.rules.includes(qualified))) {
      const { reason, expires } = waiver
      return { suppression: { reason, ...(expires && { expires, ...(expires < now.toISOString().slice(0, 10) && { expired: true }) }) }, line: n }
    }
  }
}
