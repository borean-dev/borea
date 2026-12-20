const aliases: Record<string, string> = {
  '@hourly': '0 * * * *', '@daily': '0 0 * * *', '@weekly': '0 0 * * 0', '@monthly': '0 0 1 * *',
}
const months = 'Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec'.split(' ')
const weekdays = 'Sun Mon Tue Wed Thu Fri Sat'.split(' ')

function field(text: string, label: string, min: number, max: number, names?: string[]) {
  const values = new Set<number>()
  const fail = (): never => { throw new Error(`Invalid ${label} “${text}” (expected ${min}–${max}).`) }
  function value(token: string) {
    const n = /^\d+$/.test(token) ? Number(token) : (names?.indexOf(token.slice(0, 1).toUpperCase() + token.slice(1).toLowerCase()) ?? -1) + min
    return n >= min && n <= max ? n : fail()
  }
  for (const part of text.split(',')) {
    const [span, every, ...rest] = part.split('/')
    if (rest.length || (every !== undefined && (!/^\d+$/.test(every) || +every < 1 || !Number.isSafeInteger(+every)))) fail()
    const [a, b, ...extra] = span.split('-')
    if (extra.length || (a === '*' && b !== undefined)) fail()
    const start = a === '*' ? min : value(a)
    const end = b !== undefined ? value(b) : a === '*' || every !== undefined ? max : start
    if (start > end) fail()
    for (let i = start; i <= end; i += Number(every ?? 1)) values.add(i === 7 && names === weekdays ? 0 : i)
  }
  return [...values].sort((a, b) => a - b)
}

export const pad = (n: number) => String(n).padStart(2, '0')
export const clock = (minute: number) => `${pad(Math.floor(minute / 60))}:${pad(minute % 60)}`
export interface Cron {
  times: number[]
  matches(date: Date): boolean
  or: boolean
  short: number[]
  explanation: string
}
export function parseCron(expression: string): Cron {
  const expr = expression.trim()
  const fields = (Object.hasOwn(aliases, expr) ? aliases[expr] : expr).split(/\s+/)
  if (fields.length !== 5) throw new Error('Expected five fields: minute hour day-of-month month day-of-week.')
  const [m, h, d, mo, w] = fields
  const minutes = field(m, 'minute', 0, 59)
  const hours = field(h, 'hour', 0, 23)
  const days = field(d, 'day of month', 1, 31)
  const month = field(mo, 'month', 1, 12, months)
  const week = field(w, 'day of week', 0, 7, weekdays)
  const or = !d.startsWith('*') && !w.startsWith('*')
  const times = hours.flatMap(hour => minutes.map(minute => hour * 60 + minute))
  function matches(date: Date) {
    if (!month.includes(date.getUTCMonth() + 1)) return false
    const dom = days.includes(date.getUTCDate()), dow = week.includes(date.getUTCDay())
    return or ? dom || dow : dom && dow
  }
  if (!or && !month.some(n => days[0] <= new Date(Date.UTC(2000, n, 0)).getUTCDate())) throw new Error('No calendar date can match this schedule.')
  const at = times.length <= 5 ? `At ${times.map(clock).join(', ')}` :
    (m === '*' ? 'Every minute' : /^\*\/\d+$/.test(m) ? `Every ${m.slice(2)} minutes` : `At minute ${m}`) +
    (h === '*' ? ' of every hour' : ` during hours ${h}`)
  const dates = [d === '*' ? '' : `day ${d} of the month`, w === '*' ? '' : week.map(n => weekdays[n]).join(', ')].filter(Boolean)
  const explanation = at + (dates.length ? ' on ' + dates.join(or ? ' OR ' : ' and ') : ' every day') +
    (mo === '*' ? '' : ' in ' + month.map(n => months[n - 1]).join(', '))
  const short = d === '*' ? [] : days.filter(day => day >= 29 && month.some(n => day > new Date(Date.UTC(2001, n, 0)).getUTCDate()))
  return { times, matches, or, short, explanation }
}
