export type Kind = 'cron' | 'github' | 'kubernetes' | 'systemd'
export interface Schedule {
  cron: string; name?: string; timezone?: string; duration?: number; kind?: Kind
  concurrencyPolicy?: string; startingDeadlineSeconds?: number; file?: string; line?: number
}

// OnCalendar's minute-aligned, recurring subset. Reject constructs that would change semantics in cron.
export function calendar(value: string): Pick<Schedule, 'cron' | 'timezone'> {
  const parts = value.trim().split(/\s+/)
  const timezone = /^(?:UTC|GMT|[A-Za-z_+-]+\/.*)$/.test(parts.at(-1)!) ? parts.pop() : undefined
  const text = parts.join(' ')
  if (/^(hourly|daily|monthly|weekly)$/.test(text)) return { cron: text === 'weekly' ? '0 0 * * 1' : '@' + text, timezone }
  const fail = (): never => { throw new Error('Use a recurring, minute-aligned OnCalendar value (e.g. Mon..Fri *-*-* 02:00:00 UTC).') }
  const dow = /^[a-z]{3}/i.test(parts[0]) ? parts.shift()!.replaceAll('..', '-') : '*'
  const date = parts[0]?.includes('-') ? parts.shift()! : '*-*-*'
  const match = /^\*-([\d*,/.]+)-([\d*,/.]+)$/.exec(date)
  if (!match || parts.length > 1 || (dow !== '*' && match[2] !== '*')) fail()
  const time = /^([\d*,/.]+):([\d*,/.]+)(?::0{1,2})?$/.exec(parts[0] ?? '00:00')
  if (!time) fail()
  return { cron: `${time![2]} ${time![1]} ${match![2]} ${match![1]} ${dow}`.replaceAll('..', '-'), timezone }
}

function scalar(value: string) {
  return value.trim().replace(/^(?:'([^']*)'|"([^"]*)")$/, (_, a, b) => a ?? b)
}
function prop(text: string, name: string) {
  const match = new RegExp(`(?:^|[\\s{,])['"]?${name}['"]?\\s*:\\s*("[^"]*"|'[^']*'|[^\\n#,}]+)`, 'm').exec(text)
  return match ? scalar(match[1]) : undefined
}

export function extractSchedules(text: string, file = 'input', duration?: number): Schedule[] {
  const result: Schedule[] = []
  let offset = 0
  for (const doc of text.replaceAll('\r', '').split(/^---[^\n]*$/m)) {
    const lines = doc.split('\n')
    const base = file.split('/').pop()!
    const clean = lines.map(line => line.replace(/(^|\s)#.*$/, '$1')).join('\n')
    const k8s = prop(clean, 'kind') === 'CronJob'
    const timer = /^(?:\s*\[Timer\]|\s*OnCalendar\s*=)/m.test(clean)
    const yaml = /\.ya?ml$/i.test(file) || /^\s*['"]?(?:on|jobs|apiVersion|schedule)['"]?\s*:/m.test(clean)
    let cronZone: string | undefined
    const name = k8s ? prop(clean, 'name') : undefined
    const deadline = k8s ? prop(clean, 'startingDeadlineSeconds') : undefined
    let scheduleIndent = -1
    for (const [i, raw] of lines.entries()) {
      const line = raw.replace(/(^|\s)#.*$/, '$1').trimEnd()
      if (!line.trim() || line.trimStart().startsWith(';')) continue
      const meta = { file, line: offset + i + 1, duration: Number(/#\s*duration(?:Minutes)?\s*[:=]\s*(\d+(?:\.\d+)?)/i.exec(raw)?.[1] ?? duration ?? 0), name: name ?? `${base}:${offset + i + 1}` }
      if (timer) {
        const value = /^\s*OnCalendar\s*=\s*(.+)/.exec(line)?.[1]
        if (value) result.push({ ...meta, kind: 'systemd', cron: 'OnCalendar=' + value })
      } else if (k8s) {
        const cron = prop(line, 'schedule')
        if (cron !== undefined) result.push({ ...meta, cron, kind: 'kubernetes', timezone: prop(clean, 'timeZone'),
          concurrencyPolicy: prop(clean, 'concurrencyPolicy'), startingDeadlineSeconds: deadline === undefined ? undefined : Number(deadline) })
      } else {
        const indent = line.search(/\S/)
        if (/['"]?schedule['"]?\s*:/.test(line)) scheduleIndent = indent
        else if (indent <= scheduleIndent && !line.trimStart().startsWith('-')) scheduleIndent = -1
        const github = /^\s*(?:-\s*)?['"]?cron['"]?\s*:/.test(line) || scheduleIndent >= 0
        if (github) {
          for (const entry of line.split(/(?<=})\s*,/)) {
            const cron = prop(entry, 'cron')
            if (cron !== undefined) result.push({ ...meta, kind: 'github', cron, timezone: prop(entry, 'timezone') ?? prop(lines[i + 1] ?? '', 'timezone') })
          }
        } else if (/^\s*CRON_TZ\s*=/.test(line)) {
          cronZone = scalar(line.slice(line.indexOf('=') + 1))
        } else if (!yaml && !/^\s*[-\w]+\s*=/.test(line)) {
          const parts = line.trim().split(/\s+/)
          const n = parts[0].startsWith('@') ? 1 : 5
          result.push({ ...meta, cron: parts.slice(0, n).join(' '), name: parts.slice(n).join(' ') || meta.name, kind: 'cron', timezone: cronZone })
        }
      }
    }
    offset += lines.length - 1
  }
  return result
}
