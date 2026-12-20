import { clock, type Cron } from './cron.ts'

// All arithmetic uses integral minutes. Split UTC at offset changes, then intersect
// each monotone wall-clock segment with the sorted local minutes of the cron.
const day = 1440
const iso = (t: number) => new Date(t * 60000).toISOString()
const local = (t: number) => iso(t).slice(0, 16).replace('T', ' ')
export type Run = { utc: string; local: string; offset: string }
function lowerBound(a: number[], needle: number) {
  let lo = 0, hi = a.length
  while (lo < hi) {
    const mid = (lo + hi) >>> 1
    if (a[mid] < needle) lo = mid + 1
    else hi = mid
  }
  return lo
}

export class Zone {
  private formatter?: Intl.DateTimeFormat
  private offsets = new Map<number, number>()
  constructor(name: string) {
    if (name !== 'UTC') {
      if (!/^[A-Za-z][\w+./-]*$/.test(name)) throw new Error('Invalid IANA timezone.')
      this.formatter = new Intl.DateTimeFormat('sv-SE', { timeZone: name, year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', hourCycle: 'h23' })
    }
  }
  private offset(t: number) {
    if (!this.formatter) return 0
    let n = this.offsets.get(t)
    if (n === undefined) {
      n = Date.parse(this.formatter.format(t * 60000).replace(' ', 'T') + 'Z') / 60000 - t
      this.offsets.set(t, n)
    }
    return n
  }
  simulate(cron: Cron, start: number, count: number) {
    const runs: Run[] = [], timeline: number[] = []
    const { times, matches } = cron
    let skipped = '', repeated = '', previous = -Infinity, interval = Infinity, daily = Infinity
    for (let i = 1; i < times.length; i++) daily = Math.min(daily, times[i] - times[i - 1])
    const date = new Date(0)
    function segment(begin: number, end: number, offset: number) {
      for (let midnight = Math.floor((begin + offset) / day) * day; midnight < end + offset; midnight += day) {
        date.setTime(midnight * 60000)
        if (!matches(date)) continue
        const base = midnight - offset
        const first = lowerBound(times, begin - base), stop = lowerBound(times, end - base)
        if (first === stop) continue
        interval = Math.min(interval, base + times[first] - previous)
        if (first === 0 && stop === times.length) interval = Math.min(interval, daily)
        else for (let i = first + 1; i < stop; i++) interval = Math.min(interval, times[i] - times[i - 1])
        previous = base + times[stop - 1]
        for (let i = first; i < stop; i++) {
          const t = base + times[i]
          if (t < start + day) timeline.push(t - start)
          else if (runs.length >= count) break
          if (runs.length < count) runs.push({ utc: iso(t), local: local(t + offset), offset: (offset < 0 ? '-' : '+') + clock(Math.abs(offset)) })
        }
      }
    }
    // A Gregorian 100-year exception can put eight years between leap days.
    const horizon = start + 370 * day, limit = start + (count * 4 + 5) * 366 * day
    let begin = start, offset = this.offset(start)
    while (begin < horizon || (runs.length < count && begin < limit)) {
      const end = begin + day, next = this.offset(end)
      if (next === offset) segment(begin, end, offset)
      else {
        let low = begin, change = end
        while (change - low > 1) {
          const mid = Math.floor((low + change) / 2)
          if (this.offset(mid) === offset) low = mid
          else change = mid
        }
        segment(begin, change, offset)
        segment(change, end, next)
        if (change < horizon) {
          for (let t = change + Math.min(offset, next); t < change + Math.max(offset, next); t++) {
            date.setTime(t * 60000)
            if (matches(date) && times.includes(date.getUTCHours() * 60 + date.getUTCMinutes())) {
              if (next > offset) skipped ||= local(t)
              else if (t - offset >= start) repeated ||= local(t)
              else continue
              break
            }
          }
        }
        offset = next
      }
      begin = end
    }
    return { runs, timeline, interval, skipped, repeated }
  }
}
