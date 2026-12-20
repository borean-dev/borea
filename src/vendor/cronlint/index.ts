import { parseCron } from './cron.ts'
import { calendar, type Schedule } from './sources.ts'
import { Zone, type Run } from './time.ts'
import { rules, type Code } from './rules.ts'
export * from './sources.ts'
export * from './rules.ts'

export interface Finding { code: Code; severity: 'error' | 'warning'; message: string; job: number }
export interface Job extends Schedule { name: string; timezone: string; explanation: string; runs: Run[]; timeline: number[] }
export interface Report { start: string; jobs: Job[]; findings: Finding[]; collisions: { minute: number; jobs: number[] }[] }
export function analyze(schedules: Schedule[], from: string | number, tz?: string, count = 10): Report {
  const ms = new Date(from).getTime()
  if (!Number.isFinite(ms) || ms < 0 || ms > Date.UTC(9000, 0)) throw new Error('Use a valid start date between 1970 and 9000.')
  if (!Number.isInteger(count) || count < 1 || count > 100) throw new Error('Run count must be 1–100.')
  const start = Math.floor(ms / 60000) + 1
  const findings: Finding[] = [], zones = new Map<string, Zone>()
  const minutes = new Map<number, number[]>()
  const jobs = schedules.map((s, job): Job => {
    const result: Job = { ...s, name: s.name || `Job ${job + 1}`, timezone: s.timezone || tz || 'UTC', explanation: '', runs: [], timeline: [] }
    function warn(code: Code, message = rules[code][1]) {
      findings.push({ code, severity: code === 'CL001' ? 'error' : 'warning', message, job })
    }
    try {
      const timer = s.cron.startsWith('OnCalendar=') ? calendar(s.cron.slice(11)) : null
      if (timer?.timezone) result.timezone = timer.timezone
      const cron = parseCron(timer?.cron ?? s.cron)
      if (s.duration !== undefined && (!Number.isFinite(s.duration) || s.duration < 0)) throw new Error('Duration must be a nonnegative number of minutes.')
      let zone = zones.get(result.timezone)
      if (!zone) {
        zone = new Zone(result.timezone)
        zones.set(result.timezone, zone)
      }
      const sim = zone.simulate(cron, start, count)
      if (!sim.runs.length) throw new Error('No matching calendar date.')
      result.runs = sim.runs
      result.timeline = sim.timeline
      result.explanation = `${cron.explanation} · ${result.timezone}`
      if (sim.skipped) warn('CL002', `${sim.skipped} does not exist in ${result.timezone}.`)
      if (sim.repeated) warn('CL003', `${sim.repeated} occurs twice in ${result.timezone}.`)
      if (cron.or) warn('CL004')
      if (cron.short.length) warn('CL005', `Day ${cron.short.join(', ')} is absent in some selected months.`)
      if (cron.times.some(t => t % 60 === 0)) warn('CL006')
      if (s.kind === 'github' && sim.interval < 5) warn('CL007')
      if ((s.duration ?? 0) > sim.interval) {
        warn('CL008', `${s.duration} min duration exceeds the ${sim.interval} min minimum interval.`)
        if (s.kind === 'kubernetes' && (s.concurrencyPolicy ?? 'Allow') === 'Allow') warn('CL009')
      }
      if (s.kind === 'kubernetes' && s.startingDeadlineSeconds == null) warn('CL010')
      if (!s.timezone && !timer?.timezone && !tz) warn('CL011')
      for (const t of sim.timeline) {
        const participants = minutes.get(t)
        if (participants) participants.push(job)
        else minutes.set(t, [job])
      }
    } catch (err) {
      result.explanation = err instanceof Error ? err.message : 'Invalid schedule.'
      warn('CL001', result.explanation)
    }
    return result
  })
  const collisions = [...minutes].filter(([, list]) => list.length > 1).sort(([a], [b]) => a - b).map(([minute, jobs]) => ({ minute, jobs }))
  if (collisions.length) {
    const first = collisions[0]
    findings.push({ code: 'CL012', severity: 'warning', job: first.jobs[0], message: `${collisions.length} shared start minute(s). First: ${new Date((start + first.minute) * 60000).toISOString().slice(0, 16)}Z · ${first.jobs.map(i => jobs[i].name).join(', ')}.` })
  }
  return { start: new Date(start * 60000).toISOString(), jobs, findings, collisions }
}
