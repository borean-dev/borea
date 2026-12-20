import type { Schedule } from './sources.ts'

export const demo: Schedule[] = [
  { name: 'Nightly backup', cron: '0 2 * * *', timezone: 'America/New_York', duration: 35 },
  { name: 'Queue worker', cron: '*/5 * * * *', timezone: 'UTC', duration: 8, kind: 'kubernetes', concurrencyPolicy: 'Allow' },
  { name: 'Month-end billing', cron: '0 0 31 * *', timezone: 'UTC', duration: 15 },
  { name: 'Warehouse sync', cron: '0 0 * * *', timezone: 'UTC', duration: 45, kind: 'github' },
  { name: 'Ledger export', cron: '0 1 * * *', timezone: 'America/New_York', duration: 20 },
  { name: 'Cache refresh', cron: '0 * * * *', timezone: 'UTC', duration: 4 },
]
export const rules = {
  CL001: ['Invalid cron expression', 'Use five bounded fields and a valid IANA time zone. Check that at least one date can match.', [{ cron: '60 24 * * *', timezone: 'UTC' }]],
  CL002: ['DST skipped run', 'Spring-forward removes local clock minutes. Use UTC or a local time outside the transition gap.', [demo[0]]],
  CL003: ['DST double execution', 'The same wall time maps to two instants at fall-back. Deduplicate by business date or pin the job to UTC.', [demo[4]]],
  CL004: ['Day-of-month and weekday trap', 'Restricted day fields use OR in standard cron. For the first Monday, schedule Mondays and guard on the date in the job.', [{ cron: '15 9 1 * MON', timezone: 'UTC' }]],
  CL005: ['Skipped short months', 'Some selected months lack the requested day. Run on the first and process the previous period instead.', [demo[2]]],
  CL006: ['Top-of-hour herd', 'Many unrelated workloads start at :00. Choose a quieter minute or introduce scheduler jitter.', [demo[3]]],
  CL007: ['GitHub Actions throttle risk', 'Scheduled workflows have a five-minute minimum interval. Slow the trigger or use a dedicated worker.', [{ cron: '*/2 * * * *', kind: 'github', timezone: 'UTC' }]],
  CL008: ['Overlapping runs', 'A new trigger can arrive before the previous job finishes. Increase the interval or enforce a lock.', [demo[1]]],
  CL009: ['Concurrent Kubernetes jobs', 'Allow is the CronJob default. Use Forbid to skip overlapping starts or Replace for disposable work.', [demo[1]]],
  CL010: ['Missing starting deadline', 'Set startingDeadlineSeconds to limit how late a missed CronJob may start after a controller outage.', [demo[1]]],
  CL011: ['Implicit time zone', 'Declare an IANA zone such as Etc/UTC. An implicit controller or host zone can change after deployment.', [{ cron: '15 6 * * *', kind: 'kubernetes', startingDeadlineSeconds: 600 }]],
  CL012: ['Simultaneous job starts', 'Multiple jobs fire in the same UTC minute over the next 24 hours. Stagger their start minutes to reduce contention.', [demo[3], demo[5]]],
} satisfies Record<string, [string, string, Schedule[]]>
export type Code = keyof typeof rules
export const codes = Object.keys(rules) as Code[]
export function rulePath(code: Code) {
  return `/rules/${code}-${rules[code][0]}`.toLowerCase().replace(/[^a-z0-9/]+/g, '-')
}
