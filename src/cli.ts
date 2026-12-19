#!/usr/bin/env node
import { parseArgs } from 'node:util'
import { scan } from './scanner.ts'
import { fails, parseOnly, tools } from './rules.ts'
import { format } from './formatters.ts'

const usage = `borea scan [path] [options]
  --format text|json|sarif|markdown|pr-comment
  --fail-on critical|high|medium|low|none  (default: high)
  --only ${tools.join(',')}
  --quiet  Suppress the report, keep the exit status.`

try {
  const { positionals, values } = parseArgs({ allowPositionals: true, options: {
    format: { type: 'string' }, 'fail-on': { type: 'string' }, only: { type: 'string' },
    quiet: { type: 'boolean' }, help: { type: 'boolean', short: 'h' },
  } })
  if (values.help) console.log(usage)
  else {
    if (positionals[0] !== 'scan' || positionals.length > 2) throw Error(usage)
    const results = scan(positionals[1], values.only === undefined ? undefined : parseOnly(values.only))
    const output = format(results, values.format)
    if (fails(results, values['fail-on'] ?? 'high')) process.exitCode = 2
    if (!values.quiet) console.log(output)
  }
} catch (error) {
  console.error('borea:', error instanceof Error ? error.message : 'Scan failed.')
  process.exitCode = 1
}
