import { diffProto } from '../../vendor/protodiff/diff.ts'
import { rules as protoRules } from '../../vendor/protodiff/rules.ts'
import { diff as diffOpenApi, rules as openApiRules, type Change } from '../../vendor/specdiff/index.ts'
import type { Adapter, RawFinding } from '../types.ts'
import { rulesFor } from './shared.ts'

// Neither compatibility engine can judge a contract in isolation.
export const contractAdapters = {
  SpecDiff: {
    rules: rulesFor('SpecDiff', Object.entries(openApiRules).map(([id, [severity, title, fix]]) => ({ id, severity, title, summary: title, fix }))),
    scan: () => [],
  },
  ProtoDiff: {
    rules: rulesFor('ProtoDiff', Object.entries(protoRules).map(([id, [title, fix]]) => ({
      id, severity: id === 'PD012' ? 'risky' : 'breaking', title, summary: title, fix,
    }))),
    scan: () => [],
  },
} satisfies Record<'SpecDiff' | 'ProtoDiff', Adapter>

function operationPath(operation: string): string | undefined {
  return operation.includes(' ') ? operation.slice(operation.indexOf(' ') + 1).replace(/^webhook /, '') : undefined
}

function openApiLines(source: string, changes: readonly Change[]): Map<string, number> {
  const wanted = new Map<string, string>()
  const paths = new Set<string>()
  for (const { operation } of changes) {
    const path = operationPath(operation)
    if (path === undefined || paths.has(path)) continue
    paths.add(path)
    wanted.set(path, path)
    wanted.set(JSON.stringify(path), path)
    wanted.set(`'${path.replaceAll("'", "''")}'`, path)
  }
  const locations = new Map<string, number>()
  if (!wanted.size) return locations
  let line = 0
  for (const row of source.split(/\r?\n/)) {
    line++
    if (row.trimStart().startsWith('#')) continue
    // OpenAPI JSON keys can also share a line. YAML plain keys only begin an entry.
    for (const match of row.matchAll(/"(?:[^"\\]|\\.)*"|'(?:[^']|'')*'|^\s*[^\s"'][^:\n]*?(?=:[ \t]|:$)/g)) {
      const token = match[0].trim()
      const path = wanted.get(token)
      if (path === undefined || !/^\s*:/.test(row.slice(match.index! + match[0].length))) continue
      if (!locations.has(path)) locations.set(path, line)
    }
    if (locations.size === paths.size) break
  }
  return locations
}

type Comparison = { engine: 'SpecDiff' | 'ProtoDiff'; findings: readonly RawFinding[]; changes: readonly unknown[] }

export function compareContracts(oldPath: string, oldContent: string, newPath: string, newContent: string): Comparison {
  const oldProto = /\.proto$/i.test(oldPath), newProto = /\.proto$/i.test(newPath)
  if (oldProto !== newProto) throw new Error('Compare two OpenAPI documents or two .proto files.')
  if (newProto) {
    try {
      const { findings: changes } = diffProto(oldContent, newContent)
      const findings = changes.filter(change => change.severity !== 'compatible').map(change => ({
        ruleId: change.rule,
        line: change.line,
        severity: change.severity,
        message: `${change.path}: ${change.message}`,
        evidence: change.path,
        fix: change.fix,
      }))
      return { engine: 'ProtoDiff', findings, changes }
    } catch (error) {
      throw contractError('Protobuf', error)
    }
  }
  try {
    const { changes } = diffOpenApi(oldContent, newContent)
    const problems = changes.filter(change => change.severity !== 'COMPATIBLE')
    const lines = openApiLines(newContent, problems)
    const findings = problems.map(change => ({
      ruleId: change.rule,
      line: lines.get(operationPath(change.operation) ?? ''),
      severity: change.severity,
      message: `${change.operation} (${change.location}): ${change.message}`,
      evidence: `${change.operation}: ${change.location}`,
      fix: change.migration,
    }))
    return { engine: 'SpecDiff', findings, changes }
  } catch (error) {
    throw contractError('OpenAPI', error)
  }
}

function contractError(format: string, error: unknown): Error {
  // Retain a vendor-reported position, not raw exception text containing source values.
  const line = error instanceof Error ? /^(?:YAML )?line (\d+):/i.exec(error.message)?.[1] : undefined
  return new Error(`Invalid or unsupported ${format} contract${line ? ` at line ${line}` : ''}.`)
}
