import { closeSync, constants, fchmodSync, fstatSync, lstatSync, mkdtempSync, openSync, readFileSync, realpathSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { isSuppressed, type Finding } from './core/types.ts'

export const defaultBaseline = '.borea-baseline.json'
const fingerprint = /^[\da-f]{16}$/i

export function loadBaseline(file: string, optional = false): ReadonlySet<string> | undefined {
  let data: unknown
  try {
    const stat = lstatSync(file, { throwIfNoEntry: false })
    if (!stat && optional) return undefined
    if (!stat?.isFile()) throw new Error()
    // Do not follow a symlink that replaced the baseline after the lstat.
    const fd = openSync(file, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | constants.O_NONBLOCK)
    try {
      if (!fstatSync(fd).isFile()) throw new Error()
      data = JSON.parse(readFileSync(fd, 'utf8').replace(/^\uFEFF/, ''))
    } finally { closeSync(fd) }
  } catch {
    throw new Error('Cannot read Borea baseline; expected a regular JSON file.')
  }
  if (typeof data !== 'object' || data === null || !('fingerprints' in data) ||
      ('version' in data && data.version !== 1) || !Array.isArray(data.fingerprints) ||
      !data.fingerprints.every(value => typeof value === 'string' && fingerprint.test(value))) {
    throw new Error('Invalid Borea baseline; expected 16-digit hexadecimal fingerprints.')
  }
  return new Set(data.fingerprints.map(value => value.toLowerCase()))
}

export function writeFileAtomically(file: string, contents: string, mode: number, verifyOriginal?: () => void): void {
  const parent = dirname(file)
  if (realpathSync(parent) !== parent) throw new Error('Output path contains a symlink.')
  const previous = lstatSync(file, { throwIfNoEntry: false })
  if (previous && !previous.isFile()) throw new Error('Output is not a regular file.')
  const directory = mkdtempSync(join(parent, '.borea-write-'))
  try {
    const temporary = join(directory, 'output')
    const fd = openSync(temporary, 'wx', 0o600)
    try {
      writeFileSync(fd, contents, 'utf8')
      fchmodSync(fd, mode)
    } finally { closeSync(fd) }
    verifyOriginal?.()
    renameSync(temporary, file)
  } finally { rmSync(directory, { recursive: true, force: true }) }
}

export function writeBaseline(output: string, findings: readonly Finding[]): void {
  const fingerprints = new Set<string>()
  for (const finding of findings) {
    if (isSuppressed(finding)) continue
    if (!fingerprint.test(finding.fingerprint)) throw new Error('Cannot write Borea baseline; invalid fingerprint.')
    fingerprints.add(finding.fingerprint.toLowerCase())
  }
  try {
    writeFileAtomically(resolve(output), `${JSON.stringify({ version: 1, fingerprints: [...fingerprints].sort() }, null, 2)}\n`, 0o600)
  } catch {
    throw new Error('Cannot write Borea baseline; expected a writable regular file.')
  }
}
