import { spawnSync } from 'node:child_process'
import { scanContent, type ScanOptions, type ScanResult } from './core/index.ts'

export type PriorScan = ScanResult | 'added' | 'unknown'

/** Compare only selected, changed paths. Read Git blobs, never check out or execute the base tree. */
export function reviewBase(root: string, sha: string) {
  function git(...args: string[]) {
    const result = spawnSync('git', ['-c', 'core.fsmonitor=false', ...args], {
      cwd: root, encoding: 'utf8', maxBuffer: 16 * 1024 * 1024, windowsHide: true,
    })
    return result.status === 0 ? result.stdout : undefined
  }
  const raw = /^(?:[a-f0-9]{40}|[a-f0-9]{64})$/i.test(sha)
    ? git('diff', '--raw', '-z', '--no-abbrev', '--no-renames', '--no-ext-diff', '--no-textconv', sha, '--') : undefined
  const changed = new Map<string, string>()
  const fields = raw?.split('\0') ?? []
  for (let i = 0; i + 1 < fields.length; i += 2) {
    const [mode, , blob, , status] = fields[i].split(' ')
    changed.set(fields[i + 1], status === 'A' ? 'added' : mode.startsWith(':100') ? blob : 'unknown')
  }
  const locks = new Map<string, string | undefined>()
  return (file: string, options: ScanOptions): PriorScan | undefined => {
    if (raw === undefined) return 'unknown'
    const blob = changed.get(file)
    if (!blob || blob === 'added' || blob === 'unknown') return blob
    const content = git('cat-file', 'blob', blob)
    if (content === undefined || content.includes('\0')) return 'unknown'
    let actionsLock: string | undefined
    if (/(?:^|\/)\.github\/workflows\/[^/]+\.ya?ml$/.test(file)) {
      const path = file.slice(0, file.lastIndexOf('/') + 1) + 'actions.lock'
      if (!locks.has(path)) locks.set(path, git('cat-file', 'blob', `${sha}:${path}`))
      actionsLock = locks.get(path)
    }
    return scanContent(file, content, { ...options, actionsLock })
  }
}
