import { entries, get, items, parseDocument, text, type Node } from '../vendor/ghalint/yaml.ts'

// https://docs.github.com/en/actions/concepts/security/workflow-dependency-lockfiles
// gh actions-lock stores exact uses strings per workflow, with a shared table of
// commit records. A dependency in that table alone does not enroll a workflow.
function pinned(uses: string, record?: Node): boolean {
  const at = uses.indexOf('@')
  if (at <= 0 || at === uses.length - 1 || uses.includes('${{')) return false
  const ref = get(record, 'ref')
  if (ref && text(ref) !== uses.slice(at + 1)) return false
  const commit = text(get(record, 'commit') ?? get(record, 'sha') ?? record)
  return /^(?:sha1-)?[a-f\d]{40}$/i.test(commit)
}

export function lockedActions(file: string, source?: string): ReadonlySet<string> | undefined {
  if (!source) return
  const path = /(?:^|\/)(\.github\/workflows\/[^/]+\.ya?ml)$/.exec(file)?.[1]
  if (!path) return
  let root: Node
  try { root = parseDocument(source) }
  catch { return } // An unreadable lock grants no exceptions; still audit the workflow.

  const workflows = get(root, 'workflows')
  const dependencies = get(root, 'dependencies') ?? get(root, 'actions')
  const workflow = get(workflows, path) ?? get(workflows, `./${path}`)
  // Also accept compact lockfiles with inline per-workflow pins, or an explicit
  // list of enrolled paths sharing the same action map.
  const refs = get(workflow, 'actions') ?? get(workflow, 'dependencies') ?? workflow ??
    (items(workflows).some(entry => text(entry) === path) ? dependencies : undefined)
  if (!refs) return

  const locked = new Set<string>()
  for (const ref of items(refs)) {
    const uses = text(ref) || text(get(ref, 'uses'))
    if (pinned(uses, text(ref) ? get(dependencies, uses) : ref)) locked.add(uses)
  }
  for (const [uses, record] of entries(refs)) {
    if (pinned(uses, record)) locked.add(uses)
  }
  return locked
}
