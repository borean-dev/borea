import { entries, get, items, text, type Node } from './yaml.ts'

const downloadAction = /download-artifact/i
const downloadCommand = /\bgh\s+run\s+download\b/
const execution = /(?:^|[;&|(\s])(?:\.\/|(?:\/\w+\/)*(?:eval|(?:ba|da|z)?sh|python[\d.]*|node|source|npm|make|pwsh)\b|chmod\s+\+x\b)/
const executable = /^\s*(?:(?:(?:ba|da|z)?sh|python[\d.]*|node|source|pwsh|chmod\s+\+x)\s+([\w./][\w./-]*)|(\.\/[\w./-]+))(?:\s+[^;&|`$()<>]*)?$/

// Propagate downloads, not trust: a downstream job has a fresh filesystem.
export function artifactConsumers(jobs: Node) {
  const dependents = new Map<string,string[]>(), queue: string[] = []
  for (const [id,job] of entries(jobs)) {
    const needs = get(job,'needs')
    for (const parent of needs && !Array.isArray(needs.value) ? [needs] : items(needs)) {
      const name = text(parent)
      if (!dependents.has(name)) dependents.set(name,[])
      dependents.get(name)!.push(id)
    }
    if (items(get(job,'steps')).some(s => downloadAction.test(text(get(s,'uses'))) || downloadCommand.test(text(get(s,'run'))))) queue.push(id)
  }
  const consumers = new Set<string>()
  for (const id of queue) for (const child of dependents.get(id) ?? []) {
    if (consumers.has(child)) continue
    consumers.add(child)
    queue.push(child)
  }
  return consumers
}

// Accept only a standalone check or an explicit nonzero exit on failure.
// A checksum manifest has no statically visible targets; consume it once.
function verification(cmd: string, failFast: boolean) {
  const check = cmd.trim().replace(/\s*\|\|\s*exit\s+[1-9]\d?\s*$/, '')
  if ((!failFast && check === cmd.trim()) || /[;&|`<>()]|\$\(|--help\b/.test(check)) return
  if (/^sha256sum\s+(?:-c|--check)\s+['"]?[\w./][\w./-]*['"]?$/.test(check)) return '*'
  const target = check.match(/^gh\s+attestation\s+verify\s+['"]?([\w./][\w./-]*)['"]?(?:\s+--.*)?$/)
    ?? check.match(/^cosign\s+verify(?:-blob)?\s+(?:.*\s+)?['"]?([\w./][\w./-]*)['"]?$/)
  return target?.[1].replace(/^\.\//,'')
}

export class ArtifactChecks {
  private downloaded: boolean
  private verified = new Set<string>()
  constructor(inherited: boolean) { this.downloaded = inherited }

  inspect(step: Node, commands: string[], flag: (line: number) => boolean) {
    const targets = new Set<string>()
    let first = -1, blocked = false, failFast = true
    const unconditional = !get(step,'if') && !/^true$/i.test(text(get(step,'continue-on-error')))
    if (downloadAction.test(text(get(step,'uses')))) {
      this.downloaded = true
      this.verified.clear()
    }
    for (const [i,cmd] of commands.entries()) {
      if (downloadCommand.test(cmd)) {
        this.downloaded = true
        this.verified.clear()
        // A single preflight cannot guard a second download after execution.
        if (first >= 0) blocked = true
      }
      if (/^\s*set\s+\+\w*e/.test(cmd)) failFast = false
      if (!this.downloaded || /^\s*#/.test(cmd)) continue
      const checked = verification(cmd,failFast)
      if (checked) { this.verified.add(checked); continue }
      if (!execution.test(cmd)) continue
      const match = cmd.match(executable), path = match?.[1] || match?.[2]
      const manifest = this.verified.delete('*')
      if (path && (manifest || this.verified.has(path.replace(/^\.\//,'')))) continue
      if (!flag(i)) continue
      if (!path) blocked = true
      else {
        if (first < 0) first = i
        targets.add(path)
      }
    }
    // A skipped or allowed-to-fail step cannot establish trust for later steps.
    if (!unconditional) this.verified.clear()
    return {targets, first, blocked}
  }
}
