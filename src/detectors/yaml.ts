import { linesOf, type Detector } from '../rules.ts'

const stripComments = (text: string) => text.replace(/(^|\s)#.*$/gm, s => s.replace(/[^\n]/g, ' '))
export const workflow: Detector = (source, report) => {
  const text = stripComments(source)
  const line = linesOf(text)
  const target = /\bpull_request_target\b/.test(text)
  for (const m of text.matchAll(/\buses:\s*['"]?([^\s'",}]+)/g)) {
    if (!/^(?:\.\/|docker:\/\/)/.test(m[1]) && !/@[a-f0-9]{40}$/i.test(m[1]))
      report('GHALint', 'GA003', line(m.index), 'high', 'Action reference can change after review.', 'Pin uses to the reviewed 40-character commit SHA.')
  }
  for (const m of text.matchAll(/\bpermissions:\s*['"]?write-all\b/g))
    report('GHALint', 'GA004', line(m.index), 'high', 'Workflow grants write access to every scope.', 'Set permissions to contents: read and grant writes per job.')
  let runIndent = -1, checkout = false
  for (const [i, row] of text.split('\n').entries()) {
    if (!row.trim()) continue
    const indent = row.search(/\S/)
    if (indent <= runIndent) runIndent = -1
    if (/^\s*-\s+|\buses:/.test(row)) checkout = /uses:\s*['"]?actions\/checkout@/.test(row)
    if (target && checkout && /\b(?:ref|repository):.*(?:pull_request\.(?:head|number)|head_ref)/.test(row))
      report('GHALint', 'GA001', i + 1, 'critical', 'Privileged workflow checks out code from a pull request.', 'Use pull_request for builds. Keep pull_request_target on trusted code.')
    if (/^\s*(?:-\s+)?run:/.test(row)) runIndent = row.indexOf('run:')
    if (runIndent >= 0 && /\$\{\{[^}]*github\.(?:head_ref|event\.(?:pull_request\.(?:head\.ref|title|body)|(?:issue|discussion)\.(?:title|body)|(?:comment|review)\.body|head_commit\.message))\b/i.test(row))
      report('GHALint', 'GA002', i + 1, 'critical', 'Event data enters a shell script before parsing.', 'Pass the value through env and quote its shell variable.')
  }
}

export const kubernetes: Detector = (source, report) => {
  const line = linesOf(source)
  const text = stripComments(source)
  let offset = 0
  for (const body of text.split(/^---(?=[ \t]*\r?$)/m)) {
    const start = offset
    offset += body.length + 3
    const kind = /^kind:\s*['"]?(\w+)/m.exec(body)?.[1]
    if (!kind) continue
    const at = (index: number) => line(start + index)
    if (/^(Deployment|Pod|DaemonSet|StatefulSet)$/.test(kind)) {
      for (const m of body.matchAll(/\b(privileged|hostNetwork|hostPID|hostIPC|runAsUser|runAsNonRoot):\s*['"]?(true|false|0)\b/g)) {
        const [, key, value] = m
        if (key === 'privileged' && value === 'true') report('KubeGate', 'KG001', at(m.index), 'critical', 'Privileged container can control the host.', 'Set privileged: false and drop all capabilities.')
        if (key.startsWith('host') && value === 'true') report('KubeGate', 'KG006', at(m.index), 'high', `${key} shares a host namespace.`, `Set ${key}: false.`)
        if ((key === 'runAsUser' && value === '0') || (key === 'runAsNonRoot' && value === 'false')) report('KubeGate', 'KG002', at(m.index), 'high', 'Security context permits root.', 'Set runAsNonRoot: true and choose a nonzero UID.')
      }
    } else if (/^(Cluster)?Role$/.test(kind)) {
      for (const m of body.matchAll(/\b(?:verbs|resources):[ \t]*(?:\[[^\]]*\]|(?:\r?\n[ \t]*-[ \t]*[^\n]+)+|[^\n]*)/g)) {
        const star = m[0].search(/(?:^|[\s\[,'":])\*(?=['"\s,\]]|$)/)
        if (star >= 0) report('RBACLint', 'RB002', at(m.index + star + 1), 'high', 'Wildcard grants access to new operations or resources.', 'List the required verbs and resources.')
      }
    } else if (/^(Cluster)?RoleBinding$/.test(kind)) {
      const ref = /\broleRef:[ \t]*(?:\{[^}]*\}|(?:\r?\n[ \t]+[^\n]+)+)/.exec(body)
      const admin = ref?.[0].search(/\bname:\s*['"]?cluster-admin(?=['"\s,}]|$)/) ?? -1
      if (ref && admin >= 0) report('RBACLint', 'RB001', at(ref.index + admin), 'critical', 'Binding grants cluster-admin permissions.', 'Bind a role limited to the required namespace and operations.')
    }
  }
}
