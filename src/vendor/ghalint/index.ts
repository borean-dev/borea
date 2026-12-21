import { parseWorkflow, stringify, get, entries, items, set, text, map, scalar, sourceLine, type Node } from './yaml.ts'
import { checkout, download, rules, levels, type RuleId, type Severity } from './rules.ts'
import { artifactConsumers, ArtifactChecks } from './artifacts.ts'
export type { Severity }
export { parseWorkflow, rules, levels }
export type Finding = { rule: RuleId; severity: Severity; line: number; title: string; scenario: string; fix: string }
export type Policy = { allowlistedActions?: string[]; waivers?: {rule: RuleId; reason: string}[]; pins?: Record<string,string>; lockedActions?: ReadonlySet<string> }
export type Report = { file: string; findings: Finding[]; hardened: string; notes: string[]; unresolved: string[] }
const pins: Record<string,string> = {
  'actions/checkout@v4':checkout, 'actions/download-artifact@v4':download,
  'actions/setup-node@v4':'actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020',
  'actions/upload-artifact@v4':'actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02'
}
const checkoutField = /github\.(?:event\.pull_request\.(?:head\.(?:sha|ref|repo)|number)|head_ref)\b/i
const eventField = /github\s*\.\s*(?:head_ref|event\.(?:pull_request\.(?:title|body|head\.ref)|issue\.(?:title|body)|comment\.body|head_commit\.message))\b/i
const inputField = /\b(?:github\.event\.)?inputs[.[]/i
const expression = /\$\{\{([\s\S]*?)\}\}/g
const remote = /\bcurl\b[^|\n]*\|\s*(?:sudo\s+)?(?:\/bin\/)?(?:ba|z|da)?sh\b/i
const fileCommand = /\bGITHUB_(?:ENV|PATH)\b/i
const secretKey = /token|password|passwd|secret|api[-_]?key|private[-_]?key|access[-_]?key|credential|authorization/i
const secretValue = /\b(?:gh[pousr]_[\w]{16,}|github_pat_\w{20,}|AKIA[A-Z0-9]{16}|sk-[\w-]{16,}|xox[baprs]-[\w-]{10,})|-----BEGIN .*PRIVATE KEY-----/
const normalize = (s: string) => s.replace(/\[\s*['"]([\w-]+)['"]\s*\]/g, '.$1').replace(/\s*\.\s*/g, '.')
const shellVariable = /\$\{?(?:env:)?([a-z_]\w*)/gi
type Sources = {checkout:boolean; event:boolean; input:boolean}
type Environment = Map<string,Sources & {key:string}>

function sources(field: string, env: Environment, shell = false) {
  const result = {checkout:checkoutField.test(field), event:eventField.test(field), input:inputField.test(field)}
  if (!env.size) return result
  function include(key: string) {
    const source = env.get(key.toUpperCase())
    if (!source) return
    result.checkout ||= source.checkout
    result.event ||= source.event
    result.input ||= source.input
  }
  for (const ref of field.matchAll(/\benv\.([\w-]+)/gi)) include(ref[1])
  if (shell) for (const ref of field.matchAll(shellVariable)) include(ref[1])
  return result
}

function environment(scope: Node, inherited: Environment = new Map()) {
  const group = get(scope,'env')
  if (!group) return inherited
  const env = new Map(inherited)
  for (const [key,v] of entries(group)) {
    const source = sources(normalize(text(v)),inherited)
    const name = key.toUpperCase()
    if (source.checkout || source.event || source.input) env.set(name,{key,...source})
    else env.delete(name)
  }
  return env
}

// Quoting data cannot make it safe when the shell will execute it as code.
function codePosition(cmd: string, offset: number) {
  const prefix = cmd.slice(0,offset)
  return /(?:^|[\s;&|(`])(?:eval\b|(?:\/\w+\/)*(?:ba|da|z)?sh\s+(?:-\S+\s+)*-[a-z]*c\b)/i.test(prefix)
    || /(?:^|[;&|(`]|\b(?:then|do|else)\s+)\s*(?:(?:\w+=\S+|exec|command|sudo|env|source|\.|(?:ba|da|z)?sh)\s+)*["']?(?:[\w.-]+\/)*$/.test(prefix)
    || /\|\s*(?:\/bin\/)?(?:ba|da|z)?sh\b/.test(cmd.slice(offset))
}

// Redirections can belong to a whole group, continuation or heredoc.
function commandEnd(commands: string[], start: number) {
  let end = start
  while (end+1 < commands.length && /(?:\\|\|)\s*$/.test(commands[end])) end++
  const delimiter = commands[start].match(/<<-?\s*\\?['"]?([\w.-]+)/)?.[1]
  const group = commands[start].match(/^\s*([({])(?:\s|$)/)?.[1]
  if (delimiter || group) {
    const close = group === '{' ? '}' : ')'
    while (end+1 < commands.length) {
      const line = commands[++end].trim()
      if (delimiter ? line === delimiter : line.startsWith(close)) break
    }
  }
  return end
}
function values(n?: Node): string[] {
  if (!n) return []
  if (typeof n.value === 'string') return [n.value]
  return [...n.value.values()].flatMap(values)
}
function ensure(n: Node, k: string): Node {
  let child = get(n,k)
  if (!(child?.value instanceof Map)) { child = map(); set(n,k,child) }
  return child
}
function readOnly() {
  const p = map()
  set(p,'contents',scalar('read'))
  return p
}
function replaceRun(run: Node, script: string) {
  run.value = script
  run.block = script.includes('\n') ? '|-' : undefined
}
export function audit(source: string, file = '.github/workflows/workflow.yml', policy: Policy = {}): Report {
  const root = parseWorkflow(source), on = get(root,'on')
  const triggers = new Set(on?.value instanceof Map ? on.value.keys() : values(on))
  const findings: Finding[] = [], notes = new Set<string>(), unresolved = new Set<string>()
  function flag(rule: RuleId, node: Node, offset = 0, column = 0, message?: string) {
    if (policy.waivers?.some(w => w.rule === rule)) return false
    const [severity,title,scenario,fix] = rules[rule]
    findings.push({ rule,severity,title,scenario:message ?? scenario,fix,line:sourceLine(node,offset,column) })
    return true
  }
  function inspectScope(n: Node) {
    const p = get(n,'permissions')
    if ((!p && n === root || text(p) === 'write-all') && flag('GA004', p || on || n)) set(n,'permissions',readOnly())
    const oidc = get(p,'id-token'), packages = get(p,'packages')
    if (n === root && oidc && text(oidc)==='write' && flag('GA016',oidc)) set(p!,'id-token',scalar('none'))
    if ((triggers.has('pull_request') || triggers.has('pull_request_target')) && packages && text(packages)==='write' && flag('GA017',packages)) set(p!,'packages',scalar('read'))
    for (const section of ['env','with']) {
      const group = get(n,section)
      for (const [k,v] of entries(group)) {
        const value = text(v)
        if (!value || /\$\{\{|^\$[A-Za-z_]|^(?:true|false|null)$/i.test(value) || /^persist-credentials$/i.test(k)) continue
        if ((secretKey.test(k) || secretValue.test(value)) && flag('GA009',v)) {
          const key = k.toUpperCase().replace(/[^A-Z0-9_]/g,'_').replace(/^(?=\d|GITHUB_)/,'REPO_')
          set(group!,k,scalar('${{ secrets.'+key+' }}'))
        }
      }
    }
  }
  inspectScope(root)
  const jobs = get(root,'jobs')!, workflowEnv = environment(root)
  const consumers = triggers.has('workflow_run') ? artifactConsumers(jobs) : undefined
  const shellRule = (s: Sources) => s.event ? 'GA002' : triggers.has('workflow_dispatch') && s.input ? 'GA014' : undefined
  for (const [id,job] of entries(jobs)) {
    inspectScope(job)
    const jobEnv = environment(job,workflowEnv)
    const runner = get(job,'runs-on'), matrix = get(job,'strategy','matrix')
    const labels = values(runner)
    if (labels.some(l => l.includes('matrix.'))) labels.push(...values(matrix))
    if (runner && (triggers.has('pull_request') || triggers.has('pull_request_target')) && labels.some(l => /\bself-hosted\b/i.test(l)) && flag('GA008',runner)) set(job,'runs-on',scalar('ubuntu-latest'))
    const reusable = get(job,'uses')
    if (!reusable && !get(job,'timeout-minutes') && flag('GA011',job)) set(job,'timeout-minutes',scalar('15'))
    const secrets = get(job,'secrets')
    if (reusable && !text(reusable).startsWith('./') && secrets && text(secrets) === 'inherit' && flag('GA005',secrets)) set(job,'secrets')
    const artifacts = consumers && new ArtifactChecks(consumers.has(id))
    for (const step of reusable ? [job] : items(get(job,'steps'))) {
      if (!reusable) inspectScope(step)
      const uses = get(step,'uses'), action = text(uses), name = action.split('@')[0].toLowerCase()
      const run = get(step,'run'), script = text(run), opts = get(step,'with')
      if (uses && action.startsWith('docker://') && !/@sha256:[a-f0-9]{64}$/i.test(action) && flag('GA015',uses)) {
        set(step,'uses')
        set(step,'with')
        set(step,'run',scalar('exit 1'))
        notes.add('Docker step blocked. Restore it with a reviewed image digest and its original arguments.')
      }
      const env = reusable ? jobEnv : environment(step,jobEnv)
      const commands = run ? script.split('\n') : []
      const guard = artifacts?.inspect(step,commands,i => flag('GA007',run!,i))
      const ignore = get(step,'continue-on-error')
      if (ignore && /^true$/i.test(text(ignore)) && /test|audit|security|scan|lint|check|verify|trivy|snyk|codeql|bandit|semgrep|gitleaks|pytest|jest/i.test([text(get(step,'name')),action,script].join(' ')) && flag('GA012',ignore)) set(step,'continue-on-error',scalar('false'))
      if (name === 'actions/checkout' && uses) {
        const ref = get(opts,'ref'), repo = get(opts,'repository')
        const unsafe = [ref,repo].find(n => n && sources(normalize(text(n)),env).checkout)
        if (triggers.has('pull_request_target') && unsafe && flag('GA001',unsafe)) {
          set(opts!,'ref',scalar('${{ github.event.pull_request.base.sha }}'))
          set(opts!,'repository')
        }
        const persist = get(opts,'persist-credentials')
        if (!/^false$/i.test(text(persist)) && flag('GA010',persist || uses)) set(ensure(step,'with'),'persist-credentials',scalar('false'))
      }
      if (uses && !/^(?:\.\/|docker:\/\/)/.test(action) && !/@[a-f\d]{40}$/i.test(action) &&
          (reusable || !policy.lockedActions?.has(action)) && !policy.allowlistedActions?.some(a => a === action || a === name) &&
          flag('GA003',uses,0,0,reusable
            ? 'GitHub Actions lockfiles do not lock reusable workflows (jobs.<job_id>.uses). Moving a tag or branch can change the code that runs with your job token.'
            : undefined)) {
        const sha = policy.pins?.[action]
        const pin = sha && /^[a-f\d]{40}$/i.test(sha) ? action.split('@')[0]+'@'+sha : Object.hasOwn(pins,action) ? pins[action] : undefined
        if (pin) uses.value = pin
        else {
          unresolved.add(action)
          notes.add(`Blocked ${action}: supply a reviewed 40-character commit to restore this call. No commit was guessed.`)
          const blocked = map()
          set(blocked,'name',scalar('Blocked unreviewed external action'))
          set(blocked,'run',scalar('exit 1'))
          if (reusable) {
            for (const k of ['uses','with','secrets']) set(job,k)
            set(job,'runs-on',scalar('ubuntu-latest')); set(job,'timeout-minutes',scalar('5')); set(job,'steps',{line:0,value:[blocked]})
          } else step.value = blocked.value
        }
      }
      if (!run) continue
      const hasFileCommand = fileCommand.test(script)
      let blocked = guard?.blocked ?? false
      if (blocked) notes.add('Execution blocked: verify each downloaded file against a trusted issuer before restoring the command.')
      for (const [i,cmd] of commands.entries()) {
        if (/^\s*npm publish(?:\s|$)/.test(cmd) && !/\s--provenance(?:=true)?(?:\s|$)/.test(cmd) && flag('GA018',run,i)) {
          blocked = true
          notes.add('Publish blocked. Confirm npm provenance settings and configure OIDC before publishing.')
        }
      }
      function blockCode() {
        blocked = true
        notes.add('Execution blocked: use a fixed command and pass untrusted values only as data.')
      }
      let end = -1, nextInput = 1
      const hardened = commands.map((cmd,i) => {
        let unsafeFile = false
        if (hasFileCommand && i > end) {
          end = commandEnd(commands,i)
          const group = end === i ? cmd : commands.slice(i,end+1).join('\n')
          if (fileCommand.test(group)) {
            const source = sources(normalize(group),env,true)
            unsafeFile = (source.event || source.input) && flag('GA006',run,i)
            if (unsafeFile && end !== i) blocked = true
          }
        }
        const curl = remote.test(cmd) && flag('GA013',run,i)
        if (env.size) for (const ref of cmd.matchAll(shellVariable)) {
          const source = env.get(ref[1].toUpperCase())
          const rule = source && shellRule(source)
          if (rule && codePosition(cmd,ref.index) && flag(rule,run,i,ref.index)) blockCode()
        }
        const fixed = cmd.replace(expression,(full,inner,offset) => {
          const field = normalize(inner).trim()
          const rule = shellRule(sources(field,env))
          if (!rule || !flag(rule,run,i,offset)) return full
          if (codePosition(cmd,offset)) blockCode()
          if (blocked) return full
          // Step env cannot reference another entry in the same env mapping.
          const direct = field.match(/^env\.([a-z_]\w*)$/i)
          let key = direct && env.get(direct[1].toUpperCase())?.key
          if (!key) {
            const vars = ensure(step,'env')
            do { key = 'GHALINT_INPUT_'+nextInput++ } while (get(vars,key))
            set(vars,key,scalar(full))
          }
          const prefix = cmd.slice(0,offset)
          const ref = /pwsh|powershell/i.test(text(get(step,'shell'))) ? '$env:'+key : '${'+key+'}'
          if ((prefix.match(/"/g)?.length || 0)%2) return ref
          if ((prefix.match(/'/g)?.length || 0)%2) return `'"${ref}"'`
          return `"${ref}"`
        })
        if (unsafeFile) {
          const assignment = fixed.match(/^\s*echo\s+["']?([A-Za-z_]\w*)=\$[{]?(GHALINT_INPUT_\d+)[}]?["']?\s*>>/)
          if (assignment && /\bGITHUB_ENV\b/.test(cmd)) {
            notes.add(`Keep ${assignment[1]} local to each consuming step instead of exporting it to later steps.`)
            return `printf 'Input size: %s bytes\\n' "$(printf '%s' "$${assignment[2]}" | wc -c)"`
          }
          notes.add('Untrusted runner file update blocked. Use a fixed PATH and pass event values only in step env.')
          return 'exit 1'
        }
        if (curl) {
          const url = fixed.match(/https?:\/\/[^\s'"|;]+/)?.[0]
          if (!url || /[$`]/.test(url)) { notes.add('Replace the blocked script with a verified local copy.'); return 'exit 1' }
          notes.add('Set INSTALL_SHA256 from a trusted, independent release digest before running.')
          set(ensure(step,'env'),'INSTALL_SHA256',scalar('${{ vars.INSTALL_SHA256 }}'))
          return `curl --fail --proto '=https' --location '${url}' -o install.sh || exit 1\nprintf '%s  install.sh\\n' "$INSTALL_SHA256" | sha256sum --check - || exit 1\nbash install.sh`
        }
        return fixed
      })
      if (blocked) {
        replaceRun(run,'exit 1')
        continue
      }
      if (guard && guard.first >= 0) {
        const checks = Array.from(guard.targets,path => `gh attestation verify '${path}' --repo "$GITHUB_REPOSITORY" --signer-workflow "\${SIGNER_WORKFLOW:?Set trusted signer}" || exit 1`)
        hardened.splice(guard.first,0,...checks,'unset GH_TOKEN')
        set(ensure(step,'env'),'SIGNER_WORKFLOW',scalar('${{ vars.SIGNER_WORKFLOW }}'))
        set(ensure(step,'env'),'GH_TOKEN',scalar('${{ github.token }}'))
        set(ensure(job,'permissions'),'attestations',scalar('read'))
        set(ensure(job,'permissions'),'contents',scalar('read'))
        notes.add('Set SIGNER_WORKFLOW to the trusted upstream workflow. Verify every executable input, including dependencies.')
      }
      const result = hardened.join('\n')
      if (result !== script) replaceRun(run,result)
    }
  }
  findings.sort((a,b) => levels.indexOf(b.severity)-levels.indexOf(a.severity) || a.line-b.line || a.rule.localeCompare(b.rule))
  return { file,findings,hardened: findings.length ? stringify(root) : source,notes: [...notes],unresolved:[...unresolved] }
}
