import { closeSync, constants, fstatSync, lstatSync, mkdirSync, openSync, readSync, realpathSync } from 'node:fs'
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from 'node:path'
import { writeFileAtomically } from './baseline.ts'
import { explainRule, fingerprint, parseThreshold, scanContent, summarize, type Finding, type ScanResult, type Threshold } from './core/index.ts'
import { parseProfile, profileNames } from './core/profiles.ts'
import { CoverageTracker } from './core/coverage.ts'

const hookTargets = ['claude', 'cursor', 'agents', 'git'] as const
type HookTarget = typeof hookTargets[number]
interface HookInstallOptions { directory?: string; targets?: string; threshold?: Threshold; profile?: string; includeGit?: boolean }
interface TextFile { text: string; mode: number; bytes: number }

const maxFileBytes = 4 * 1024 * 1024
const maxCommandBytes = 16 * 1024 * 1024
const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true })
const markdownStart = '<!-- borea-guardrails:start -->'
const markdownEnd = '<!-- borea-guardrails:end -->'
const gitStart = '# borea-guardrails:start'
const gitEnd = '# borea-guardrails:end'
const cursorFrontmatter = '---\ndescription: Review security-sensitive configuration with Borea\nalwaysApply: true\n---\n'
const matcher = 'Write|Edit|MultiEdit|Bash'
const managedCommand = new RegExp(`^borea hook check --fail-on (?:critical|high|medium|low|info|none)(?: --profile (?:${profileNames.join('|')}))?$`)

function record(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function readRegular(path: string, limit = maxFileBytes): TextFile | undefined {
  const before = lstatSync(path, { throwIfNoEntry: false })
  if (!before) return undefined
  if (!before.isFile() || realpathSync(dirname(path)) !== dirname(path)) throw Error('Expected a regular file on a path without symlinks.')
  const fd = openSync(path, constants.O_RDONLY | constants.O_NONBLOCK | (constants.O_NOFOLLOW ?? 0))
  try {
    const stat = fstatSync(fd)
    if (!stat.isFile() || stat.dev !== before.dev || stat.ino !== before.ino || stat.size > limit) {
      throw Error('Expected a stable regular file within the size limit.')
    }
    // Bound the read even if the file grows after opening.
    const buffer = Buffer.allocUnsafe(stat.size + 1)
    let bytes = 0
    while (bytes < buffer.length) {
      const count = readSync(fd, buffer, bytes, buffer.length - bytes, null)
      if (!count) break
      bytes += count
    }
    const content = buffer.subarray(0, bytes)
    if (bytes > stat.size || content.includes(0)) throw Error('Expected a stable text file.')
    return { text: decoder.decode(content), mode: stat.mode & 0o777, bytes }
  } finally { closeSync(fd) }
}

function ensureDirectory(path: string) {
  const stat = lstatSync(path, { throwIfNoEntry: false })
  if (stat) {
    if (!stat.isDirectory() || realpathSync(path) !== path) throw Error('Hook directory contains a symlink or is not a directory.')
  } else {
    ensureDirectory(dirname(path))
    mkdirSync(path)
  }
}

function updateFile(path: string, transform: (text: string) => string, options: { mode?: number; existingOnly?: boolean } = {}): boolean {
  const existing = readRegular(path)
  if (!existing && options.existingOnly) return false
  const next = transform(existing?.text ?? '')
  const mode = options.mode ?? existing?.mode ?? 0o644
  if (next !== existing?.text || mode !== existing?.mode) {
    ensureDirectory(dirname(path))
    writeFileAtomically(path, next, mode)
  }
  return true
}

function markerRange(text: string, start: string, end: string): [number, number] | undefined {
  // Marker-like strings inside prose, examples or shell arguments are not managed blocks.
  const lines = text.matchAll(/^(?:<!-- borea-guardrails:(?:start|end) -->|# borea-guardrails:(?:start|end))\r?$/gm)
  let first: number | undefined, last: number | undefined
  for (const match of lines) {
    const marker = match[0].replace(/\r$/, '')
    if (marker === start) {
      if (first !== undefined || last !== undefined) throw Error('Duplicate Borea guardrail markers; repair the file before reinstalling.')
      first = match.index
    } else if (marker === end) {
      if (first === undefined || last !== undefined) throw Error('Unmatched Borea guardrail marker; repair the file before reinstalling.')
      last = match.index + marker.length
    }
  }
  if (first !== undefined && last === undefined) throw Error('Unmatched Borea guardrail marker; repair the file before reinstalling.')
  if (first !== undefined && last !== undefined) return [first, last]
}

function markdownPolicy(text: string, profileFlag: string): string {
  const range = markerRange(text, markdownStart, markdownEnd)
  const lineEnding = text.includes('\r\n') ? '\r\n' : '\n'
  const block = [
    markdownStart,
    '## Borea security checks',
    '',
    `Before finalizing changes to Terraform, Kubernetes, SQL, MCP, Nginx, GitHub Actions or authentication configuration, run \`borea scan <changed paths> --format agent${profileFlag}\` or use the tools served by \`borea mcp\`.`,
    'Review active findings and fix them before applying infrastructure changes or pushing commits. Do not include secrets in reports.',
    markdownEnd,
  ].join(lineEnding)
  if (range) return text.slice(0, range[0]) + block + text.slice(range[1])
  const gap = !text || text.endsWith(lineEnding + lineEnding) ? '' : text.endsWith(lineEnding) ? lineEnding : lineEnding + lineEnding
  return text + gap + block + lineEnding
}

function claudeSettings(text: string, command: string): string {
  let settings: unknown
  try { settings = text ? JSON.parse(text.replace(/^\uFEFF/, '')) : {} } catch { throw Error('Cannot merge Claude settings; expected a JSON object.') }
  if (!record(settings)) throw Error('Cannot merge Claude settings; expected a JSON object.')
  const hooks = settings.hooks === undefined ? {} : settings.hooks
  if (!record(hooks)) throw Error('Cannot merge Claude settings; expected a hooks object.')
  const preToolUse = hooks.PreToolUse === undefined ? [] : hooks.PreToolUse
  if (!Array.isArray(preToolUse)) throw Error('Cannot merge Claude settings; expected a PreToolUse array.')
  let matching: unknown[] | undefined
  let found = false, changed = false
  for (const entry of preToolUse) {
    if (!record(entry) || entry.matcher !== matcher || !Array.isArray(entry.hooks)) continue
    matching ??= entry.hooks
    for (let i = 0; i < entry.hooks.length; i++) {
      const hook: unknown = entry.hooks[i]
      if (!record(hook) || hook.type !== 'command' || typeof hook.command !== 'string' || !managedCommand.test(hook.command)) continue
      if (found) {
        entry.hooks.splice(i--, 1)
        changed = true
      } else {
        found = true
        if (hook.command !== command) {
          hook.command = command
          changed = true
        }
      }
    }
  }
  if (found && !changed) return text
  if (!found) {
    const hook = { type: 'command', command }
    if (matching) matching.push(hook)
    else preToolUse.push({ matcher, hooks: [hook] })
  }
  hooks.PreToolUse = preToolUse
  settings.hooks = hooks
  return `${JSON.stringify(settings, null, 2)}\n`
}

function checkedGitDirectory(path: string): string {
  if (!lstatSync(path, { throwIfNoEntry: false })?.isDirectory() || realpathSync(path) !== path) {
    throw Error('Cannot install the Git hook; expected a Git directory without symlinks.')
  }
  return path
}

function gitHooksDirectory(dotGit: string): string {
  const stat = lstatSync(dotGit, { throwIfNoEntry: false })
  if (stat?.isDirectory()) return join(checkedGitDirectory(dotGit), 'hooks')
  const pointer = readRegular(dotGit)?.text.match(/^gitdir: (.+)\r?\n?$/)?.[1]
  if (!pointer) throw Error('Cannot install the Git hook; expected a Git worktree.')
  const gitDir = checkedGitDirectory(resolve(dirname(dotGit), pointer.trimEnd()))
  const common = readRegular(join(gitDir, 'commondir'))?.text.trim()
  if (!lstatSync(join(gitDir, 'HEAD'), { throwIfNoEntry: false })?.isFile()) {
    throw Error('Cannot install the Git hook; invalid Git directory.')
  }
  let commonDir = gitDir
  if (common) {
    const backlink = readRegular(join(gitDir, 'gitdir'))?.text.trimEnd()
    if (!backlink || resolve(gitDir, backlink) !== dotGit) throw Error('Cannot install the Git hook; invalid linked worktree.')
    commonDir = checkedGitDirectory(resolve(gitDir, common))
  }
  if (!lstatSync(join(commonDir, 'config'), { throwIfNoEntry: false })?.isFile()) {
    throw Error('Cannot install the Git hook; invalid Git directory.')
  }
  return join(commonDir, 'hooks')
}

function gitHook(text: string, threshold: Threshold, profileFlag: string): string {
  const range = markerRange(text, gitStart, gitEnd)
  if (range) {
    const end = range[1] + (text.startsWith('\r\n', range[1]) ? 2 : text.startsWith('\n', range[1]) ? 1 : 0)
    text = text.slice(0, range[0]) + text.slice(end)
  }
  let shebang = '#!/bin/sh\n'
  if (text.startsWith('#!')) {
    const newline = text.indexOf('\n')
    const first = newline === -1 ? text : text.slice(0, newline)
    if (!/^#![ \t]*(?:\S*\/env[ \t]+(?:-S[ \t]+)?|(?:\S*\/)?)(?:sh|bash|dash|zsh|ksh|ash)(?:[ \t\r]|$)/.test(first)) {
      throw Error('Cannot merge the Git hook; the existing pre-commit hook is not a shell script.')
    }
    shebang = first + '\n'
    text = newline === -1 ? '' : text.slice(newline + 1)
  }
  // The existing hook can exit anywhere. Run the guard first and leave its old exit behavior intact.
  return `${shebang}${gitStart}\nborea scan --changed-only --fail-on ${threshold}${profileFlag} || exit "$?"\n${gitEnd}\n${text}`
}

export function installHooks({ directory, targets, threshold, profile, includeGit = true }: HookInstallOptions = {}): string[] {
  const root = realpathSync(resolve(directory ?? '.'))
  if (!lstatSync(root).isDirectory()) throw Error('Hook installation requires a directory.')
  const selectedProfile = profile === undefined ? undefined : parseProfile(profile)
  const failOn = parseThreshold(threshold ?? selectedProfile?.threshold ?? 'high')
  const profileFlag = profile === undefined ? '' : ` --profile ${profile}`
  const policy = (text: string) => markdownPolicy(text, profileFlag)
  const selected = new Set<HookTarget>()
  for (const target of (targets ?? 'claude,cursor,agents').split(',')) {
    const name = target.trim() as HookTarget
    if (!hookTargets.includes(name)) throw Error(`Choose hook targets from ${hookTargets.join(', ')}.`)
    selected.add(name)
  }
  const dotGit = join(root, '.git')
  if (includeGit && lstatSync(dotGit, { throwIfNoEntry: false })) selected.add('git')
  const installed: string[] = []
  for (const target of selected) {
    if (target === 'claude') {
      updateFile(join(root, '.claude', 'settings.json'), text => claudeSettings(text, `borea hook check --fail-on ${failOn}${profileFlag}`))
      installed.push('.claude/settings.json')
    } else if (target === 'cursor') {
      updateFile(join(root, '.cursor', 'rules', 'borea.mdc'), text => {
        if (/^\uFEFF?---[ \t]*(?:\r?\n|$)/.test(text)) {
          if (!/^\uFEFF?---[ \t]*\r?\n[\s\S]*?^---[ \t]*\r?$/m.test(text)) throw Error('Cannot merge Cursor instructions; the frontmatter is not closed.')
        } else text = cursorFrontmatter + text
        return policy(text)
      })
      installed.push('.cursor/rules/borea.mdc')
    } else if (target === 'agents') {
      updateFile(join(root, 'AGENTS.md'), policy)
      installed.push('AGENTS.md')
      if (updateFile(join(root, 'CLAUDE.md'), policy, { existingOnly: true })) installed.push('CLAUDE.md')
    } else {
      const path = join(gitHooksDirectory(dotGit), 'pre-commit')
      updateFile(path, text => gitHook(text, failOn, profileFlag), { mode: 0o755 })
      installed.push(relative(root, path).split(sep).join('/'))
    }
  }
  return installed
}

interface ShellWord { text: string; literal: boolean }
interface ShellCommand { words: ShellWord[]; inputs: ShellWord[] }
type Redirect = 'input' | 'other' | 'here' | 'hereTabs'

/** Read flat shell words and input redirects only. Never evaluate or expand shell text. */
function* literalCommands(source: string): Generator<ShellCommand> {
  let words: ShellWord[] = [], inputs: ShellWord[] = []
  const hereDocs: { delimiter: string; stripTabs: boolean }[] = []
  let value = '', active = false, literal = true, quote = '', redirect: Redirect | undefined
  function flush() {
    if (!active) return
    if (redirect === 'here' || redirect === 'hereTabs') hereDocs.push({ delimiter: value, stripTabs: redirect === 'hereTabs' })
    else if (redirect === 'input') inputs.push({ text: value, literal })
    else if (!redirect) words.push({ text: value, literal })
    value = ''; active = false; literal = true; redirect = undefined
  }

  for (let i = 0; i < source.length; i++) {
    const char = source[i], next = source[i + 1]
    if (quote === "'") {
      if (char === quote) quote = ''
      else value += char
    } else if (char === '\\' && (!quote || /[\\"$`\n]/.test(next ?? ''))) {
      if (next === undefined) return
      i++
      if (next !== '\n') { active = true; value += next }
    } else if (char === '`' || (char === '$' && next === '(')) {
      // Substitutions are not literal argv, and can contain their own shell grammar.
      return
    } else if (quote) {
      if (char === quote) quote = ''
      else { if (char === '$') literal = false; value += char }
    } else if (char === '"' || char === "'") {
      active = true; quote = char
    } else if (char === '#' && !active) {
      const end = source.indexOf('\n', i + 1)
      if (end === -1) break
      i = end - 1
    } else if (char === ' ' || char === '\t' || char === '\r') {
      flush()
    } else if (';|&()\n'.includes(char)) {
      // An ampersand paired with a redirect is handled with the redirect itself.
      flush()
      if (words.length) yield { words, inputs }
      words = []; inputs = []; redirect = undefined
      if (char === '\n' && hereDocs.length) {
        for (const { delimiter, stripTabs } of hereDocs) {
          for (;;) {
            const end = source.indexOf('\n', i + 1)
            const line = source.slice(i + 1, end === -1 ? undefined : end).replace(/\r$/, '')
            if (end === -1) return
            i = end
            if ((stripTabs ? line.replace(/^\t+/, '') : line) === delimiter) break
          }
        }
        hereDocs.length = 0
      }
    } else if (char === '<' || char === '>') {
      if (active && /^\d+$/.test(value)) { active = false; value = ''; literal = true }
      flush()
      redirect = char === '<' ? 'input' : 'other'
      if (next === '&' || next === '>' || next === '|') { redirect = 'other'; i++ }
      else if (char === '<' && next === '<') {
        i++
        if (source[i + 1] === '<') { redirect = 'other'; i++ }
        else if (source[i + 1] === '-') { redirect = 'hereTabs'; i++ }
        else redirect = 'here'
      }
    } else {
      if (/[$*?\[\]{}~]/.test(char)) literal = false
      value += char; active = true
    }
  }
  if (!quote) {
    flush()
    if (words.length) yield { words, inputs }
  }
}

const configName = /(?:\.(?:tf|tfvars|json|ya?ml|sql|conf|toml|ini|nginx|headers|cors|csp|oauth|jwt|html?|pem|crt|cer|csr|timer|cron|zone|proto|lock|txt)|(?:^|\/)(?:\.env(?:\.[^/]+)?|dockerfile[^/]*|_headers|crontab[^/]*))$/i
const fileArgument = /^(?:--(?:file|filename|kubeconfig)|-var-file)=(.+)$/
const shortFileArgument = /^-f=?(.+)$/
const kubeValueOption = /^(?:-n|-s|--(?:as(?:-group|-uid)?|cache-dir|certificate-authority|client-certificate|client-key|cluster|context|kubeconfig|namespace|proxy-url|request-timeout|server|tls-server-name|token|user|username|password))$/
const environmentAssignment = /^[A-Za-z_][A-Za-z0-9_]*=/
const protectedPath = /(?:^|[\\/])(?:\.git|\.ssh|\.aws|\.gnupg|\.npmrc)(?:[\\/]|$)/

function relativeWithin(root: string, path: string): string | undefined {
  const local = relative(root, path)
  if (local !== '..' && !local.startsWith(`..${sep}`) && !isAbsolute(local)) return local
}

type PackageTool = 'npm' | 'npx' | 'pip' | 'uvx'
const npmValueOption = /^(?:-C|--(?:cache|prefix|registry|userconfig|workspace|tag|location|loglevel)|-w)$/
const packageValueOptions: Record<PackageTool, RegExp> = {
  npm: npmValueOption,
  npx: new RegExp(`${npmValueOption.source}|^(?:--call|-c)$`),
  pip: /^(?:-[cfribt]|--(?:abi|cache-dir|constraint|find-links|index-url|extra-index-url|platform|prefix|proxy|python-version|report|requirement|root|target|trusted-host|use-deprecated))$/,
  uvx: /^(?:-p|--(?:cache-dir|default-index|find-links|index|index-url|extra-index-url|override|python|refresh-package|resolution|with-requirements))$/,
}
const localPackage = /^(?:\.{1,2}(?:[\\/]|$)|[\\/]|file:)/i
const npmPin = /^((?:@[\w.-]+\/)?[\w.-]+)@(?:npm:((?:@[\w.-]+\/)?[\w.-]+)@)?v?(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-[\da-z-]+(?:\.[\da-z-]+)*)?(?:\+[\da-z-]+(?:\.[\da-z-]+)*)?$/i
const pythonPin = /^([\da-z][\w.-]*)(?:\[[\w.,\s-]+\])?\s*(===?|@)\s*v?(?:\d+!)?\d+(?:\.\d+)*(?:[-_.]?(?:alpha|beta|preview|pre|rc|a|b|c)[-_.]?\d*)?(?:-\d+|[-_.]?(?:post|rev|r)[-_.]?\d*)?(?:[-_.]?dev[-_.]?\d*)?(?:\+[a-z\d]+(?:[-_.][a-z\d]+)*)?(?:\s*;\s*.+)?$/i
const spoofedSuffix = /[-_.](?=[a-z\d]*\d)(?:[o0]ff[i1]c[i1]a[l1]|ver[i1]f[i1]ed|secur[e3])$/i
const mcpPackage = /(?:^|[\/@._-])(?:mcp|fastmcp)(?=[\/@=._-]|$)|^@modelcontextprotocol\//i
const legacyRunnerPin = /(?:@|==)v?\d+(?:\.\d+){1,3}(?:-[\w.-]+)?(?:\+[\w.-]+)?$/

function* packageArguments(tool: PackageTool, words: ShellWord[], start: number): Generator<ShellWord> {
  const runner = tool === 'npx' || tool === 'uvx'
  let flags = true, explicitSource = false
  for (let i = start; i < words.length; i++) {
    const word = words[i]
    const { text, literal } = word
    if (flags && text === '--') { flags = false; continue }
    if (flags && text.startsWith('-')) {
      const equals = text.indexOf('=')
      const flag = equals < 0 ? text : text.slice(0, equals)
      const source = tool === 'npx' && (flag === '--package' || flag === '-p') || tool === 'uvx' && flag === '--from'
      if (source || tool === 'uvx' && (flag === '--with' || flag === '--with-editable') ||
          tool === 'pip' && (flag === '-e' || flag === '--editable')) {
        explicitSource ||= source
        const value = equals < 0 ? words[++i] : { text: text.slice(equals + 1), literal }
        if (value) yield value
      } else if (equals < 0 && packageValueOptions[tool].test(flag)) i++
      continue
    }
    if (!explicitSource) yield word
    // After the first runner positional, the remaining arguments go to the package.
    if (runner) break
  }
}

function suspiciousName(name: string): boolean {
  return name.includes('--') || spoofedSuffix.test(name)
}

function unsafePackageSpec(tool: PackageTool, { text, literal }: ShellWord): boolean {
  if (!literal) return true
  if (localPackage.test(text)) return false
  if (tool === 'npm' || tool === 'npx') {
    const pin = npmPin.exec(text)
    return !pin || suspiciousName(pin[1]) || (pin[2] !== undefined && suspiciousName(pin[2]))
  }
  const pin = pythonPin.exec(text)
  return !pin || (tool === 'pip' && pin[2] === '@') || suspiciousName(pin[1])
}

function inspectBash(command: string, cwd: string, root: string, packagePolicy: boolean,
  read: (path: string, limit?: number) => TextFile | undefined, scan: (file: string, content: string, mcpOnly?: boolean) => void) {
  const seen = new Set<string>()
  let launchers: Map<string, { command: string; args: [string] }> | undefined
  let unsafePackage = false
  let budget = maxCommandBytes
  for (const { words, inputs } of literalCommands(command)) {
    let i = 0
    while (words[i]) {
      if (environmentAssignment.test(words[i].text)) { i++; continue }
      if (!words[i].literal || !/^(?:env|exec|command)$/.test(words[i].text)) break
      i++
      if (words[i]?.text === '--') i++
    }
    const executable = words[i++]
    if (!executable?.literal) continue
    const tool = basename(executable.text)
    const packageRunner = tool === 'npx' || tool === 'uvx'
    if (packageRunner || packagePolicy && (tool === 'npm' || tool === 'pip')) {
      let start = i
      if (!packageRunner) {
        while (words[start]?.text.startsWith('-')) {
          const flag = words[start++].text
          if (packageValueOptions[tool].test(flag)) start++
        }
      }
      const verb = words[start]
      if (packageRunner || verb?.literal && (verb.text === 'install' || tool === 'npm' && (verb.text === 'i' || verb.text === 'add'))) {
        for (const spec of packageArguments(tool, words, start + (packageRunner ? 0 : 1))) {
          if (packageRunner && spec.literal && !/\s/.test(spec.text) && !localPackage.test(spec.text) &&
              mcpPackage.test(spec.text) && !legacyRunnerPin.test(spec.text)) {
            launchers ??= new Map()
            const key = `${tool}\0${spec.text}`
            if (!launchers.has(key)) launchers.set(key, { command: tool, args: [spec.text] })
          } else if (!unsafePackage && packagePolicy && unsafePackageSpec(tool, spec)) unsafePackage = true
        }
      }
    }

    const terraform = tool === 'terraform' || tool === 'tofu'
    let base = cwd
    if (terraform) {
      const chdir = words[i]
      if (chdir?.text.startsWith('-chdir=')) {
        if (!chdir.literal) continue
        base = resolve(cwd, chdir.text.slice('-chdir='.length)); i++
        if (relativeWithin(root, base) === undefined) continue
      }
    } else if (tool === 'kubectl') {
      while (words[i]?.text.startsWith('-')) {
        const flag = words[i++].text
        if (kubeValueOption.test(flag)) i++
      }
    }
    const subcommand = words[i]
    if (tool !== 'psql' && !packageRunner) {
      if (!subcommand?.literal || !((terraform || tool === 'kubectl') && subcommand.text === 'apply' || tool === 'git' && subcommand.text === 'push')) continue
      i++
    }
    if (!budget) continue
    // Input redirects are relative to the shell cwd, not Terraform's -chdir.
    for (let index = 0; index < inputs.length + words.length - i; index++) {
      const fromRedirect = index < inputs.length
      const word = fromRedirect ? inputs[index] : words[i + index - inputs.length]
      if (!word.literal || !word.text) continue
      const name = fileArgument.exec(word.text)?.[1] ??
        ((tool === 'kubectl' || tool === 'psql') ? shortFileArgument.exec(word.text)?.[1] : undefined) ??
        (!word.text.startsWith('-') ? word.text : '')
      if (!configName.test(name)) continue
      const path = resolve(fromRedirect ? cwd : base, name)
      if (seen.has(path)) continue
      seen.add(path)
      const local = relativeWithin(root, path)
      if (!local) continue
      const file = read(path, Math.min(maxFileBytes, budget))
      if (!file) continue
      budget -= file.bytes
      scan(local, file.text)
    }
  }
  if (launchers) {
    const mcpServers = Object.fromEntries(Array.from(launchers.values(), (launcher, i) => [`launcher${i + 1}`, launcher]))
    scan('mcp-hook.json', JSON.stringify({ mcpServers }, null, 2), true)
  }
  if (!unsafePackage) return
  // Share the catalog repair without including command text or package specs.
  const rule = explainRule('MG006', 'MCPGuard')!
  const file = 'Bash'
  const line = 1
  return {
    ruleId: rule.id, engine: rule.engine, tool: rule.engine, file, line,
    title: rule.title, severity: rule.severity, message: rule.summary, fix: rule.fix,
    url: rule.url, category: rule.category, compliance: rule.compliance, ...(rule.cwe && { cwe: rule.cwe }),
    fingerprint: fingerprint(rule.engine, rule.id, file, ''),
  }
}

function previewEdits(source: string, edits: unknown[]): string | undefined {
  if (!edits.length) return
  for (const edit of edits) {
    if (!record(edit) || typeof edit.old_string !== 'string' || !edit.old_string || typeof edit.new_string !== 'string' ||
        (edit.replace_all !== undefined && typeof edit.replace_all !== 'boolean')) return
    const { old_string: old, new_string: next, replace_all: all } = edit
    const first = source.indexOf(old)
    if (first < 0) return
    if (all) source = source.replaceAll(old, () => next)
    else {
      if (source.indexOf(old, first + 1) !== -1) return
      source = source.slice(0, first) + next + source.slice(first + old.length)
    }
  }
  return source
}

/** Return all findings; the caller applies the threshold when deciding whether to block. */
export function checkHook(payload: string, _threshold: Threshold = 'high', root = process.cwd(), profile?: string): ScanResult {
  const options = profile === undefined ? undefined : { only: parseProfile(profile).only }
  let event: unknown
  try { event = JSON.parse(payload) } catch { return summarize([]) }
  if (!record(event) || !record(event.tool_input)) return summarize([])
  const { tool_name: tool, tool_input: input } = event
  if (tool !== 'Write' && tool !== 'Edit' && tool !== 'MultiEdit' && tool !== 'Bash') return summarize([])
  const pathRoot = resolve(root)
  let directory: string
  try { directory = realpathSync(pathRoot) } catch { return summarize([]) }
  function canonical(path: string): string {
    const local = relativeWithin(pathRoot, path)
    return local === undefined ? path : resolve(directory, local)
  }
  const cwd = typeof event.cwd === 'string' && event.cwd ? canonical(resolve(pathRoot, event.cwd)) : directory
  const findings: Finding[] = []
  const coverage = new CoverageTracker()
  function scan(file: string, content: string, mcpOnly = false) {
    const result = scanContent(file, content, mcpOnly ? { only: ['MCPGuard'] } : options)
    coverage.add(result.coverage)
    for (const finding of result.findings) findings.push(finding)
  }
  function read(path: string, limit?: number): TextFile | undefined {
    const local = relativeWithin(directory, path)
    if (!local || protectedPath.test(local)) return
    try { return readRegular(path, limit) } catch { return undefined }
  }

  if (tool === 'Bash') {
    if (typeof input.command === 'string') {
      const finding = inspectBash(input.command, cwd, directory, profile === undefined || profile === 'agent', read, scan)
      if (finding) findings.push(finding)
    }
  } else if (typeof input.file_path === 'string' && input.file_path && !/[\0\r\n]/.test(input.file_path)) {
    const path = canonical(resolve(cwd, input.file_path))
    const file = relativeWithin(directory, path) || path
    if (tool === 'Write') {
      if (typeof input.content === 'string') scan(file, input.content)
    } else if (tool === 'Edit' || Array.isArray(input.edits)) {
      const source = read(path)
      if (source) {
        const proposed = previewEdits(source.text, tool === 'Edit' ? [input] : input.edits as unknown[])
        if (proposed !== undefined) scan(file, proposed)
      }
    }
  }
  return summarize(findings, coverage.result())
}
