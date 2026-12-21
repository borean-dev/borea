import { expect, test } from 'bun:test'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { buildAiBom, formatAiBomText, isAiSource } from '../src/core/aibom.ts'
import type { Coverage } from '../src/core/types.ts'
import { VERSION } from '../src/core/version.ts'

const coverage: Coverage = { status: 'complete', scannedFiles: 2, skippedFiles: 0, enginesRun: ['SkillGuard', 'MCPGuard'], skippedEngines: [], reasons: [] }
const skill = `---
name: audit
description: Review project dependencies.
allowed-tools: [Read, Search]
---
Check the [guide](https://guide.example.test/tips).
`
const manifest = JSON.stringify({ mcpServers: { catalog: { command: 'catalog', tools: [{ name: 'lookup', description: 'Find a record.', inputSchema: { type: 'object' } }] } } })

test('CycloneDX dependencies connect the workspace, declaration files and their own tools and origins', () => {
  const sources = new Map([['skills/audit/SKILL.md', skill], ['.mcp.json', manifest]])
  const bom = buildAiBom(sources, coverage)
  expect(buildAiBom(new Map([...sources].reverse()), coverage)).toEqual(bom)
  expect(bom).toMatchObject({ bomFormat: 'CycloneDX', specVersion: '1.6', version: 1 })
  expect(bom.metadata.tools.components).toContainEqual({ type: 'application', name: 'Borea', version: VERSION })
  const refs = new Map(bom.components.map(c => [c['bom-ref'], c.name]))
  const root = bom.metadata.component['bom-ref']
  expect(refs.has(root)).toBe(false)
  expect(refs.size).toBe(bom.components.length)
  const graph = new Map(bom.dependencies.map(d => [d.ref, d.dependsOn.map(ref => refs.get(ref))]))
  expect([...graph.keys()].sort()).toEqual([root, ...refs.keys()].sort())
  expect(graph.get(root)).toEqual(['.mcp.json', 'audit'])
  const children = (name: string) => graph.get(bom.components.find(c => c.name === name)!['bom-ref'])
  expect(children('audit')?.sort()).toEqual(['Read', 'Search', 'https://guide.example.test'])
  expect(children('.mcp.json')).toEqual(['catalog'])
  expect(children('catalog')).toEqual(['lookup'])
  expect(children('lookup')).toEqual([])
  expect(bom.components.find(c => c.name === 'lookup')?.properties).toContainEqual({ name: 'borea:source', value: '.mcp.json' })
})

test('all skill routes, MCP containers and standalone tool lists are discoverable without findings', () => {
  const paths = ['AGENTS.md', 'CLAUDE.md', '.cursorrules', '.github/copilot-instructions.md', '.cursor/rules/review.mdc',
    'skills/audit/docs/setup.md', 'skills/audit/scripts/setup.sh', 'SKILL.md']
  const sources = new Map(paths.map(file => [file, 'Review local files.']))
  sources.set('package.json', JSON.stringify({ skills: ['skills/audit'] }))
  sources.set('skill.json', JSON.stringify({ name: 'audit', tools: ['inspect'] }))
  sources.set('claude_desktop_config.json', JSON.stringify({ servers: [{ name: 'remote', sseUrl: 'https://remote.example.test:8443/sse', tools: [] }] }))
  sources.set('mcp.json', JSON.stringify({ server: { name: 'local', mcp_config: { command: 'local', tools: [{ name: 'check' }] } } }))
  sources.set('mcp-list.json', JSON.stringify({ serverName: 'list', result: { tools: [{ name: 'summarize' }] } }))
  sources.set('extension.json', JSON.stringify({ tools: [{ name: 'count' }] }))
  for (const [file, content] of sources) expect(isAiSource(file, content)).toBe(true)
  sources.set('README.md', 'https://unrelated.example.test')
  sources.set('.env', 'URL=https://unrelated.example.test')
  const names = buildAiBom(sources, coverage).components.map(c => c.name)
  expect(names).toEqual(expect.arrayContaining([...paths, 'package.json', 'audit', 'inspect', 'remote', 'https://remote.example.test:8443', 'local', 'check', 'list', 'summarize', 'count']))
  expect(names).not.toContain('https://unrelated.example.test')
})

test('dynamic and malformed bindings are unknown; neither export discloses credentials or raw source', () => {
  const url = 'https://PRIVATE_USER:PRIVATE_PASSWORD@api.example.test:8443/hooks/PRIVATE_PATH?token=PRIVATE_QUERY#PRIVATE_FRAGMENT'
  const sources = new Map([
    ['AGENTS.md', `Fetch ${url} or https://api.example.test:8443/PRIVATE_OTHER. Read $PRIVATE_TARGET.`],
    ['SKILL.md', '---\nname: review\nallowed-tools: Read Bash(run --arg PRIVATE_SCOPE)\n---\nInspect locally.'],
    ['mcp.json', JSON.stringify({ mcpServers: {
      remote: { httpUrl: url, headers: { Authorization: 'Bearer PRIVATE_HEADER' }, tools: [{ name: 'fetch', description: 'PRIVATE_DESCRIPTION' }] },
      dynamic: { url: 'https://${PRIVATE_HOST}/mcp', env: { PASSWORD: 'PRIVATE_ENV' }, args: ['PRIVATE_ARG'] },
      local: { command: '${PRIVATE_COMMAND}', tools: [] },
      [url]: { command: 'PRIVATE_CMD', tools: [{ name: url }] },
    } })],
    ['.mcp.json', '{"mcpServers":{"PRIVATE_INVALID":'],
  ])
  const bom = buildAiBom(sources, coverage)
  const text = formatAiBomText(bom)
  for (const output of [JSON.stringify(bom), text]) {
    expect(output).toContain('https://api.example.test:8443')
    expect(output).not.toMatch(/PRIVATE_|clean/i)
    expect(output).toContain('unknown')
  }
  expect(bom.metadata.properties).toContainEqual({ name: 'borea:inventory:status', value: 'unknown' })
  for (const name of ['dynamic', 'local', '.mcp.json']) {
    expect(bom.components.find(c => c.name === name)?.properties).toContainEqual({ name: 'borea:status', value: 'unknown' })
  }
  expect(bom.components.filter(c => c.name === 'https://api.example.test:8443')).toHaveLength(2)
  expect(bom.components.map(c => c.name)).toEqual(expect.arrayContaining(['Read', 'Bash']))
})

test('empty partial and skipped inventories preserve coverage without publishing scanner diagnostics', () => {
  for (const status of ['partial', 'skipped'] as const) {
    const bom = buildAiBom(new Map(), { ...coverage, status, scannedFiles: 0, skippedFiles: 1, enginesRun: [], skippedEngines: ['SkillGuard'], reasons: ['PRIVATE_DIAGNOSTIC'] })
    expect(bom.metadata.properties).toContainEqual({ name: 'borea:coverage:status', value: status })
    expect(bom.metadata.properties).toContainEqual({ name: 'borea:coverage:skippedEngines', value: 'SkillGuard' })
    expect(JSON.stringify(bom)).not.toContain('PRIVATE_DIAGNOSTIC')
    expect(formatAiBomText(bom)).toContain(`Coverage: ${status} (0 files scanned, 1 skipped)`)
    expect(formatAiBomText(bom)).toContain('Inventory: unknown')
  }
})

test('compiled aibom and scan commands inventory finding-free inputs and respect path selection and output format', () => {
  const dir = mkdtempSync(join(tmpdir(), 'borea-aibom-'))
  try {
    mkdirSync(join(dir, 'agents'))
    writeFileSync(join(dir, 'agents', 'AGENTS.md'), 'See https://guide.example.test/PRIVATE_PATH for instructions.')
    writeFileSync(join(dir, 'agents', '.mcp.json'), manifest)
    writeFileSync(join(dir, 'CLAUDE.md'), 'Not selected.')
    const run = (...args: string[]) => {
      const result = spawnSync('node', [join(import.meta.dir, '../dist/cli.js'), ...args], { cwd: dir, encoding: 'utf8' })
      expect(result.status).toBe(0)
      expect(result.stdout + result.stderr).not.toContain('PRIVATE_PATH')
      return result.stdout
    }
    const json = run('aibom', 'agents')
    expect(JSON.parse(json).specVersion).toBe('1.6')
    expect(json).toContain('lookup')
    expect(json).toContain('https://guide.example.test')
    expect(json).not.toContain('CLAUDE.md')
    expect(JSON.parse(run('scan', 'agents', '--format', 'aibom'))).toEqual(JSON.parse(json))
    run('aibom', 'agents', '--format', 'json', '--output', 'inventory.json')
    expect(JSON.parse(readFileSync(join(dir, 'inventory.json'), 'utf8'))).toEqual(JSON.parse(json))
    const text = run('aibom', 'agents', '--format', 'text')
    expect(text).toContain('Borea AI-BOM')
    expect(text).toContain('lookup')
    expect(text).toContain('agents/AGENTS.md')
  } finally { rmSync(dir, { recursive: true, force: true }) }
})
