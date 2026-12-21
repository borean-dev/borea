import { execFileSync } from 'node:child_process'
import { mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'

const fleetRoot = resolve(import.meta.dir, '../..')
const vendorRoot = resolve(import.meta.dir, '../src/vendor')

export const ENGINE_SLUGS = [
  'ghalint',
  'sgbrake',
  's3guard',
  'iamleast',
  'planbrake',
  'kubegate',
  'rbaclint',
  'netpolsim',
  'ddlwatch',
  'pgsec',
  'mcpguard',
  'llmgate',
  'nginxsec',
  'webhooksec',
  'cspforge',
  'corsgate',
  'jwtlint',
  'oauthlint',
  'srihash',
  'sbomvuln',
  'licguard',
  'certlint',
  'cronlint',
  'envguard',
  'dmarclint',
  'specdiff',
  'protodiff',
] as const

const skipFiles: Record<string, Set<string>> = {
  webhooksec: new Set(['fixtures.ts']),
  envguard: new Set(['samples.ts']),
}

rmSync(vendorRoot, { recursive: true, force: true })
mkdirSync(vendorRoot, { recursive: true })

let totalFiles = 0
for (const slug of ENGINE_SLUGS) {
  const srcDir = join(fleetRoot, slug, 'src/engine')
  const dstDir = join(vendorRoot, slug)
  mkdirSync(dstDir, { recursive: true })
  const skip = skipFiles[slug] ?? new Set()
  for (const name of readdirSync(srcDir)) {
    if ((!name.endsWith('.ts') && !name.endsWith('.json')) || skip.has(name)) continue
    let content = readFileSync(join(srcDir, name), 'utf8')
    if (slug === 'envguard' && name === 'index.ts') {
      content = content.replace(/^export \{ ruleSamples.*$/gm, '// omitted web catalog re-export')
    }
    writeFileSync(join(dstDir, name), content, 'utf8')
    totalFiles++
  }
}

const patches = ['mcpguard-scan.patch', 'yaml-references.patch', 'llmgate-mcp-inventory.patch', 'kubegate-documents.patch']
execFileSync('git', ['apply', ...patches.map(name => join(import.meta.dir, 'vendor-patches', name))], {
  cwd: resolve(import.meta.dir, '..'),
  stdio: 'inherit',
})

console.log(`Synced ${totalFiles} engine source files across ${ENGINE_SLUGS.length} engines into ${vendorRoot}`)
