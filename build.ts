import { mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { stripTypeScriptTypes } from 'node:module'

// Node does not strip TypeScript in installed npm packages.
for (const name of readdirSync('src', { recursive: true, encoding: 'utf8' })) {
  if (!name.endsWith('.ts')) continue
  const target = join('dist', name.replace(/\.ts$/, '.js'))
  mkdirSync(dirname(target), { recursive: true })
  const js = stripTypeScriptTypes(readFileSync(join('src', name), 'utf8'))
  writeFileSync(target, js.replace(/\.ts'$/gm, ".js'"), { mode: name === 'cli.ts' ? 0o755 : 0o644 })
}
