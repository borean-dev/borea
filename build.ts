import { chmod, mkdir } from 'node:fs/promises'
import { join } from 'node:path'
import { VERSION } from './src/core/version.ts'

const root = import.meta.dir
const dist = join(root, 'dist')
const browserImports = new Bun.Transpiler({ loader: 'js' })
const { GITHUB_REPOSITORY, GITHUB_REF, GITHUB_SHA } = process.env
const release = GITHUB_REPOSITORY === 'borean-dev/borea' && GITHUB_REF === `refs/tags/v${VERSION}` &&
  GITHUB_SHA && /^[0-9a-f]{40}$/.test(GITHUB_SHA)
await mkdir(dist, { recursive: true })

for (const [name, entry, target] of [
  ['core', 'src/core/index.ts', 'browser'],
  ['cli', 'src/cli.ts', 'node'],
  ['action', 'action.ts', 'node'],
] as const) {
  const build = await Bun.build({ entrypoints: [join(root, entry)], target, format: 'esm', minify: true,
    define: name === 'cli' && release ? { BOREA_ACTION_SHA: JSON.stringify(GITHUB_SHA) } : undefined })
  if (!build.success) throw new Error(`Failed to build ${name}:\n${build.logs.join('\n')}`)
  const bundle = await build.outputs[0].text()
  if (target === 'browser') {
    const imports = browserImports.scanImports(bundle)
    if (imports.length) throw Error(`Browser core must be self-contained; imports: ${imports.map(reference => reference.path).join(', ')}`)
  }
  const file = join(dist, `${name}.js`)
  await Bun.write(file, name === 'cli' ? `#!/usr/bin/env node\n${bundle.replace(/^#![^\n]*\n/, '')}` : bundle)
  await chmod(file, name === 'cli' ? 0o755 : 0o644)
}
