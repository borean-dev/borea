import { chmod, mkdir } from 'node:fs/promises'
import { join } from 'node:path'

const root = import.meta.dir
const dist = join(root, 'dist')
const browserImports = new Bun.Transpiler({ loader: 'js' })
await mkdir(dist, { recursive: true })

for (const [name, entry, target] of [
  ['core', 'src/core/index.ts', 'browser'],
  ['cli', 'src/cli.ts', 'node'],
  ['action', 'action.ts', 'node'],
] as const) {
  const build = await Bun.build({ entrypoints: [join(root, entry)], target, format: 'esm', minify: true })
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
