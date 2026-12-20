import { InputError } from './spdx';

export const files = [
  'package-lock.json',
  'package.json',
  'bun.lock',
  'pnpm-lock.yaml',
  'yarn.lock',
  'Cargo.lock',
  'requirements.txt',
];
export interface Component {
  name: string;
  version: string;
  license: string;
  dependencies: number[];
}
export interface Graph {
  name: string;
  ecosystem: 'npm' | 'cargo' | 'pypi';
  packages: Component[];
  roots: number[];
}
// Values below are untrusted JSON or scalar maps from a lockfile, never executable YAML.
type Dict = Record<string, unknown>;
function map(v: unknown): Dict {
  if (!v || typeof v !== 'object' || Array.isArray(v))
    throw new InputError('Expected a lockfile mapping');
  return v as Dict;
}
function field(v: unknown) {
  if (typeof v !== 'string' || !v.trim() || v.length > 1024 || /[\x00-\x1f\x7f]/.test(v))
    throw new InputError('Invalid package field');
  return v.trim();
}
function deps(pkg: Dict, dev = false) {
  return {
    ...map(pkg.dependencies ?? {}),
    ...(dev ? map(pkg.devDependencies ?? {}) : {}),
    ...map(pkg.optionalDependencies ?? {}),
  };
}
function split(spec: string) {
  const at = spec.indexOf('@', 1);
  return at < 0 ? [spec, ''] : [spec.slice(0, at), spec.slice(at + 1)];
}
function unquote(s: string) {
  return s.trim().replace(/^(['"])(.*)\1$/, '$2');
}
// Indentation mappings and one-line flow maps used by pnpm, plus Yarn classic's space separator.
function mappings(text: string, yarn: boolean) {
  const root: Dict = Object.create(null),
    stack = [{ level: -1, obj: root }];
  for (const line of text.split(/\r?\n/)) {
    const value = line.trimStart();
    if (!value || value.startsWith('#') || value.startsWith('- ') || value === '---') continue;
    const level = line.length - value.length;
    while (stack.at(-1)!.level >= level) stack.pop();
    const parent = stack.at(-1)!.obj;
    const m = /^(.+?):(?:\s+(.*)|$)/.exec(value) ?? (yarn ? /^("[^"]+"|\S+)\s+(.+)$/.exec(value) : null);
    if (!m) continue;
    const k = yarn && level === 0 ? m[1] : unquote(m[1]),
      v = m[2]?.trim();
    if (!v) {
      const obj = Object.create(null);
      parent[k] = obj;
      stack.push({ level, obj });
    } else if (v.startsWith('{') && v.endsWith('}')) {
      const obj = (parent[k] = Object.create(null));
      for (const pair of v.slice(1, -1).split(',')) {
        const j = pair.indexOf(':');
        if (j > 0) obj[unquote(pair.slice(0, j))] = unquote(pair.slice(j + 1));
      }
    } else parent[k] = unquote(v.replace(/\s+#.*$/, ''));
  }
  return root;
}
function parseJSON(text: string, jsonc: boolean) {
  if (jsonc)
    text = text
      .replace(/"(?:[^"\\]|\\.)*"|\/\/[^\n\r]*|\/\*[\s\S]*?\*\//g, (s) => (s.startsWith('"') ? s : ' '))
      .replace(/"(?:[^"\\]|\\.)*"|,(?=\s*[}\]])/g, (s) => (s === ',' ? '' : s));
  try {
    return map(JSON.parse(text));
  } catch {
    throw new InputError('Invalid lockfile JSON');
  }
}
export function lockfile(filename: string, source: string, metadata: unknown = {}): Graph {
  if (
    !files.includes(filename) ||
    typeof source !== 'string' ||
    !source.trim() ||
    source.length > 5_000_000
  )
    throw new InputError('Provide a supported non-empty lockfile up to 5 MB');
  const meta = map(metadata),
    packages: Component[] = [],
    index = new Map<string, number>(),
    roots = new Set<number>();
  const text = source.trimStart();
  const graph: Graph = { name: 'project', ecosystem: 'npm', packages, roots: [] };
  function add(key: string, rawName: unknown, rawVersion: unknown, license?: unknown) {
    if (packages.length >= 25000) throw new InputError('Limit: 25,000 packages');
    const name = field(rawName),
      version = field(rawVersion || 'unknown');
    const id = `${name}@${version}`;
    if (typeof license === 'object' && license) license = map(license).type;
    const declared = license || (Object.hasOwn(meta, id) ? meta[id] : undefined) || 'NOASSERTION';
    index.set(key, packages.length);
    return packages.push({ name, version, license: field(declared), dependencies: [] }) - 1;
  }
  function link(from: number | undefined, to: number) {
    if (from === undefined) roots.add(to);
    else if (from !== to) packages[from].dependencies.push(to);
  }
  function missing(name: string, version: string) {
    const key = `?${name}@${version}`;
    return index.get(key) ?? add(key, name, version);
  }
  if (filename === 'Cargo.lock') {
    graph.ecosystem = 'cargo';
    const blocks = text.split(/^\[\[package\]\]\s*$/m).slice(1);
    for (const block of blocks) {
      const get = (key: string) => new RegExp(`^${key}\\s*=\\s*"([^"]+)"`, 'm').exec(block)?.[1] ?? '';
      const name = get('name'),
        version = get('version');
      const i = add(`${name} ${version}`, name, version, get('license'));
      index.set(name, i);
    }
    blocks.forEach((block, i) => {
      for (const [, spec] of block
        .match(/^dependencies\s*=\s*\[([^\]]*)\]/m)?.[1]
        .matchAll(/"([^"]+)"/g) ?? []) {
        const [name, v] = spec.split(' ');
        link(i, index.get(v ? `${name} ${v}` : name) ?? missing(name, v));
      }
    });
  } else if (filename === 'requirements.txt') {
    graph.ecosystem = 'pypi';
    for (const line of text.split(/\r?\n/)) {
      if (!line.trim() || /^\s*#/.test(line)) continue;
      const m = /^\s*([\w.-]+)(?:\[[^\]]+\])?\s*((?:[<>=!~]+)[^;#\s]+)?\s*(?:;[^#]*)?(?:#(.*))?$/.exec(
        line,
      );
      if (!m) throw new InputError('Unsupported requirement; provide package metadata lines');
      const name = m[1].toLowerCase().replace(/[-_.]+/g, '-');
      link(
        undefined,
        add(name, name, m[2]?.replace(/^==/, '') ?? 'unknown', /license\s*[:=]\s*(.*)/i.exec(m[3])?.[1]),
      );
    }
  } else if (filename === 'pnpm-lock.yaml' || filename === 'yarn.lock') {
    const yarn = filename === 'yarn.lock',
      doc = mappings(text, yarn);
    const declarations = map(doc.packages ?? {}),
      rows = map(yarn ? doc : (doc.snapshots ?? doc.packages)),
      edges = new Map<number, Dict>();
    for (const [key, val] of Object.entries(rows)) {
      if (key === '__metadata') continue;
      const row = map(val),
        selectors = yarn
          ? key.split(/,\s*/).map(unquote)
          : [key.replace(/^\//, '').replace(/^((?:@[^/]+\/)?[^/@]+)\//, '$1@')];
      const [name, range] = split(selectors[0]);
      const v = field(row.version ?? range.split('(')[0]);
      const pkg = map(declarations[key] ?? declarations[`${name}@${v}`] ?? {});
      const i = add(selectors[0], name, v, row.license ?? pkg.license);
      for (const selector of selectors) index.set(selector, i);
      edges.set(i, deps(row));
    }
    function resolve(from: number | undefined, values: Dict) {
      for (const [name, val] of Object.entries(values)) {
        const v = field(typeof val === 'string' ? val : map(val).version);
        const target =
          index.get(`${name}@${v}`) ?? index.get(`${name}@npm:${v}`) ?? index.get(v.replace(/^\//, ''));
        link(from, target ?? missing(name, v));
      }
    }
    for (const [i, d] of edges) resolve(i, d);
    if (!yarn)
      for (const importer of Object.values(map(doc.importers ?? { root: doc })))
        resolve(undefined, deps(map(importer), true));
  } else {
    const bun = filename === 'bun.lock',
      doc = parseJSON(text, bun),
      manifest = filename === 'package.json';
    const table = map(manifest ? {} : doc.packages),
      root = map(manifest ? doc : bun ? (map(doc.workspaces ?? {})[''] ?? {}) : (table[''] ?? {}));
    if (!manifest && !bun && doc.lockfileVersion !== 2 && doc.lockfileVersion !== 3)
      throw new InputError('Expected package-lock v2 or v3');
    graph.name = field(root.name || doc.name || 'project');
    const pending = new Map<string, Dict>(),
      aliases = new Map<string, string>();
    for (const [path, value] of Object.entries(table)) {
      if (!path) continue;
      const tuple = bun && Array.isArray(value) ? value : undefined;
      if (bun && !tuple) throw new InputError('Invalid Bun package entry');
      const row = map(tuple ? (tuple[2] ?? {}) : value);
      if (path.length > 4096 || path.split('/').length > 512)
        throw new InputError('Package path exceeds limit');
      if (row.link) {
        aliases.set(path, field(row.resolved));
        continue;
      }
      const [name, v] = tuple
        ? split(field(tuple[0]))
        : [row.name || path.split('node_modules/').at(-1), row.version];
      add(path, name, v, row.license);
      pending.set(path, deps(row));
    }
    const rootDeps = manifest
      ? { ...map(root.peerDependencies ?? {}), ...deps(root, true) }
      : deps(root, true);
    pending.set('', rootDeps);
    for (const [path, dependencies] of pending) {
      for (const [name, spec] of Object.entries(dependencies)) {
        let base = path,
          to: number | undefined;
        while (true) {
          const key = (base ? base + '/' : '') + (bun ? '' : 'node_modules/') + name;
          to = index.get(aliases.get(key) ?? key);
          if (to !== undefined || !base) break;
          const cut = bun ? base.lastIndexOf('/') : base.lastIndexOf('/node_modules/');
          base = cut < 0 ? '' : base.slice(0, cut);
        }
        if (to === undefined && manifest) to = add(name, name, field(spec));
        link(index.get(path), to ?? missing(name, field(spec)));
      }
    }
  }
  if (!packages.length && !['package.json', 'package-lock.json', 'bun.lock'].includes(filename))
    throw new InputError('No package entries found');
  // Without importer metadata (e.g. Yarn), trace from observed graph sources only.
  const children = new Set<number>();
  for (const pkg of packages) {
    pkg.dependencies = [...new Set(pkg.dependencies)].sort((a, b) => a - b);
    for (const d of pkg.dependencies) children.add(d);
  }
  if (!roots.size) for (let i = 0; i < packages.length; i++) if (!children.has(i)) roots.add(i);
  graph.roots = [...roots].sort((a, b) => a - b);
  return graph;
}
