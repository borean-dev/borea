import { lockfile, type Component, type Graph } from './locks';
import { disclaimer, explain, InputError, policy, type Policy } from './spdx';

export interface Finding extends Component {
  path: string[];
  allowed: boolean;
  reason: string;
  expression?: string;
  exceptionUntil?: string;
}
export interface Report extends Graph {
  filename: string;
  policy: Policy;
  packages: Finding[];
  breakdown: Record<string, number>;
  violations: number[];
  disclaimer: string;
}
export function scan(
  filename: string,
  source: string,
  rules?: unknown,
  metadata?: unknown,
  now = Date.now(),
): Report {
  const p = policy(rules),
    g = lockfile(filename, source, metadata);
  const paths: string[][] = [],
    queue = [...g.roots];
  let budget = 8_000_000;
  function visit(i: number, ancestors: string[]) {
    const pkg = g.packages[i],
      name = `${pkg.name}@${pkg.version}`;
    budget -= name.length + pkg.license.length + ancestors.reduce((n, s) => n + s.length + 1, 0);
    if (budget < 0 || ancestors.length > 512) throw new InputError('Dependency paths exceed scan limit');
    paths[i] = [...ancestors, name];
  }
  for (const i of queue) visit(i, [g.name]);
  for (let k = 0; k < queue.length; k++) {
    const i = queue[k];
    for (const j of g.packages[i].dependencies)
      if (!paths[j]) {
        visit(j, paths[i]);
        queue.push(j);
      }
  }
  const violations: number[] = [],
    breakdown: Record<string, number> = Object.create(null);
  const packages = g.packages.map((pkg, i) => {
    if (!paths[i]) visit(i, []);
    breakdown[pkg.license] = (breakdown[pkg.license] ?? 0) + 1;
    const result = explain(pkg.license, p);
    const approval =
      !result.allowed &&
      p.exceptions.find(
        (a) =>
          a.name === pkg.name &&
          a.version === pkg.version &&
          a.license === pkg.license &&
          Date.parse(a.expires) > now,
      );
    if (approval)
      return {
        ...pkg,
        path: paths[i],
        ...result,
        allowed: true,
        exceptionUntil: approval.expires,
        reason: `Approved until ${approval.expires}: ${result.reason}`,
      };
    if (!result.allowed) violations.push(i);
    return { ...pkg, path: paths[i], ...result };
  });
  return { ...g, filename, packages, breakdown, violations, policy: p, disclaimer };
}
