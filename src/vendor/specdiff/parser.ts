import { parseYaml } from './yaml.ts';

export type Obj = Record<string, unknown>;
export function isObject(value: unknown): value is Obj {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}
export function object(value: unknown = {}): Obj {
  if (!isObject(value)) throw new Error('Expected an OpenAPI mapping');
  return value;
}
export function list(value: unknown = []): unknown[] {
  if (!Array.isArray(value)) throw new Error('Expected an OpenAPI sequence');
  return value;
}
export function parseOpenAPI(source: unknown) {
  let doc = source;
  if (typeof source === 'string') {
    if (source.length > 5_000_000) throw new Error('Document too large');
    const text = source.trimStart();
    if (text.startsWith('{')) {
      try { doc = JSON.parse(text); } catch { doc = parseYaml(text); }
    } else doc = parseYaml(text);
  }
  const root = object(doc);
  if (typeof root.openapi !== 'string' || !/^3\.[01]\.\d+$/.test(root.openapi)) throw new Error('Expected OpenAPI 3.0.x or 3.1.x');
  if (!isObject(root.paths) && !(root.openapi.startsWith('3.1.') && (isObject(root.webhooks) || isObject(root.components)))) throw new Error('Expected OpenAPI paths');
  return root;
}

// Resolve one edge at a time. Returning the original node preserves identity on back edges.
export function resolver(root: Obj) {
  const cache = new WeakMap<Obj, Obj>();
  const pending = new Set<Obj>();
  function resolve(value: unknown): Obj {
    const node = object(value);
    if (node.$ref === undefined) return node;
    const cached = cache.get(node);
    if (cached) return cached;
    if (pending.has(node)) throw new Error('Circular reference without a concrete target');
    if (pending.size > 120) throw new Error('Reference chain too deep');
    const ref = node.$ref;
    if (typeof ref !== 'string' || !ref.startsWith('#/')) throw new Error('Only local JSON Pointer references are supported');
    let target: unknown = root;
    for (const part of decodeURIComponent(ref.slice(2)).split('/')) {
      const key = part.replace(/~1/g, '/').replace(/~0/g, '~');
      if (!target || typeof target !== 'object' || !Object.hasOwn(target, key)) throw new Error('Unresolved local reference');
      target = Reflect.get(target, key);
    }
    pending.add(node);
    let result = resolve(target);
    if (Object.keys(node).length > 1) {
      const { $ref, ...siblings } = node;
      result = { ...result, ...siblings };
    }
    pending.delete(node);
    cache.set(node, result);
    return result;
  }
  return resolve;
}
