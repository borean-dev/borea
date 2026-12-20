// Return version-independent coordinates for conflict checks, not just the name.
export function parsePurl(input: string) {
  const match = /^pkg:([a-z][a-z0-9.+-]*)\/([^?#]+)(?:\?([^#]+))?(?:#([^#]+))?$/.exec(input)
  if (!match || /[\s\\\x00-\x1f\x7f]/.test(input)) return null
  const [,type,path,query,fragment] = match
  const [location,version,...rest] = path.split('@')
  if (rest.length || version === '' || version?.includes('/')) return null
  try {
    const parts = location.split('/').map(decodeURIComponent)
    if (parts.some(p => !p.trim() || p === '.' || p === '..' || p.includes('/'))) return null
    const keys = new Set<string>()
    const qualifiers: string[] = []
    if (query) for (const entry of query.split('&')) {
      const pair = /^([A-Za-z_][\w.-]*)=(.+)$/.exec(entry)
      if (!pair) return null
      const key = pair[1].toLowerCase()
      if (keys.has(key)) return null
      keys.add(key)
      qualifiers.push(key + '=' + encodeURIComponent(decodeURIComponent(pair[2])))
    }
    const subpath = fragment?.split('/').map(decodeURIComponent) ?? []
    if (subpath.some(p => !p || p === '.' || p === '..' || p.includes('/'))) return null
    const coordinate = `pkg:${type}/${parts.map(encodeURIComponent).join('/')}` +
      (query ? '?' + qualifiers.sort().join('&') : '') + (fragment ? '#' + subpath.map(encodeURIComponent).join('/') : '')
    return { coordinate, version: version ? decodeURIComponent(version) : '' }
  } catch { return null } // invalid percent escapes or UTF-8
}
export const validPurl = (value: string) => parsePurl(value) !== null
