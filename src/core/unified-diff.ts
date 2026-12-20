function lines(text: string): string[] {
  return text.match(/[^\n]*\n|[^\n]+$/g) ?? []
}

/** A single unified hunk; unchanged prefixes and suffixes are not copied into the report. */
export function unifiedDiff(file: string, before: string, after: string): string {
  if (before === after) return ''
  const oldLines = lines(before), newLines = lines(after)
  let start = 0, oldEnd = oldLines.length, newEnd = newLines.length
  while (start < oldEnd && start < newEnd && oldLines[start] === newLines[start]) start++
  while (start < oldEnd && start < newEnd && oldLines[oldEnd - 1] === newLines[newEnd - 1]) {
    oldEnd--
    newEnd--
  }
  const first = Math.max(0, start - 3)
  const tail = Math.min(3, oldLines.length - oldEnd)
  const oldCount = oldEnd + tail - first, newCount = newEnd + tail - first
  const safeName = /[\t\n\r"\\]/.test(file) ? (prefix: string) => JSON.stringify(`${prefix}/${file}`) : (prefix: string) => `${prefix}/${file}`
  const out = [`--- ${safeName('a')}\n+++ ${safeName('b')}\n`, `@@ -${first + Number(oldCount > 0)},${oldCount} +${first + Number(newCount > 0)},${newCount} @@\n`]
  function push(symbol: string, line: string) {
    out.push(symbol + line)
    if (!line.endsWith('\n')) out.push('\n\\ No newline at end of file\n')
  }
  for (let i = first; i < start; i++) push(' ', oldLines[i])
  for (let i = start; i < oldEnd; i++) push('-', oldLines[i])
  for (let i = start; i < newEnd; i++) push('+', newLines[i])
  for (let i = oldEnd; i < oldEnd + tail; i++) push(' ', oldLines[i])
  return out.join('')
}
