// Read only definite-length DER: RSAPublicKey, or an SPKI wrapping one.
export function rsaBits(value: string): number | undefined {
  const text = value.replace(/\s/g, '')
  if (!text || text.length > 16384) return
  let der: string
  try { der = atob(text) } catch { return }
  let pos = 0, end = der.length
  function enter(tag: number) {
    if (der.charCodeAt(pos++) !== tag || pos >= end) return false
    let len = der.charCodeAt(pos++)
    if (len >= 128) {
      const size = len - 128
      if (!size || size > 3 || pos + size > end) return false
      len = 0
      for (let i = 0; i < size; i++) len = len * 256 + der.charCodeAt(pos++)
    }
    if (!len || pos + len > end) return false
    end = pos + len
    return true
  }
  if (!enter(48) || end !== der.length) return
  if (der.charCodeAt(pos) === 48) {
    const outer = end
    if (!enter(48) || !der.startsWith('\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01', pos)) return
    pos = end
    end = outer
    if (!enter(3) || der.charCodeAt(pos++) !== 0 || !enter(48)) return
  }
  const sequence = end
  if (!enter(2)) return
  while (pos < end && der.charCodeAt(pos) === 0) pos++
  if (pos === end) return
  const bits = (end - pos - 1) * 8 + 32 - Math.clz32(der.charCodeAt(pos))
  pos = end
  end = sequence
  if (enter(2) && end === sequence) return bits
}
