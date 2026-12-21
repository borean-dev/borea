import { createHmac, timingSafeEqual } from 'node:crypto'

export function resolveKey(value: string | undefined, label: string): string | undefined {
  if (value === undefined) return
  if (value.startsWith('env:')) {
    const name = value.slice(4)
    if (!/^[A-Za-z_]\w*$/.test(name)) throw Error(`Invalid ${label} environment reference.`)
    value = process.env[name]
  }
  if (!value?.trim()) throw Error(`The ${label} is missing or empty.`)
  return value
}

// The wire format is compact JSON, in the producer's field order, without the signature.
function signatureBytes(record: object, key: string) {
  return createHmac('sha256', key).update(JSON.stringify(record)).digest()
}

export function hmac(record: object, key: string): string {
  return signatureBytes(record, key).toString('hex')
}

export function verifyHmac(record: object, signature: unknown, key: string): boolean {
  const match = typeof signature === 'string' && /^(?:sha256=)?([a-f0-9]{64})$/i.exec(signature)
  return !!match && timingSafeEqual(Buffer.from(match[1], 'hex'), signatureBytes(record, key))
}
