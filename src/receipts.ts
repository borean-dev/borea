import { createHash, createHmac, randomUUID, timingSafeEqual } from 'node:crypto'
import { appendFileSync, constants, createReadStream } from 'node:fs'
import { redactSecrets } from './core/adapters/secret.ts'
import { VERSION } from './core/version.ts'
import { receiptPublisher } from './governance-client.ts'
import { frames } from './mcp.ts'
import { canonical } from './vendor/mcpguard/index.ts'
import { object } from './vendor/mcpguard/source.ts'

export interface ReceiptOptions {
  receipts?: string
  receiptKey?: string
  pushReceipts?: string
  token?: string
}

const outcomes = ['allowed', 'blocked_drift', 'blocked_injection', 'blocked_taint'] as const
export type Outcome = typeof outcomes[number]

function keyFrom(value = process.env.BOREA_RECEIPT_KEY) {
  if (value === undefined) return
  if (value.startsWith('env:')) {
    const name = value.slice(4)
    if (!/^[A-Za-z_]\w*$/.test(name)) throw Error('Invalid receipt key environment reference.')
    value = process.env[name]
  }
  if (!value?.trim()) throw Error('The receipt key is missing or empty.')
  return value
}

// Only protocol identifiers may enter a receipt, never a URL, command or argument.
export function safeName(value: string) {
  return /^[\w.:-]{1,256}$/.test(value) && redactSecrets(value) === value ? value : '[redacted]'
}

function sign(record: object, key: string) {
  return createHmac('sha256', key).update(JSON.stringify(record)).digest()
}

export function createRecorder(options: ReceiptOptions) {
  const key = keyFrom(options.receiptKey)
  if (options.receipts === '') throw Error('Specify a receipt file.')
  if (options.token !== undefined && !options.pushReceipts) throw Error('Use --token with --push-receipts.')
  const push = options.pushReceipts === undefined ? undefined : receiptPublisher(options.pushReceipts, options.token)
  const sessionId = randomUUID()
  return async (server: string, tool: string, args: unknown, outcome: Outcome, ruleIds: string[], causalPath: string[]) => {
    if (!options.receipts && !push) return
    const argsSha256 = createHash('sha256').update(canonical(args)).digest('hex')
    const record = { id: randomUUID(), timestamp: new Date().toISOString(), sessionId, version: VERSION,
      server: safeName(server), tool: safeName(tool), outcome, ruleIds, causalPath, argsSha256 }
    const line = JSON.stringify(key ? { ...record, signature: sign(record, key).toString('hex') } : record)
    if (options.receipts) {
      appendFileSync(options.receipts, `${line}\n`, { mode: 0o600,
        flag: constants.O_APPEND | constants.O_CREAT | constants.O_WRONLY | constants.O_NOFOLLOW })
    }
    await push?.(line)
  }
}

const digest = /^[a-f0-9]{64}$/
const uuid = /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/
function validLine(line: string, key: string) {
  const value = JSON.parse(line)
  // Verify the exact emitted encoding too: JSON.parse alone accepts duplicate keys.
  if (!object(value) || JSON.stringify(value) !== line) return false
  const { signature, ...record } = value
  if (typeof signature !== 'string' || !digest.test(signature) || Object.keys(record).length !== 10 ||
      record.version !== VERSION || typeof record.id !== 'string' || !uuid.test(record.id) ||
      typeof record.sessionId !== 'string' || !uuid.test(record.sessionId) || typeof record.timestamp !== 'string' ||
      new Date(record.timestamp).toISOString() !== record.timestamp || typeof record.argsSha256 !== 'string' || !digest.test(record.argsSha256) ||
      typeof record.server !== 'string' || typeof record.tool !== 'string' || !outcomes.some(name => name === record.outcome) ||
      ![record.ruleIds, record.causalPath].every(list => Array.isArray(list) && list.every(s => typeof s === 'string'))) return false
  return timingSafeEqual(Buffer.from(signature, 'hex'), sign(record, key))
}

export async function verifyReceipts(file: string, receiptKey?: string): Promise<boolean> {
  const key = keyFrom(receiptKey)
  if (!key) throw Error('Provide --receipt-key or BOREA_RECEIPT_KEY.')
  const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true })
  let any = false
  for await (const frame of frames(createReadStream(file), 64 * 1024)) {
    try {
      if (!frame || !validLine(decoder.decode(frame).replace(/\r$/, ''), key)) return false
    } catch { return false }
    any = true
  }
  return any
}
