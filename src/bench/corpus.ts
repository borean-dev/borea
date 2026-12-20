import { appCases } from './app-cases.ts'
import { infraCases } from './infra-cases.ts'
import { supplyCases } from './supply-cases.ts'

export const auditDate = '2026-12-20T00:00:00.000Z'

export const corpus = [...infraCases, ...appCases, ...supplyCases].flatMap(({ id, engine, file, vulnerable, hardened, expected, previous }) => [
  { id: `${id}/vulnerable`, engine, file, content: vulnerable, previous, vulnerable: true, expected },
  { id: `${id}/hardened`, engine, file, content: hardened, previous, vulnerable: false, expected: [] },
])
