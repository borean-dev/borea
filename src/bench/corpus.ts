import { appCases } from './app-cases.ts'
import { infraCases } from './infra-cases.ts'
import { secretCases } from './secret-cases.ts'
import { skillCases } from './skill-cases.ts'
import { supplyCases } from './supply-cases.ts'
import { expandPairs } from './model.ts'

export const auditDate = '2026-12-21T00:00:00.000Z'

export const corpus = expandPairs([...infraCases, ...appCases, ...skillCases, ...supplyCases, ...secretCases])
