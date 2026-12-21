import { traditionalComplianceFrameworks, type ComplianceFramework } from './compliance.ts'
import { engineNames, type EngineName } from './engines.ts'
import type { Threshold } from './types.ts'

interface Profile {
  only: readonly EngineName[]
  threshold?: Threshold
  compliance?: readonly ComplianceFramework[]
}

export const profiles = {
  fast: {
    only: ['GHALint', 'SGBrake', 'S3Guard', 'IAMLeast', 'PlanBrake', 'KubeGate', 'RBACLint', 'NetPolSim', 'DDLWatch', 'PGSec', 'MCPGuard', 'LLMGate', 'SkillGuard', 'NginxSec', 'EnvGuard', 'SecretGuard'],
    threshold: 'high',
  },
  agent: {
    only: ['MCPGuard', 'LLMGate', 'SkillGuard', 'GHALint', 'EnvGuard', 'LicGuard', 'WebhookSec', 'SecretGuard'],
    threshold: 'high',
  },
  compliance: { only: engineNames, compliance: traditionalComplianceFrameworks },
  strict: { only: engineNames, threshold: 'low' },
} as const satisfies Record<string, Profile>

export const profileNames = Object.keys(profiles) as readonly (keyof typeof profiles)[]

export function parseProfile(value: string): Profile {
  if (!Object.hasOwn(profiles, value)) throw Error(`Choose --profile ${profileNames.join('|')}.`)
  return profiles[value as keyof typeof profiles]
}
