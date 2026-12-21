export const engineInfo = {
  GHALint: ['ghalint', 'ci-cd'],
  SGBrake: ['sgbrake', 'cloud'],
  S3Guard: ['s3guard', 'cloud'],
  IAMLeast: ['iamleast', 'cloud'],
  PlanBrake: ['planbrake', 'cloud'],
  KubeGate: ['kubegate', 'kubernetes'],
  RBACLint: ['rbaclint', 'kubernetes'],
  NetPolSim: ['netpolsim', 'kubernetes'],
  DDLWatch: ['ddlwatch', 'database'],
  PGSec: ['pgsec', 'database'],
  MCPGuard: ['mcpguard', 'ai-mcp'],
  LLMGate: ['llmgate', 'ai-mcp'],
  SkillGuard: ['mcpguard', 'ai-mcp'],
  NginxSec: ['nginxsec', 'appsec'],
  WebhookSec: ['webhooksec', 'appsec'],
  CSPForge: ['cspforge', 'appsec'],
  CORSGate: ['corsgate', 'appsec'],
  JWTLint: ['jwtlint', 'appsec'],
  OAuthLint: ['oauthlint', 'appsec'],
  SRIHash: ['srihash', 'supply-chain'],
  SBOMVuln: ['sbomvuln', 'supply-chain'],
  LicGuard: ['licguard', 'supply-chain'],
  CertLint: ['certlint', 'crypto-dns'],
  CronLint: ['cronlint', 'ci-cd'],
  EnvGuard: ['envguard', 'appsec'],
  SecretGuard: ['secretguard', 'appsec'],
  DMARCLint: ['dmarclint', 'crypto-dns'],
  SpecDiff: ['specdiff', 'contracts'],
  ProtoDiff: ['protodiff', 'contracts'],
} as const

export type EngineName = keyof typeof engineInfo
export const engineNames = Object.keys(engineInfo) as EngineName[]
export const engineUrl = (engine: EngineName): string => `https://${engineInfo[engine][0]}.borean.dev/`

export function parseEngineList(value: string): EngineName[] {
  return [...new Set(value.split(',').map(part => {
    const name = engineNames.find(engine => engine.toLowerCase() === part.trim().toLowerCase())
    if (!name) throw Error(`Unknown engine: ${part.trim() || '(empty)'}. See borea rules.`)
    return name
  }))]
}
