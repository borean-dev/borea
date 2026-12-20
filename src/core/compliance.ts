import type { EngineName } from './engines.ts'

export const complianceFrameworks = ['soc2', 'iso27001', 'hipaa', 'pci'] as const
export type ComplianceFramework = typeof complianceFrameworks[number]
export type ComplianceControls = Record<ComplianceFramework, string[]>

type Mapping = { readonly [F in ComplianceFramework]: readonly (keyof typeof controlNames[F])[] }

export const frameworkNames: Record<ComplianceFramework, string> = {
  soc2: 'SOC 2', iso27001: 'ISO/IEC 27001:2022', hipaa: 'HIPAA Security Rule', pci: 'PCI DSS 4.0.1',
}

export const controlNames = {
  soc2: {
    'CC6.1': 'Logical access security', 'CC6.3': 'Access changes and least privilege',
    'CC6.6': 'Protection from external threats', 'CC6.7': 'Protection of data transmission and movement',
    'CC7.1': 'Detection of vulnerabilities and configuration changes', 'CC7.2': 'Monitoring for anomalies',
    'CC8.1': 'Change management', 'CC9.2': 'Vendor and business partner risk',
  },
  iso27001: {
    'A.5.15': 'Access control', 'A.5.18': 'Access rights', 'A.5.21': 'Managing information security in the ICT supply chain',
    'A.8.2': 'Privileged access rights', 'A.8.3': 'Information access restriction', 'A.8.5': 'Secure authentication',
    'A.8.8': 'Management of technical vulnerabilities', 'A.8.9': 'Configuration management',
    'A.8.15': 'Logging', 'A.8.16': 'Monitoring activities', 'A.8.20': 'Networks security',
    'A.8.24': 'Use of cryptography', 'A.8.25': 'Secure development life cycle',
    'A.8.28': 'Secure coding', 'A.8.32': 'Change management',
  },
  hipaa: {
    '164.308(a)(1)(ii)(A)': 'Risk analysis', '164.308(a)(1)(ii)(B)': 'Risk management',
    '164.308(a)(4)': 'Information access management', '164.312(a)(1)': 'Access control',
    '164.312(b)': 'Audit controls', '164.312(c)(1)': 'Integrity',
    '164.312(d)': 'Person or entity authentication', '164.312(e)(1)': 'Transmission security',
  },
  pci: {
    '1.2.1': 'Network security control ruleset standards', '1.3.1': 'Inbound network traffic restrictions',
    '1.3.2': 'Outbound network traffic restrictions', '2.2.1': 'Secure system configuration standards',
    '3.5.1': 'Stored PAN unreadability', '4.2.1': 'Strong cryptography for PAN in transit',
    '6.2.4': 'Software engineering for common attacks', '6.3.1': 'Security vulnerability identification and management',
    '6.3.2': 'Inventory of custom software and third-party components',
    '6.4.3': 'Payment page script authorization, integrity, and inventory',
    '6.5.1': 'Production change control', '7.2.1': 'Access control model',
    '7.2.2': 'Least privilege assignments', '8.3.1': 'Authentication factors for user access',
    '10.2.1': 'Active audit logs', '11.6.1': 'Payment page change and tamper detection',
  },
} as const

const access: Mapping = {
  soc2: ['CC6.1', 'CC6.3'], iso27001: ['A.5.15', 'A.5.18', 'A.8.2'], hipaa: ['164.308(a)(4)', '164.312(a)(1)'], pci: ['7.2.1', '7.2.2'],
}
const network: Mapping = {
  soc2: ['CC6.1', 'CC6.6'], iso27001: ['A.8.20'], hipaa: ['164.312(a)(1)', '164.312(e)(1)'], pci: ['1.2.1', '1.3.1', '1.3.2'],
}
const transport: Mapping = {
  soc2: ['CC6.7'], iso27001: ['A.8.24'], hipaa: ['164.312(e)(1)'], pci: ['4.2.1'],
}
const change: Mapping = {
  soc2: ['CC8.1'], iso27001: ['A.8.25', 'A.8.32'], hipaa: ['164.308(a)(1)(ii)(B)', '164.312(c)(1)'], pci: ['6.5.1'],
}
const software: Mapping = {
  soc2: ['CC6.1', 'CC6.6'], iso27001: ['A.8.28'], hipaa: ['164.312(a)(1)', '164.312(c)(1)'], pci: ['6.2.4'],
}
const auth: Mapping = {
  soc2: ['CC6.1', 'CC6.6'], iso27001: ['A.8.5', 'A.8.28'], hipaa: ['164.312(a)(1)', '164.312(d)'], pci: ['6.2.4', '8.3.1'],
}
const database: Mapping = {
  soc2: ['CC6.1', 'CC7.2', 'CC8.1'], iso27001: ['A.8.9', 'A.8.15', 'A.8.32'], hipaa: ['164.312(b)', '164.312(c)(1)'], pci: ['2.2.1', '6.5.1'],
}
const supply: Mapping = {
  soc2: ['CC8.1', 'CC9.2'], iso27001: ['A.5.21', 'A.8.25', 'A.8.32'], hipaa: ['164.308(a)(1)(ii)(A)', '164.308(a)(1)(ii)(B)'], pci: ['6.3.2', '6.5.1'],
}
const integrity: Mapping = {
  soc2: ['CC7.1', 'CC8.1'], iso27001: ['A.8.25', 'A.8.28'], hipaa: ['164.312(c)(1)'], pci: ['6.4.3'],
}

// These are links to relevant controls, not assertions that a check satisfies a control.
// The exhaustive engine table covers every catalog entry, even when IDs overlap.
const byEngine: Record<EngineName, Mapping> = {
  SGBrake: network, S3Guard: access, IAMLeast: access, PlanBrake: change,
  KubeGate: { ...software, iso27001: ['A.8.9'], pci: ['2.2.1'] }, RBACLint: access, NetPolSim: network,
  GHALint: change, CronLint: change, DDLWatch: database, PGSec: database,
  MCPGuard: software, LLMGate: software, NginxSec: software, WebhookSec: auth, CSPForge: software,
  CORSGate: software, JWTLint: auth, OAuthLint: auth,
  EnvGuard: { ...access, iso27001: ['A.8.5', 'A.8.9'], pci: ['2.2.1', '8.3.1'] },
  SRIHash: integrity, SBOMVuln: { ...supply, soc2: ['CC7.1', 'CC8.1'], iso27001: ['A.5.21', 'A.8.8', 'A.8.25', 'A.8.32'], pci: ['6.3.1', '6.3.2'] },
  LicGuard: supply, CertLint: transport,
  DMARCLint: { ...transport, soc2: ['CC6.6', 'CC6.7'], hipaa: ['164.312(d)', '164.312(e)(1)'] },
  SpecDiff: change, ProtoDiff: change,
}
const addTransportToDatabase: Mapping = {
  soc2: [...database.soc2, ...transport.soc2], iso27001: [...database.iso27001, ...transport.iso27001],
  hipaa: [...database.hipaa, ...transport.hipaa], pci: [...database.pci, ...transport.pci],
}
const overrides: Partial<Record<EngineName, Readonly<Record<string, Mapping>>>> = {
  S3Guard: {
    S3003: transport,
    S3006: { soc2: ['CC6.1'], iso27001: ['A.8.24'], hipaa: ['164.312(a)(1)'], pci: ['3.5.1'] },
    S3010: { soc2: ['CC7.2'], iso27001: ['A.8.15'], hipaa: ['164.312(b)'], pci: ['10.2.1'] },
  },
  PGSec: {
    PG001: { ...database, iso27001: ['A.8.5'], hipaa: auth.hipaa, pci: auth.pci },
    PG002: { ...database, iso27001: ['A.8.5'], hipaa: auth.hipaa, pci: auth.pci },
    PG003: addTransportToDatabase, PG005: addTransportToDatabase,
    PG008: { ...database, iso27001: ['A.8.15', 'A.8.16'], hipaa: ['164.312(b)'], pci: ['10.2.1'] },
  },
  NginxSec: { NG005: transport, NG006: transport },
  CSPForge: { CS013: transport },
  EnvGuard: { EG011: transport },
  SRIHash: { SR006: { ...integrity, soc2: ['CC6.7', ...integrity.soc2], pci: ['4.2.1', ...integrity.pci] } },
}

export function complianceForRule(engine: EngineName, ruleId: string): ComplianceControls {
  const entry = overrides[engine]?.[ruleId.toUpperCase()] ?? byEngine[engine]
  return { soc2: [...entry.soc2], iso27001: [...entry.iso27001], hipaa: [...entry.hipaa], pci: [...entry.pci] }
}

export function parseComplianceFrameworks(value: string): ComplianceFramework[] {
  const items = value.toLowerCase().split(',').map(item => item.trim())
  if (items.length === 1 && items[0] === 'all') return [...complianceFrameworks]
  if (items.some(item => !complianceFrameworks.includes(item as ComplianceFramework))) {
    throw Error(`Choose --compliance ${complianceFrameworks.join(', ')} or all.`)
  }
  return [...new Set(items)] as ComplianceFramework[]
}

export function selectCompliance(controls: ComplianceControls, frameworks: readonly ComplianceFramework[]) {
  return Object.fromEntries(frameworks.map(framework => [framework, controls[framework]])) as Partial<ComplianceControls>
}

export function complianceTags(controls: ComplianceControls, frameworks: readonly ComplianceFramework[] = []) {
  return frameworks.flatMap(framework => controls[framework].map(id => `${framework}:${id}`))
}
