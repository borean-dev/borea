import type { EngineName } from './engines.ts'

export const traditionalComplianceFrameworks = ['soc2', 'iso27001', 'hipaa', 'pci'] as const
const aiComplianceFrameworks = ['owasp-llm', 'mitre-atlas', 'avid'] as const
export const complianceFrameworks = [...traditionalComplianceFrameworks, ...aiComplianceFrameworks] as const
export type ComplianceFramework = typeof complianceFrameworks[number]

const controlKeys = {
  soc2: 'soc2', iso27001: 'iso27001', hipaa: 'hipaa', pci: 'pci',
  'owasp-llm': 'owaspLlm', 'mitre-atlas': 'mitreAtlas', avid: 'avid',
} as const satisfies Record<ComplianceFramework, string>

type TraditionalFramework = typeof traditionalComplianceFrameworks[number]
type AiFramework = typeof aiComplianceFrameworks[number]
export type ComplianceControls = Record<TraditionalFramework, string[]> & Partial<Record<typeof controlKeys[AiFramework], string[]>>

type Mapping = { readonly [F in TraditionalFramework]: readonly (keyof typeof controlNames[F])[] }
type AiMapping = { readonly [F in AiFramework as typeof controlKeys[F]]?: readonly (keyof typeof controlNames[F])[] }

export const frameworkNames: Record<ComplianceFramework, string> = {
  soc2: 'SOC 2', iso27001: 'ISO/IEC 27001:2022', hipaa: 'HIPAA Security Rule', pci: 'PCI DSS 4.0.1',
  'owasp-llm': 'OWASP LLM Top 10 2025', 'mitre-atlas': 'MITRE ATLAS', avid: 'AVID',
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
  'owasp-llm': {
    'LLM01:2025': 'Prompt Injection', 'LLM02:2025': 'Sensitive Information Disclosure', 'LLM03:2025': 'Supply Chain',
    'LLM05:2025': 'Improper Output Handling', 'LLM06:2025': 'Excessive Agency', 'LLM07:2025': 'System Prompt Leakage',
    'LLM09:2025': 'Misinformation', 'LLM10:2025': 'Unbounded Consumption',
  },
  'mitre-atlas': {
    'AML.T0010.005': 'AI Supply Chain Compromise: AI Agent Tool', 'AML.T0048': 'External Harms', 'AML.T0051': 'LLM Prompt Injection',
    'AML.T0053': 'AI Agent Tool Invocation', 'AML.T0054': 'LLM Jailbreak', 'AML.T0056': 'Extract LLM System Prompt',
    'AML.T0068': 'LLM Prompt Obfuscation', 'AML.T0077': 'LLM Response Rendering', 'AML.T0086': 'Exfiltration via AI Agent Tool Invocation',
  },
  avid: {
    'AVID-SEC-S0100': 'Software Vulnerability', 'AVID-SEC-S0202': 'Software Compromise',
    'AVID-SEC-S0300': 'Over-permissive API', 'AVID-SEC-S0301': 'Information Leak', 'AVID-SEC-S0302': 'Excessive Queries',
    'AVID-SEC-S0400': 'Model Bypass', 'AVID-SEC-S0401': 'Bad Features', 'AVID-SEC-S0403': 'Adversarial Example',
    'AVID-PERF-P0201': 'Resilience/ Stability',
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
  MCPGuard: software, LLMGate: software, SkillGuard: supply, NginxSec: software, WebhookSec: auth, CSPForge: software,
  CORSGate: software, JWTLint: auth, OAuthLint: auth, SecretGuard: auth,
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
  SkillGuard: {
    SK002: access, SK004: { ...network, soc2: ['CC6.6', 'CC6.7'] }, SK005: software,
    SK007: access, SK008: software, SK010: access,
  },
  NginxSec: { NG005: transport, NG006: transport },
  CSPForge: { CS013: transport },
  EnvGuard: { EG011: transport },
  SRIHash: { SR006: { ...integrity, soc2: ['CC6.7', ...integrity.soc2], pci: ['4.2.1', ...integrity.pci] } },
}

// OWASP relates the check to an application risk; ATLAS names a technique the
// finding detects or exposes; AVID classifies the potential failure. Not every
// check has a counterpart in each taxonomy. Tool swaps are software compromise,
// not infected model files (S0201) or training data poisoning (AML.T0020).
// https://genai.owasp.org/llm-top-10/
// https://atlas.mitre.org/techniques/
// https://avidml.org/taxonomy/
const promptInjection: AiMapping = { owaspLlm: ['LLM01:2025'], mitreAtlas: ['AML.T0051'], avid: ['AVID-SEC-S0403'] }
const obfuscatedPrompt: AiMapping = { ...promptInjection, mitreAtlas: ['AML.T0051', 'AML.T0068'] }
const toolSupplyChain: AiMapping = { owaspLlm: ['LLM03:2025'], mitreAtlas: ['AML.T0010.005'], avid: ['AVID-SEC-S0202'] }
const toolScope: AiMapping = { owaspLlm: ['LLM06:2025'], mitreAtlas: ['AML.T0053'], avid: ['AVID-SEC-S0300'] }
const toolRouting: AiMapping = { ...toolScope, avid: ['AVID-SEC-S0401'] }
const toolDisclosure: AiMapping = { owaspLlm: ['LLM02:2025'], mitreAtlas: ['AML.T0086'], avid: ['AVID-SEC-S0301'] }
const aiByEngine: Partial<Record<EngineName, Readonly<Record<string, AiMapping>>>> = {
  MCPGuard: {
    MG001: promptInjection,
    MG002: { owaspLlm: ['LLM01:2025', 'LLM02:2025'], mitreAtlas: ['AML.T0051', 'AML.T0086'], avid: ['AVID-SEC-S0301'] },
    MG003: obfuscatedPrompt,
    MG004: { ...toolRouting, owaspLlm: ['LLM01:2025', 'LLM06:2025'], mitreAtlas: ['AML.T0051', 'AML.T0053'] },
    MG005: toolDisclosure,
    MG006: toolSupplyChain,
    MG007: toolScope,
    MG008: { owaspLlm: ['LLM02:2025'], avid: ['AVID-SEC-S0100'] },
    MG009: { owaspLlm: ['LLM02:2025'], avid: ['AVID-SEC-S0100'] },
    MG010: toolScope,
    MG011: { ...toolScope, owaspLlm: ['LLM05:2025', 'LLM06:2025'] },
    MG012: promptInjection,
    MG013: toolSupplyChain,
    MG014: toolRouting,
    MG015: { owaspLlm: ['LLM05:2025'], avid: ['AVID-SEC-S0100'] },
    MG016: obfuscatedPrompt,
    MG017: toolRouting,
  },
  SkillGuard: {
    SK001: { ...toolSupplyChain, owaspLlm: ['LLM03:2025', 'LLM06:2025'], mitreAtlas: ['AML.T0010.005', 'AML.T0053'] },
    SK002: toolDisclosure,
    SK003: toolSupplyChain,
    SK004: toolDisclosure,
    SK005: { ...promptInjection, mitreAtlas: ['AML.T0051', 'AML.T0054'], avid: ['AVID-SEC-S0400'] },
    SK006: toolSupplyChain,
    SK007: toolScope,
    SK008: obfuscatedPrompt,
    SK009: toolSupplyChain,
    SK010: toolScope,
  },
  LLMGate: {
    LG001: promptInjection,
    LG002: promptInjection,
    LG003: { owaspLlm: ['LLM07:2025'], mitreAtlas: ['AML.T0056'], avid: ['AVID-SEC-S0301'] },
    LG004: { owaspLlm: ['LLM02:2025'], avid: ['AVID-SEC-S0301'] },
    LG005: { owaspLlm: ['LLM05:2025'], mitreAtlas: ['AML.T0077'], avid: ['AVID-SEC-S0100'] },
    LG006: { ...toolScope, mitreAtlas: ['AML.T0053', 'AML.T0048'] },
    LG007: toolScope,
    LG008: toolScope,
    LG009: { owaspLlm: ['LLM10:2025'], avid: ['AVID-SEC-S0302'] },
    LG010: { owaspLlm: ['LLM05:2025'], mitreAtlas: ['AML.T0053'], avid: ['AVID-SEC-S0100'] },
    LG011: obfuscatedPrompt,
    LG012: { owaspLlm: ['LLM09:2025'], avid: ['AVID-PERF-P0201'] },
    LG013: promptInjection,
    LG014: { owaspLlm: ['LLM01:2025'], mitreAtlas: ['AML.T0054'], avid: ['AVID-SEC-S0400'] },
    LG015: promptInjection,
    LG016: { owaspLlm: ['LLM02:2025', 'LLM05:2025'], mitreAtlas: ['AML.T0077'], avid: ['AVID-SEC-S0301'] },
    LG017: { ...obfuscatedPrompt, owaspLlm: ['LLM01:2025', 'LLM05:2025'], avid: ['AVID-SEC-S0403', 'AVID-SEC-S0100'] },
  },
}

export function complianceForRule(engine: EngineName, ruleId: string): ComplianceControls {
  const id = ruleId.toUpperCase()
  const entry = overrides[engine]?.[id] ?? byEngine[engine]
  const controls: ComplianceControls = { soc2: [...entry.soc2], iso27001: [...entry.iso27001], hipaa: [...entry.hipaa], pci: [...entry.pci] }
  const ai = engine === 'SecretGuard' ? toolDisclosure : aiByEngine[engine]?.[id]
  if (ai?.owaspLlm) controls.owaspLlm = [...ai.owaspLlm]
  if (ai?.mitreAtlas) controls.mitreAtlas = [...ai.mitreAtlas]
  if (ai?.avid) controls.avid = [...ai.avid]
  return controls
}

export function parseComplianceFrameworks(value: string): ComplianceFramework[] {
  const items = value.toLowerCase().split(',').map(item => item.trim())
  if (items.length === 1 && items[0] === 'all') return [...complianceFrameworks]
  if (items.some(item => !complianceFrameworks.includes(item as ComplianceFramework))) {
    throw Error(`Choose --compliance ${complianceFrameworks.join(', ')} or all.`)
  }
  return [...new Set(items)] as ComplianceFramework[]
}

const noControls: readonly string[] = []

export function complianceIds(controls: ComplianceControls, framework: ComplianceFramework): readonly string[] {
  return controls[controlKeys[framework]] ?? noControls
}

export function selectCompliance(controls: ComplianceControls, frameworks: readonly ComplianceFramework[]): Partial<ComplianceControls> {
  const selected: Partial<ComplianceControls> = {}
  for (const framework of frameworks) {
    const key = controlKeys[framework]
    const ids = controls[key]
    if (ids) selected[key] = ids
  }
  return selected
}

export function complianceTags(controls: ComplianceControls, frameworks: readonly ComplianceFramework[] = []) {
  return frameworks.flatMap(framework => complianceIds(controls, framework).map(id => `${framework}:${id}`))
}
