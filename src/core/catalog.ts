import { appAdapters } from './adapters/app.ts'
import { contractAdapters } from './adapters/contracts.ts'
import { infraAdapters } from './adapters/infra.ts'
import { secretGuard } from './adapters/secret.ts'
import { skillGuard } from './adapters/skill.ts'
import { supplyAdapters } from './adapters/supply.ts'
import { complianceForRule } from './compliance.ts'
import { engineNames } from './engines.ts'
import type { Adapter, EngineName, RuleInfo, Severity } from './types.ts'

// Every engine gets its catalog from the same module that adapts its findings.
export const adapters: Record<EngineName, Adapter> = {
  ...infraAdapters, ...appAdapters, SkillGuard: skillGuard, SecretGuard: secretGuard, ...supplyAdapters, ...contractAdapters,
}
const catalog = engineNames.flatMap(engine => adapters[engine].rules)
const byId = new Map<string, RuleInfo[]>()
for (const rule of catalog) {
  const id = rule.id.toUpperCase()
  const matches = byId.get(id)
  if (matches) matches.push(rule)
  else byId.set(id, [rule])
}

const copyRule = (rule: RuleInfo): RuleInfo => ({ ...rule, compliance: complianceForRule(rule.engine, rule.id) })

export function listRules(filters: { engine?: EngineName; severity?: Severity } = {}): RuleInfo[] {
  return catalog.filter(rule => (!filters.engine || rule.engine === filters.engine) && (!filters.severity || rule.severity === filters.severity))
    .map(copyRule)
}

/** For overlapping rule IDs, use Engine/ID or pass the engine explicitly. */
export function explainRule(id: string, engine?: EngineName): RuleInfo | undefined {
  const slash = id.indexOf('/')
  const engineKey = (engine ?? (slash >= 0 ? id.slice(0, slash) : undefined))?.toLowerCase()
  const matches = byId.get((slash >= 0 ? id.slice(slash + 1) : id).toUpperCase())
  const rule = engineKey ? matches?.find(candidate => candidate.engine.toLowerCase() === engineKey) : matches?.[0]
  return rule && copyRule(rule)
}
