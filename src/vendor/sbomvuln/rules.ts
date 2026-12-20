export const rules = [
  ['SB001','supplier-author','high','Missing supplier or author','Identify the organization supplying each component and the person or tool responsible for the inventory.'],
  ['SB002','creation-provenance','medium','Incomplete creation provenance','Record an ISO 8601 creation timestamp and the generating tool name, ideally with its version.'],
  ['SB003','component-identifier','high','Missing component identifier','Add a Package URL or a CPE that identifies this component outside the document.'],
  ['SB004','invalid-purl','high','Malformed Package URL','Use pkg:type/namespace/name@version with percent-encoded data and unique qualifier keys.'],
  ['SB005','exact-version','high','Missing exact version','Pin the resolved version instead of a range, wildcard or moving tag.'],
  ['SB006','strong-hash','high','Missing strong component hash','Compute SHA-256 or stronger over the distributed artifact and include the full hexadecimal digest.'],
  ['SB007','dependency-graph','high','Incomplete dependency graph','Connect each component to the primary product using resolvable dependency references.'],
  ['SB008','document-identity','medium','Missing document identity','Assign a persistent CycloneDX serialNumber or a unique SPDX documentNamespace.'],
  ['SB009','license-expression','medium','Unasserted component license','Review upstream license evidence and supply a license identifier or SPDX expression. NONE and NOASSERTION do not pass this policy.'],
  ['SB010','untriaged-vulnerability','critical','Untriaged critical or high vulnerability','Investigate the affected versions and record a scoped VEX status. Revisit under-investigation decisions.'],
  ['SB011','vex-justification','high','Missing VEX justification','Explain why the vulnerable code cannot affect this product. Choose a recognized justification supported by evidence.'],
  ['SB012','remediation-plan','high','Missing remediation plan','Record the upgrade, mitigation or response plan for this affected product and notify consumers.'],
  ['SB013','purl-conflict','high','Conflicting package identities','Reconcile versions and same-algorithm hashes for repeated package coordinates. Check intentional multi-version installs.'],
  ['SB014','schema-primary-component','high','Outdated schema or missing primary component','Use CycloneDX 1.4–1.6 or SPDX 2.2–2.3 and identify the primary product in metadata.component or documentDescribes.']
] as const
export type Rule = typeof rules[number][0]
export const levels = ['low','medium','high','critical'] as const
export type Severity = typeof levels[number]
export type Finding = { rule: Rule; severity: Severity; message: string; target: string; fix: string }
export function fails(findings: Finding[], threshold: Severity) {
  return findings.some(f => levels.indexOf(f.severity) >= levels.indexOf(threshold))
}
