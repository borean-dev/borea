// Terraform masks mirror the shape of the planned value, including collection indices.
// Only these fixed attribute names can appear in a diagnostic, never arbitrary map keys.
const securityFields = {
  ingress: true, egress: true, cidr_blocks: true, ipv6_cidr_blocks: true, cidr_block: true, cidr_ipv4: true, cidr_ipv6: true,
  source_security_group_id: true, security_groups: true, security_group_ids: true, vpc_security_group_ids: true,
  publicly_accessible: true, public_access: true, associate_public_ip_address: true, endpoint_public_access: true,
  block_public_acls: true, block_public_policy: true, ignore_public_acls: true, restrict_public_buckets: true, acl: true,
  policy: true, policy_arn: true, assume_role_policy: true, bucket_policy: true, inline_policy: true, permissions_boundary: true,
  kms_key_id: true, kms_master_key_id: true, kms_key_arn: true, encryption: true, encrypted: true, encryption_enabled: true,
  storage_encrypted: true, server_side_encryption: true, server_side_encryption_configuration: true, sse_algorithm: true,
}

type Mask = boolean | { [key: string]: Mask }
interface MaskNode { bits: Mask; sensitive?: Mask; field?: string }

/** Only read masks, never before/after state. A true bit can cover an entire subtree. */
export function unknownPlanAttributes(change: { after_unknown?: Mask; after_sensitive?: Mask }): string | undefined {
  if (!change.after_unknown) return
  if (change.after_unknown === true) return 'Incomplete Terraform coverage: all planned attributes are unknown until apply.'
  const stack: MaskNode[] = [{ bits: change.after_unknown, sensitive: change.after_sensitive }]
  let fields: Set<string> | undefined
  let hidden = false
  while (stack.length) {
    const { bits, sensitive, field } = stack.pop()!
    if (!bits || typeof bits !== 'object') continue
    for (const key in bits) {
      if (!Object.hasOwn(bits, key) || !bits[key]) continue
      // User-supplied tags named e.g. "policy" are not provider security attributes.
      if (key === 'tags' || key === 'tags_all' || key === 'labels' || key === 'annotations' || key === 'description') continue
      const child = Object.hasOwn(securityFields, key) ? key : field
      const masked = sensitive === true || (sensitive && typeof sensitive === 'object' ? sensitive[key] : undefined)
      if (bits[key] === true) {
        if (!child) continue
        fields ??= new Set<string>()
        fields.add(child)
        if (masked === true) hidden = true
      } else if (typeof bits[key] === 'object') stack.push({ bits: bits[key], field: child, sensitive: masked })
    }
  }
  if (fields) return `Incomplete Terraform coverage: ${[...fields].sort().join(', ')} unknown until apply.${hidden ? ' Sensitive values withheld.' : ''}`
}
