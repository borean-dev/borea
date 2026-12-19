import { linesOf, type Detector } from '../rules.ts'

const ports: [string, string, number[]][] = [
  ['SG001', 'SSH', [22]], ['SG002', 'RDP', [3389]], ['SG003', 'database', [5432, 3306, 1433, 1521, 27017]],
]

// Keep sibling ingress rules and policy statements separate, including jsonencode objects.
function* blocks(text: string) {
  const stack: number[] = []
  for (const token of text.matchAll(/"(?:\\.|[^"\\])*"|[{}]/g)) {
    if (token[0] === '{') stack.push(token.index)
    if (token[0] !== '}') continue
    const start = stack.pop()
    if (start === undefined) continue
    const header = text.slice(Math.max(0, start - 200), start).split(/[{}\n]/).at(-1)!.trim()
    yield { header, start, body: text.slice(start, token.index + 1) }
  }
}

export const terraform: Detector = (source, report) => {
  const text = source.replace(/"(?:\\.|[^"\\])*"|\/\*[\s\S]*?\*\/|(?:#|\/\/).*$/gm, s => s[0] === '"' ? s : s.replace(/[^\n]/g, ' '))
  const line = linesOf(text)
  const grants: { actions: string; line: number; broad: boolean }[] = []
  for (const { header, start, body } of blocks(text)) {
    const at = (offset: number) => line(start + offset)
    if (/(?:\bingress|aws_(?:vpc_security_group_ingress_rule|security_group_rule)\b)/.test(header) && !/\btype\s*=\s*"egress"/.test(body)) {
      const cidr = /\bcidr_(?:blocks|ipv4)\s*=\s*(?:\[[^\]]*?)?"0\.0\.0\.0\/0"/.exec(body)
      if (cidr && !/\b(?:ip_)?protocol\s*=\s*"(?:udp|icmp)"/.test(body)) {
        const from = Number(/\bfrom_port\s*=\s*"?(\d+)/.exec(body)?.[1])
        const to = Number(/\bto_port\s*=\s*"?(\d+)/.exec(body)?.[1] ?? from)
        if (/\b(?:ip_)?protocol\s*=\s*"?-1/.test(body) || (from === 0 && to === 65535))
          report('SGBrake', 'SG006', at(cidr.index), 'critical', 'All ports accept public traffic.', 'List required ports and trusted sources.')
        else for (const [id, label, numbers] of ports) {
          if (numbers.some(n => n >= from && n <= to)) report('SGBrake', id, at(cidr.index), 'critical', `Public ingress reaches a ${label} port.`, 'Replace 0.0.0.0/0 with a trusted CIDR or security group.')
        }
      }
    }
    if (/aws_s3_bucket(?:_acl)?\b/.test(header)) {
      const acl = /\bacl\s*=\s*"(?:public-read(?:-write)?|authenticated-read)"/.exec(body)
      if (acl) report('S3Guard', 'S3005', at(acl.index), 'critical', 'Bucket ACL grants public access.', 'Remove the canned ACL and enforce bucket ownership.')
    }
    const action = /\bactions?"?\s*[:=]\s*(\[[^\]]*\]|"[^"]*")/i.exec(body)
    if (!action || /\beffect"?\s*[:=]\s*"deny"/i.test(body)) continue
    const prefix = body.slice(1, action.index)
    if (/\b(?:statement|policy)"?\s*(?:[:=]|\{)/i.test(prefix)) continue
    const actions = action[1]
    const location = at(action.index)
    const principal = /\bprincipals?"?\s*(?:[:=]\s*)?(?:\{[^{}]*?(?:AWS"?|identifiers)\s*[:=]\s*)?(?:\[\s*)?"\*"/i.test(body)
    const broad = /\bresources?"?\s*[:=]\s*(?:\[\s*)?"\*"/i.test(body)
    const admin = /"\*(?::\*)?"/.test(actions)
    if (principal && !/aws:(?:PrincipalOrgID|SourceVpc|SourceVpce)\b/i.test(body)) {
      if (admin || /"s3:(?:get|list|\*)/i.test(actions)) report('S3Guard', 'S3001', location, 'critical', 'Anyone can read from the bucket.', 'Limit the principal to trusted role ARNs.')
      if (admin || /"s3:(?:put|delete|abort|\*)/i.test(actions)) report('S3Guard', 'S3002', location, 'critical', 'Anyone can change bucket data or policy.', 'Remove public writes and grant only named roles access.')
    }
    if (admin && broad) report('IAMLeast', 'IL001', location, 'critical', 'Every action is allowed on every resource.', 'Name the required actions and resource ARNs.')
    grants.push({ actions, line: location, broad })
  }
  const compute = grants.some(g => /"(?:lambda:CreateFunction|ec2:RunInstances|ecs:RunTask|glue:CreateJob|cloudformation:CreateStack)"/i.test(g.actions))
  for (const grant of grants) {
    if ((compute || grant.broad) && /"iam:PassRole"/i.test(grant.actions))
      report('IAMLeast', 'IL002', grant.line, 'critical', 'Passing a role can grant a workload higher privileges.', 'Restrict role ARNs and iam:PassedToService. Separate workload creation.')
  }
}
