import { cidr, describe, transport, type Document, type Permission } from './model.ts';
import { parseTemplate } from './yaml.ts';

type Row = Record<string, unknown>;
function row(value: unknown): Row {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('Expected an object');
  return value as Row;
}
function rows(value: unknown): Row[] {
  if (value === undefined) return [];
  if (!Array.isArray(value)) throw new Error('Expected an array of firewall entries');
  return value.map(row);
}

function parseJson(input: string, lines: WeakMap<object, number>) {
  // Object values reach the reviver in closing-brace order. Track opening
  // lines so SARIF points to the permission, not the top of the document.
  const starts: number[] = [];
  const tokens = /"(?:\\.|[^"\\])*"|[{}\n]/g;
  let line = 1;
  return JSON.parse(input, (_, value) => {
    if (value && typeof value === 'object' && !Array.isArray(value)) {
      for (let t; (t = tokens.exec(input));) {
        if (t[0] === '\n') line++;
        if (t[0] === '{') starts.push(line);
        if (t[0] === '}') { lines.set(value, starts.pop()!); break; }
      }
    }
    return value;
  });
}

export function cloud(input: string): Document {
  const lines = new WeakMap<object, number>();
  const root = /^[{[]/.test(input.trimStart()) ? parseJson(input, lines) : parseTemplate(input, lines);
  const template = !Array.isArray(root) && row(root).Resources !== undefined;
  const groups: [string, Row][] = [];
  const standaloneRules: { name: string; direction: 'ingress' | 'egress'; props: Row }[] = [];
  if (template) {
    for (const [name, obj] of Object.entries(row(root.Resources))) {
      const r = row(obj);
      if (r.Type === 'AWS::EC2::SecurityGroup') groups.push([name, row(r.Properties)]);
      else if (r.Type === 'AWS::EC2::SecurityGroupIngress') standaloneRules.push({ name, direction: 'ingress', props: row(r.Properties) });
      else if (r.Type === 'AWS::EC2::SecurityGroupEgress') standaloneRules.push({ name, direction: 'egress', props: row(r.Properties) });
    }
    if (!groups.length && !standaloneRules.length) throw new Error('No AWS::EC2::SecurityGroup resources found');
  } else {
    const objects = Array.isArray(root) ? rows(root) : root.SecurityGroups !== undefined ? rows(root.SecurityGroups) : [row(root)];
    for (const g of objects) {
      if (g.IpPermissions === undefined && g.IpPermissionsEgress === undefined) throw new Error('Expected AWS describe-security-groups JSON');
      groups.push([String(g.GroupId || g.GroupName || 'security-group'), g]);
    }
  }
  const permissions: Permission[] = [];
  const byPeer = new Map<Row, Permission>();
  const ranges = ['IpRanges', 'Ipv6Ranges', 'UserIdGroupPairs', 'PrefixListIds'];
  const lists: { group: Row; key: string; entries: Row[] }[] = [];
  for (const [resource, group] of groups) {
    for (const direction of ['ingress', 'egress'] as const) {
      const key = template ? (direction === 'ingress' ? 'SecurityGroupIngress' : 'SecurityGroupEgress') :
        (direction === 'ingress' ? 'IpPermissions' : 'IpPermissionsEgress');
      if (group[key] === undefined) continue;
      const entries = rows(group[key]);
      lists.push({ group, key, entries });
      for (const entry of entries) {
        const spec = transport(entry.IpProtocol, entry.FromPort, entry.ToPort);
        const peers = template ? [entry] : ranges.flatMap(field => rows(entry[field]));
        if (!peers.length) throw new Error('Expected an AWS permission peer');
        for (const peer of peers) {
          const range = peer.CidrIp ?? peer.CidrIpv6;
          const ref = peer.GroupId ?? peer.SourceSecurityGroupId ?? peer.DestinationSecurityGroupId ?? peer.SourceSecurityGroupName;
          const id = ref && typeof ref === 'object' ? row(ref).Ref : ref;
          const self = !!id && (id === group.GroupId || id === resource || id === group.GroupName);
          const source = range !== undefined ? cidr(range) : self ? 'self' : String(id ?? peer.PrefixListId ??
            peer.SourcePrefixListId ?? peer.DestinationPrefixListId ?? '');
          if (!source) throw new Error('Missing security group peer');
          const permission = { resource, line: lines.get(entry) ?? 1, direction, ...spec, source, self,
            description: String(peer.Description ?? entry.Description ?? ''), defaultGroup: group.GroupName === 'default' };
          permissions.push(permission);
          byPeer.set(peer, permission);
        }
      }
    }
  }
  const byStandalone = new Map<string, Permission>();
  for (const { name, direction, props } of standaloneRules) {
    const spec = transport(props.IpProtocol, props.FromPort, props.ToPort);
    const range = props.CidrIp ?? props.CidrIpv6;
    const targetRef = props.GroupId;
    const targetId = targetRef && typeof targetRef === 'object' ? String(row(targetRef).Ref ?? name) : String(targetRef ?? name);
    const srcRef = props.SourceSecurityGroupId ?? props.DestinationSecurityGroupId ?? props.SourceSecurityGroupName;
    const srcId = srcRef && typeof srcRef === 'object' ? row(srcRef).Ref : srcRef;
    const self = !!srcId && srcId === targetId;
    const source = range !== undefined ? cidr(range) : self ? 'self' : String(srcId ?? props.DestinationPrefixListId ?? props.SourcePrefixListId ?? '');
    if (!source) throw new Error('Missing security group peer');
    const permission: Permission = {
      resource: targetId, line: lines.get(props) ?? 1, direction, ...spec, source, self,
      description: String(props.Description ?? ''), defaultGroup: false, standalone: true,
    };
    permissions.push(permission);
    byStandalone.set(name, permission);
  }
  return { format: template ? 'cloudformation' : 'aws', permissions, rewrite(changes) {
    for (const [name, p] of byStandalone) {
      const change = changes.get(p);
      const resObj = row(row(root.Resources)[name]);
      if (change === 'remove') delete row(root.Resources)[name];
      else if (change === 'describe') row(resObj.Properties).Description = describe(p);
    }
    function keep(peer: Row) {
      const p = byPeer.get(peer)!;
      const change = changes.get(p);
      if (change === 'describe') peer.Description = describe(p);
      return change !== 'remove';
    }
    for (const { group, key, entries } of lists) {
      const remaining = entries.filter(entry => {
        if (template) return keep(entry);
        let count = 0;
        for (const field of ranges) if (entry[field]) {
          const allowed = rows(entry[field]).filter(keep);
          entry[field] = allowed;
          count += allowed.length;
        }
        return count > 0;
      });
      // CloudFormation creates allow-all egress if the last rule is omitted.
      if (key === 'SecurityGroupEgress' && entries.length && !remaining.length) {
        remaining.push({ IpProtocol: 'icmp', FromPort: 252, ToPort: 86, CidrIp: '127.0.0.1/32',
          Description: 'Prevent implicit allow-all egress' });
      }
      group[key] = remaining;
    }
    return JSON.stringify(root, null, 2);
  } };
}
