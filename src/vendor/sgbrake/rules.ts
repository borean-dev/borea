import { ports, type Permission } from './model.ts';

export const severities = ['low', 'medium', 'high', 'critical'] as const;
export type Severity = typeof severities[number];

export const rules = [
  ['SG001', 'public-ssh', 'Public SSH', 'critical', 'TCP port 22 exposes a remote shell to the internet.', 'Use Session Manager or limit SSH to a VPN or bastion security group.'],
  ['SG002', 'public-rdp', 'Public RDP', 'critical', 'Port 3389 exposes Remote Desktop to arbitrary clients.', 'Require an authenticated gateway and restrict its source group.'],
  ['SG003', 'public-database', 'Public database ports', 'critical', 'PostgreSQL, MySQL, SQL Server, Oracle or MongoDB accepts internet traffic on 5432, 3306, 1433, 1521 or 27017.', 'Allow only application security groups on the required database port.'],
  ['SG004', 'public-cache-queue', 'Public cache or queue', 'high', 'Ports 6379, 11211, 9200, 9092 or 5672 expose a data service or broker.', 'Restrict broker and cache listeners to private consumer networks.'],
  ['SG005', 'public-admin', 'Public control plane', 'critical', 'Ports 6443, 2375, 2376, 10250 or 9090 can expose Kubernetes, Docker or administrative endpoints.', 'Use a private control plane and authenticated administrative access.'],
  ['SG006', 'public-all-ports', 'All ports public', 'critical', 'A wildcard protocol or ports 0–65535 allow unsolicited traffic to every listener.', 'Remove the wildcard and list only the required ports and peers.'],
  ['SG007', 'wide-port-range', 'Wide public port range', 'high', 'An internet source can reach more than 100 consecutive ports, including future listeners.', 'Split the range into the individual ports in use.'],
  ['SG008', 'broad-cidr', 'Broad CIDR on a sensitive port', 'high', 'A prefix shorter than /16 includes an unusually large set of potential clients for sensitive services.', 'Use the smallest client subnet or an explicit security group reference.'],
  ['SG009', 'public-cleartext', 'Public legacy or cleartext service', 'high', 'Telnet (23), FTP (21), SMB (445) or backend HTTP (80) can expose data or credentials.', 'Use encrypted protocols and terminate public traffic at a managed edge.'],
  ['SG010', 'unrestricted-egress', 'Unrestricted egress', 'high', 'An all-protocol rule allows outbound traffic to every IPv4 or IPv6 destination.', 'Allow only approved destinations and protocols through a monitored egress path.'],
  ['SG011', 'missing-description', 'Missing rule description', 'low', 'A blank description makes it hard to verify why access is still needed.', 'Record the service, peer and business purpose on the rule.'],
  ['SG012', 'mixed-rules', 'Mixed inline and standalone rules', 'medium', 'Terraform has two owners for the same security group rules. Changes may overwrite one another.', 'Choose one ownership model and migrate state before applying.'],
  ['SG013', 'self-all-ports', 'Undocumented all-port self reference', 'medium', 'Every member can reach every listener on other members without a documented reason.', 'Select only required east-west ports and describe the dependency.'],
  ['SG014', 'default-security-group', 'Default security group ingress', 'high', 'Resources accidentally assigned to the default VPC group inherit its inbound access.', 'Keep default ingress empty and assign purpose-built groups to workloads.'],
] as const;
export type RuleId = typeof rules[number][0];
export function rulePath([id, slug]: typeof rules[number]) { return `/rules/${id.toLowerCase()}-${slug}`; }

export interface Finding {
  id: RuleId;
  title: string;
  severity: Severity;
  remediation: string;
  resource: string;
  line: number;
  direction: string;
  source: string;
  protocol: string;
  ports: string;
}

const byId = Object.fromEntries(rules.map(rule => [rule[0], rule]));
const sensitive: [RuleId, number[]][] = [
  ['SG001', [22]], ['SG002', [3389]], ['SG003', [5432, 3306, 1433, 1521, 27017]],
  ['SG004', [6379, 11211, 9200, 9092, 5672]], ['SG005', [6443, 2375, 2376, 10250, 9090]],
  ['SG009', [23, 21, 445, 80]],
];

export function evaluate(p: Permission, report: (f: Finding) => void) {
  function flag(id: RuleId) {
    const [, , title, severity, , remediation] = byId[id];
    report({ id, severity, title, remediation, resource: p.resource, line: p.line, direction: p.direction,
      source: p.source, protocol: p.protocol, ports: p.from < 0 ? 'n/a' : ports(p) });
  }
  const prefix = p.source.match(/\/(\d+)$/);
  const bits = prefix ? Number(prefix[1]) : Infinity;
  const all = p.from === 0 && p.to === 65535;
  if (p.direction === 'ingress') {
    if (bits < 16 && p.from >= 0) {
      let hit = false;
      for (const [id, group] of sensitive) {
        if (group.some(port => p.from <= port && port <= p.to)) {
          hit = true;
          if (bits === 0) flag(id);
        }
      }
      if (bits === 0 && all) flag('SG006');
      if (bits === 0 && p.to - p.from + 1 > 100) flag('SG007');
      if (hit) flag('SG008');
    }
    if (p.defaultGroup) flag('SG014');
  } else if (bits === 0 && p.protocol === '-1') flag('SG010');
  if (!p.description.trim()) {
    flag('SG011');
    if (all && p.self) flag('SG013');
  }
  if (p.mixed) flag('SG012');
}
