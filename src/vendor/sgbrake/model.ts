export interface Permission {
  resource: string;
  line: number;
  direction: 'ingress' | 'egress';
  protocol: string;
  from: number;
  to: number;
  source: string;
  description: string;
  self?: boolean;
  mixed?: boolean;
  defaultGroup?: boolean;
}

export type Change = 'remove' | 'describe';
export interface Document {
  format: 'terraform' | 'aws' | 'cloudformation';
  permissions: Permission[];
  rewrite(changes: Map<Permission, Change>): string;
}

export function describe(p: Permission) {
  return `Allow ${p.direction} ${p.protocol === '-1' ? 'all protocols' : `${p.protocol} ${ports(p)}`} for ${p.self ? 'group members' : 'configured peers'}`;
}

export function ports(p: Permission) {
  return p.from === p.to ? String(p.from) : `${p.from}-${p.to}`;
}

export function transport(protocol: unknown, start: unknown, end: unknown) {
  let name = String(protocol).toLowerCase();
  if (name === 'all') name = '-1';
  if (!/^(?:-1|\d{1,3}|tcp|udp|icmp|icmpv6|sctp|esp|ah|ipip)$/.test(name)) {
    throw new Error('Expected a literal IP protocol');
  }
  if (name === '-1') return { protocol: name, from: 0, to: 65535 };
  if (!['tcp', 'udp', '6', '17', '132', 'sctp'].includes(name)) {
    // ICMP type/code are not a port range.
    return { protocol: name, from: -1, to: -1 };
  }
  if (!/^\d+$/.test(String(start)) || !/^\d+$/.test(String(end)) || Number(start) > Number(end) || Number(end) > 65535) {
    throw new Error('Expected a literal port range within 0–65535');
  }
  return { protocol: name, from: Number(start), to: Number(end) };
}

export function cidr(value: unknown) {
  if (typeof value !== 'string' || !/^(?:[\da-f]*:[\da-f:]+|\d+(?:\.\d+){3})\/\d{1,3}$/i.test(value)) {
    throw new Error('Expected a literal IPv4 or IPv6 CIDR');
  }
  const [address, bits] = value.split('/');
  const ipv6 = address.includes(':');
  if (+bits > (ipv6 ? 128 : 32) || (ipv6 ? !URL.canParse(`http://[${address}]`) : address.split('.').some(n => +n > 255))) {
    throw new Error('Invalid CIDR');
  }
  return value;
}
