import type { PodInfo } from './types.ts';

function labelText(pod: PodInfo): string {
  return [pod.name, ...Object.values(pod.labels)].join(' ').toLowerCase();
}

export function isFrontendPod(pod: PodInfo): boolean {
  const tier = (pod.labels.tier ?? pod.labels.role ?? '').toLowerCase();
  if (['frontend', 'public', 'web', 'edge', 'gateway'].includes(tier)) return true;
  return /(^|[-_.])(frontend|public|gateway)([-_.]|$)/.test(labelText(pod));
}

export function isDatabasePod(pod: PodInfo): boolean {
  return /(postgres|postgresql|mysql|mariadb|redis|mongo|mongodb)/.test(labelText(pod));
}

export function isBackendPod(pod: PodInfo): boolean {
  if (isDatabasePod(pod)) return false;
  const tier = (pod.labels.tier ?? pod.labels.role ?? '').toLowerCase();
  if (['backend', 'api', 'app', 'application', 'worker', 'service'].includes(tier)) return true;
  return /(^|[-_.])(api|backend|worker|server)([-_.]|$)/.test(labelText(pod));
}

export function isDnsPod(pod: PodInfo): boolean {
  return pod.namespace === 'kube-system' && (pod.labels['k8s-app'] === 'kube-dns' || /(^|[-_.])(coredns|kube-dns)([-_.]|$)/.test(labelText(pod)));
}


export function selectorLabels(pod: PodInfo): Record<string, string> {
  // An app can span several trust boundaries; match the full workload identity.
  return Object.keys(pod.labels).length ? pod.labels : { app: pod.name };
}

export function databasePort(pod: PodInfo): { port: number; protocol: string } {
  const first = pod.ports[0];
  if (first) return { port: first.port, protocol: first.protocol };
  const text = labelText(pod);
  if (text.includes('postgres')) return { port: 5432, protocol: 'TCP' };
  if (text.includes('mysql') || text.includes('mariadb')) return { port: 3306, protocol: 'TCP' };
  if (text.includes('redis')) return { port: 6379, protocol: 'TCP' };
  return { port: 5432, protocol: 'TCP' };
}

export function yamlScalar(value: string | number): string {
  if (typeof value === 'number') return String(value);
  if (/^[A-Za-z0-9_./-]+$/.test(value) && !/^(true|false|null|yes|no|on|off|~)$/i.test(value) && !/^[-+]?\d/.test(value)) {
    return value;
  }
  return JSON.stringify(value);
}

export function sanitizePolicyName(input: string): string {
  const cleaned = input.toLowerCase().replace(/[^a-z0-9-]+/g, '-').replace(/^-+|-+$/g, '').replace(/-+/g, '-');
  return (cleaned || 'policy').slice(0, 52).replace(/-+$/g, '');
}
