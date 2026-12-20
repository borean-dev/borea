import type { AnalysisBase, ChangeClassification } from './types';

function escapeXml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function clip(value: string, max: number): string {
  return value.length > max ? `${value.slice(0, max - 1)}…` : value;
}

const BADGE_LABELS: Record<string, string> = {
  replace_delete_before_create: 'delete-before-create',
  replace_create_before_destroy: 'create-before-destroy',
  delete: 'delete',
  create: 'create',
  update: 'update',
  read: 'read',
  'no-op': 'no-op',
  unknown: 'unknown',
};

const BADGE_COLORS: Record<string, string> = {
  replace_delete_before_create: '#B91C1C',
  replace_create_before_destroy: '#B45309',
  delete: '#b91c1c',
  create: '#166534',
  update: '#555A55',
  read: '#555A55',
  'no-op': '#555A55',
  unknown: '#555A55',
};

export function replacementBadge(classification: ChangeClassification): string {
  return BADGE_LABELS[classification] ?? classification;
}

/** Deterministic standalone SVG summary of a plan's blast radius (all dynamic text XML-escaped). */
export function renderBlastRadiusSvg(analysis: AnalysisBase): string {
  const { summary, gate, plan, policy, destructive } = analysis;
  const gateColor =
    gate.decision === 'blocked' ? '#B91C1C' : gate.decision === 'waived' ? '#B45309' : '#166534';
  const gateLabel = gate.decision.toUpperCase();

  const moduleCounts = new Map<string, { total: number; destructive: number }>();
  for (const change of analysis.changes) {
    const key = change.module ?? 'root';
    const entry = moduleCounts.get(key) ?? { total: 0, destructive: 0 };
    entry.total++;
    if (
      change.classification === 'delete' ||
      change.classification === 'replace_delete_before_create' ||
      change.classification === 'replace_create_before_destroy'
    )
      entry.destructive++;
    moduleCounts.set(key, entry);
  }
  const modules = [...moduleCounts.entries()]
    .sort((a, b) => b[1].destructive - a[1].destructive || b[1].total - a[1].total || a[0].localeCompare(b[0]))
    .slice(0, 4);
  const maxDestructive = Math.max(1, ...modules.map(([, counts]) => counts.destructive));

  const stats: [string, string, string][] = [
    ['Changes', String(summary.total), '#141615'],
    ['Destructive', String(summary.destructive), summary.destructive ? '#B91C1C' : '#166534'],
    ['Replace', String(summary.replace), summary.replace ? '#B45309' : '#166534'],
    ['Delete', String(summary.delete), summary.delete ? '#B91C1C' : '#166534'],
    ['Create', String(summary.create), '#141615'],
    ['Drift', String(summary.drift), '#141615'],
  ];

  const statCards = stats
    .map(([label, value, color], index) => {
      const x = 32 + index * 150;
      return `<g transform="translate(${x},96)"><rect width="138" height="70" rx="2" fill="#FFFFFF" stroke="#D2CFC4"/>
<text x="14" y="24" fill="#555A55" font-size="12" font-family="IBM Plex Sans, sans-serif">${escapeXml(label)}</text>
<text x="14" y="54" fill="${color}" font-size="24" font-weight="600" font-family="IBM Plex Sans, sans-serif">${escapeXml(value)}</text></g>`;
    })
    .join('\n');

  const moduleRows = modules
    .map(([name, counts], index) => {
      const y = 232 + index * 38;
      const width = Math.round((counts.destructive / maxDestructive) * 180);
      return `<g transform="translate(32,${y})">
<text x="0" y="12" fill="#141615" font-size="12" font-family="IBM Plex Mono, ui-monospace, monospace">${escapeXml(clip(name, 30))}</text>
<rect x="0" y="18" width="180" height="8" rx="4" fill="#D2CFC4"/>
<rect x="0" y="18" width="${Math.max(width, counts.destructive ? 6 : 0)}" height="8" rx="4" fill="#C2410C"/>
<text x="300" y="26" fill="#555A55" font-size="12" font-family="IBM Plex Sans, sans-serif" text-anchor="end">${counts.destructive} destructive / ${counts.total}</text></g>`;
    })
    .join('\n');

  const renderedDestructive = destructive.slice(0, 4);
  const destructiveRows = renderedDestructive
    .map((change, index) => {
      const y = 232 + index * 64;
      const badge = BADGE_LABELS[change.classification] ?? change.classification;
      const badgeColor = BADGE_COLORS[change.classification] ?? '#555A55';
      const paths = change.replacePaths.length
        ? ` · replace: ${change.replacePaths.map((path) => path.join('.')).join(', ')}`
        : '';
      return `<g transform="translate(492,${y})">
<text x="0" y="13" fill="#141615" font-size="12" font-weight="600" font-family="IBM Plex Mono, ui-monospace, monospace">${escapeXml(clip(change.address, 44))}</text>
<rect x="0" y="20" width="${Math.min(240, 16 + badge.length * 8)}" height="18" rx="2" fill="${badgeColor}"/>
<text x="8" y="33" fill="#ffffff" font-size="12" font-family="IBM Plex Sans, sans-serif">${escapeXml(badge)}</text>
<text x="0" y="52" fill="#555A55" font-size="12" font-family="IBM Plex Mono, ui-monospace, monospace">${escapeXml(clip(change.type + paths, 62))}</text></g>`;
    })
    .join('\n');

  const noneDestructive =
    destructive.length === 0
      ? `<text x="492" y="252" fill="#166534" font-size="15" font-family="IBM Plex Sans, sans-serif">No destructive or replacement changes.</text>`
      : '';
  const overflow =
    destructive.length > 4
      ? `<text x="492" y="${232 + 4 * 64 + 14}" fill="#B45309" font-size="12" font-family="IBM Plex Sans, sans-serif">+${destructive.length - 4} more in the report</text>`
      : '';

  const policyLine = `Policy: ${policy.name} · fail-on ${policy.failOn} · findings: ${gate.counts.critical} critical, ${gate.counts.high} high, ${gate.counts.medium} medium, ${gate.counts.low} low`;

  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 960 560" width="960" height="560" role="img" aria-label="${escapeXml(`PlanBrake blast radius: ${summary.destructive} destructive changes, gate ${gate.decision}`)}">
<rect width="960" height="560" rx="2" fill="#F4F3EE"/>
<rect x="0" y="0" width="960" height="6" rx="3" fill="#C2410C"/>
<text x="32" y="48" fill="#141615" font-size="24" font-weight="600" font-family="IBM Plex Sans, sans-serif">PlanBrake Blast Radius</text>
<text x="32" y="72" fill="#555A55" font-size="12" font-family="IBM Plex Mono, ui-monospace, monospace">${escapeXml(`Terraform ${plan.terraformVersion || 'unknown'} · plan ${plan.digest.slice(0, 16)}`)}</text>
<rect x="760" y="26" width="168" height="34" rx="2" fill="${gateColor}"/>
<text x="844" y="48" fill="#ffffff" font-size="15" font-weight="600" text-anchor="middle" font-family="IBM Plex Sans, sans-serif">${escapeXml(gateLabel)}</text>
${statCards}
<text x="32" y="208" fill="#141615" font-size="15" font-weight="600" font-family="IBM Plex Sans, sans-serif">Blast radius by module</text>
${moduleRows || `<text x="32" y="232" fill="#555A55" font-size="12" font-family="IBM Plex Sans, sans-serif">No modules</text>`}
<text x="492" y="208" fill="#141615" font-size="15" font-weight="600" font-family="IBM Plex Sans, sans-serif">Destructive / replacement changes</text>
${destructiveRows}${noneDestructive}${overflow}
<rect x="32" y="512" width="896" height="1" fill="#D2CFC4"/>
<text x="32" y="536" fill="#555A55" font-size="12" font-family="IBM Plex Sans, sans-serif">${escapeXml(clip(policyLine, 120))}</text>
<text x="928" y="536" fill="#555A55" font-size="12" text-anchor="end" font-family="IBM Plex Mono, ui-monospace, monospace">planbrake ${escapeXml(analysis.version)} · values redacted</text>
</svg>`;
}
