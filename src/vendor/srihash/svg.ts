import type { AuditResult } from './types.ts';

export function escapeXml(value: string): string {
  return String(value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

const GRADE_COLORS: Record<string, string> = {
  A: '#166534',
  B: '#166534',
  C: '#b45309',
  D: '#b45309',
  F: '#b91c1c',
};

export function gradeBadgeSvg(
  input: Pick<AuditResult, 'grade'> & { counts?: AuditResult['counts']; label?: string },
  options: { label?: string; subtitle?: string } = {},
): string {
  const grade = input.grade;
  const color = GRADE_COLORS[grade.letter] ?? '#166534';
  const label = escapeXml(options.label ?? input.label ?? 'SRIHash Supply-Chain Grade');
  const subtitle = escapeXml(
    options.subtitle ??
      (input.counts
        ? `${grade.score}/100 · ${input.counts.total} finding${input.counts.total === 1 ? '' : 's'}`
        : `${grade.score}/100 · ${grade.label}`),
  );
  const gradeText = escapeXml(grade.letter);
  return `<svg xmlns="http://www.w3.org/2000/svg" width="440" height="132" viewBox="0 0 440 132" role="img" aria-label="${label}: ${gradeText}">
  <title>${label}: Grade ${gradeText}</title>
  <rect width="440" height="132" rx="4" fill="#F4F3EE"/>
  <rect x="16" y="16" width="100" height="100" rx="4" fill="${color}"/>
  <text x="66" y="86" text-anchor="middle" font-family="IBM Plex Sans, Segoe UI, Arial, sans-serif" font-size="58" font-weight="800" fill="#ffffff">${gradeText}</text>
  <text x="138" y="52" font-family="IBM Plex Sans, Segoe UI, Arial, sans-serif" font-size="17" font-weight="700" fill="#141615">${label}</text>
  <text x="138" y="80" font-family="IBM Plex Sans, Segoe UI, Arial, sans-serif" font-size="14" fill="#3A3E3B">${subtitle}</text>
  <text x="138" y="104" font-family="IBM Plex Sans, Segoe UI, Arial, sans-serif" font-size="12" fill="#555A55">srihash · PCI DSS 4.0 Req 6.4.3</text>
</svg>`;
}

export const auditBadgeSvg = gradeBadgeSvg;
export const generateGradeBadge = gradeBadgeSvg;
