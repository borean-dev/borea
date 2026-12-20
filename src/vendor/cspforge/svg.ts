import type { AuditResult, GradeResult } from './types.ts';

export function escapeXml(value: string): string {
  return String(value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

const GRADE_COLORS: Record<string, string> = {
  A: '#15803d',
  B: '#4d7c0f',
  C: '#b45309',
  D: '#c2410c',
  F: '#b91c1c',
};

export interface BadgeOptions {
  label?: string;
  subtitle?: string;
}

export function gradeBadgeSvg(
  input: Pick<AuditResult, 'grade'> & { counts?: AuditResult['counts']; label?: string },
  options: BadgeOptions = {},
): string {
  const grade: GradeResult = input.grade;
  const color = GRADE_COLORS[grade.letter] ?? '#6d28d9';
  const label = escapeXml(options.label ?? input.label ?? 'CSPForge CSP Grade');
  const subtitle = escapeXml(
    options.subtitle ??
      (input.counts
        ? `${grade.score}/100 · ${input.counts.total} finding${input.counts.total === 1 ? '' : 's'}`
        : `${grade.score}/100 · ${grade.label}`),
  );
  const gradeText = escapeXml(grade.letter);
  return `<svg xmlns="http://www.w3.org/2000/svg" width="420" height="132" viewBox="0 0 420 132" role="img" aria-label="${label}: ${gradeText}">
  <title>${label}: Grade ${gradeText}</title>
  <rect width="420" height="132" rx="16" fill="#17112b"/>
  <rect x="16" y="16" width="100" height="100" rx="14" fill="${color}"/>
  <text x="66" y="86" text-anchor="middle" font-family="Inter, Segoe UI, Arial, sans-serif" font-size="58" font-weight="800" fill="#ffffff">${gradeText}</text>
  <text x="138" y="52" font-family="Inter, Segoe UI, Arial, sans-serif" font-size="17" font-weight="700" fill="#f5f3ff">${label}</text>
  <text x="138" y="80" font-family="Inter, Segoe UI, Arial, sans-serif" font-size="14" fill="#c4b5fd">${subtitle}</text>
  <text x="138" y="104" font-family="Inter, Segoe UI, Arial, sans-serif" font-size="12" fill="#a78bfa">cspforge · CSP Level 3 audit</text>
</svg>`;
}

export const auditBadgeSvg = gradeBadgeSvg;
export const generateGradeBadge = gradeBadgeSvg;
