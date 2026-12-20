import type { Report } from './index.ts';

export function escapeHtml(s: string) {
  return s.replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;').replaceAll('"','&quot;').replaceAll("'",'&#39;');
}
/** A statement-axis Gantt chart; no invented wall-clock estimates. */
export function timelineSvg(report: Report) {
  const locks = report.timeline.slice(0, 80), count = Math.max(report.statements, 1);
  const height = locks.length * 43 + 44, unit = 208 / count;
  const ticks = Array.from({ length: Math.min(count, 8) }, (_, i) => Math.floor(i * count / Math.min(count, 8)));
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 518 ${height}" role="img" aria-label="Table locks by statement, through transaction end" font-family="IBM Plex Mono,ui-monospace,monospace" font-size="12" fill="#555A55">
  <text x="0" y="17">LINE / LOCK MODE</text><text x="455" y="17">BLOCKS</text>
  ${ticks.map(i => `<text x="${224 + i * unit}" y="17">${i + 1}</text><path d="M${224 + i * unit} 24V${height - 6}" stroke="#D2CFC4" stroke-dasharray="3 3"/>`).join('')}
  ${locks.map((l, index) => {
    const read = l.blocked.includes('SELECT'), write = l.blocked.includes('INSERT');
    const color = read ? '#B91C1C' : write ? '#B45309' : '#166534';
    const x = 224 + (l.start-1)*unit, width = Math.max(3, (l.end - l.start + 1)*unit - 4);
    const name = escapeHtml(l.table.length > 24 ? l.table.slice(0,22)+'…' : l.table);
    return `<g transform="translate(0 ${28 + index*43})"><title>Line ${l.line} · ${escapeHtml(l.table)} · ${l.mode} · ${l.blocked.join('/') || 'No ordinary DML blocked'} · statements ${l.start}–${l.end}</title>
      <text x="0" y="18">L${l.line}</text><text x="42" y="14" fill="#141615" font-weight="bold">${l.mode}</text><text x="42" y="29">${name}</text>
      <rect x="${x}" y="9" width="${width}" height="17" rx="4" fill="${color}" fill-opacity=".19"/><rect x="${x}" y="9" width="${Math.min(width,Math.max(4,unit - 4))}" height="17" rx="4" fill="${color}"/>
      <text x="455" y="22" font-weight="bold" fill="${color}">${read ? 'R + W' : write ? 'WRITE' : 'none'}</text></g>`;
  }).join('')}</svg>`;
}
