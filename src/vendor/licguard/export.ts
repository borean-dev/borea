import type { Report } from './scan';
import { InputError } from './spdx';

const ref = (i: number) => `SPDXRef-Package-${i + 1}`;
const root = 'SPDXRef-Project';
export function cyclonedx(r: Report) {
  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    version: 1,
    metadata: { component: { type: 'application', 'bom-ref': root, name: r.name } },
    components: r.packages.map((p, i) => ({
      type: 'library',
      'bom-ref': ref(i),
      name: p.name,
      version: p.version,
      ...(p.expression
        ? { licenses: [{ expression: p.expression }] }
        : p.license !== 'NOASSERTION'
          ? { licenses: [{ license: { name: p.license } }] }
          : {}),
    })),
    dependencies: [
      { ref: root, dependsOn: r.roots.map(ref) },
      ...r.packages.map((p, i) => ({ ref: ref(i), dependsOn: p.dependencies.map(ref) })),
    ],
  };
}
export async function spdx(r: Report) {
  const base = {
    downloadLocation: 'NOASSERTION',
    filesAnalyzed: false,
    licenseConcluded: 'NOASSERTION',
    licenseDeclared: 'NOASSERTION',
    copyrightText: 'NOASSERTION',
  };
  const packages = [
    { ...base, name: r.name, SPDXID: root },
    ...r.packages.map((p, i) => ({
      ...base,
      SPDXID: ref(i),
      name: p.name,
      versionInfo: p.version,
      licenseDeclared:
        p.expression && !p.expression.includes('LicenseRef-') ? p.expression : 'NOASSERTION',
      ...(p.license !== 'NOASSERTION' && (!p.expression || p.expression.includes('LicenseRef-'))
        ? { licenseComments: `Reported: ${p.license}` }
        : {}),
    })),
  ];
  const links = (spdxElementId: string, targets: number[]) =>
    targets.map((i) => ({ spdxElementId, relationshipType: 'DEPENDS_ON', relatedSpdxElement: ref(i) }));
  const relationships = [
    { spdxElementId: 'SPDXRef-DOCUMENT', relationshipType: 'DESCRIBES', relatedSpdxElement: root },
    ...links(root, r.roots),
    ...r.packages.flatMap((p, i) => links(ref(i), p.dependencies)),
  ];
  const digest = await crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(JSON.stringify([packages, relationships])),
  );
  const hash = Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
  return {
    spdxVersion: 'SPDX-2.3',
    dataLicense: 'CC0-1.0',
    SPDXID: 'SPDXRef-DOCUMENT',
    name: r.name,
    documentNamespace: `https://spdx.org/spdxdocs/licguard-${hash}`,
    creationInfo: {
      created: '1970-01-01T00:00:00Z',
      creators: ['Tool: LicGuard-1.0.0'],
      comment: 'Reproducible build epoch; not the time of audit.',
    },
    packages,
    relationships,
  };
}
export function sbom(r: Report, format: unknown) {
  if (format === 'spdx') return spdx(r);
  if (format === 'cyclonedx') return cyclonedx(r);
  throw new InputError('Choose cyclonedx or spdx');
}
const message = (p: Report['packages'][number]) => `${p.path.join(' → ')}: ${p.license}: ${p.reason}`;
function md(text: string) {
  return text.replace(/[\\`*_{}\[\]()<>#+.!|&~@]/g, '\\$&');
}
export function render(r: Report, format: string): string {
  const blocked = r.violations.map((i) => r.packages[i]);
  const title = `LicGuard · ${r.policy.preset} · ${r.packages.length} packages · ${blocked.length} violations`;
  switch (format) {
    case 'text':
      return [
        title,
        ...r.packages.map((p) => `${p.allowed ? 'PASS' : 'BLOCK'} ${message(p)}`),
        r.disclaimer,
      ].join('\n');
    case 'markdown':
      return [
        `## ${title}`,
        '',
        ...blocked.map((p) => `- **Block** ${md(message(p))}`),
        '',
        ...Object.entries(r.breakdown).map(([id, n]) => `- ${md(id)}: ${n}`),
        '',
        r.disclaimer,
      ].join('\n');
    case 'annotations':
      return blocked
        .map(
          (p) =>
            `::error file=${r.filename},title=LicGuard::${message(p).replaceAll('%', '%25').replaceAll('\r', '%0D').replaceAll('\n', '%0A')}`,
        )
        .join('\n');
    case 'json':
      return JSON.stringify(r, null, 2);
    case 'sarif':
      return JSON.stringify(
        {
          $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
          version: '2.1.0',
          runs: [
            {
              tool: {
                driver: {
                  name: 'LicGuard',
                  version: '1.0.0',
                  rules: [
                    { id: 'license-policy', shortDescription: { text: 'License policy violation' } },
                  ],
                },
              },
              results: blocked.map((p) => ({
                ruleId: 'license-policy',
                level: 'error',
                message: { text: message(p) },
                locations: [{ physicalLocation: { artifactLocation: { uri: r.filename } } }],
              })),
            },
          ],
        },
        null,
        2,
      );
    default:
      throw new InputError('Unknown scan format');
  }
}
