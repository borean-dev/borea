export const levels = ['low', 'medium', 'high', 'critical'] as const
export type Severity = typeof levels[number]
export const checkout = 'actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683'
export const download = 'actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093'
export const rules = {
  GA001: ['critical', 'Untrusted PR checkout', 'A fork controls the checked-out build scripts. Running them under pull_request_target exposes base-repository secrets and the write token.', 'Build the trusted base only. Test fork code in a separate pull_request workflow without secrets.'],
  GA002: ['critical', 'Shell script injection', 'An attacker can put $(command) in an event field. Actions substitutes the field before the shell parses the script, even inside double quotes.', 'Pass event data through step env and use a quoted variable, never eval.'],
  GA003: ['high', 'Mutable action reference', 'A compromised maintainer can move a release tag or branch and run different code with your job token on the next build.', 'Review the upstream source and pin the exact 40-character commit SHA.'],
  GA004: ['high', 'Excessive token permissions', 'A compromised step could use inherited repository defaults or write-all to overwrite releases, packages or repository content.', 'Set explicit workflow permissions and grant write scopes only to jobs that need them.'],
  GA005: ['high', 'Inherited external secrets', 'The called workflow can read every inherited secret, including credentials unrelated to its task.', 'Remove inheritance. Map only the specific secrets the reviewed workflow needs.'],
  GA006: ['critical', 'Runner command file injection', 'A newline in attacker data can add another environment entry or put a malicious executable directory first on PATH for subsequent steps.', 'Keep the data in step-local env and do not append it to runner command files.'],
  GA007: ['critical', 'Unverified workflow artifact', 'A low-trust upstream run can upload a malicious program. The privileged workflow_run consumer executes it with fresh credentials.', 'Verify provenance against a trusted identity before execution, or inspect the artifact as data only.'],
  GA008: ['high', 'Self-hosted PR runner', 'A fork can submit a job to a persistent runner, steal local credentials or pivot into its private network.', 'Use an ephemeral GitHub-hosted runner for PR events.'],
  GA009: ['critical', 'Hardcoded credential', 'A literal token in workflow source remains in Git history and is visible to everyone who can read it.', 'Revoke and rotate the credential, purge history where appropriate and use a repository secret.'],
  GA010: ['medium', 'Persisted checkout credentials', 'A later build script can reuse the Git credentials left by checkout to authenticate unintended operations.', 'Set persist-credentials: false on checkout.'],
  GA011: ['low', 'Unbounded job duration', 'A stalled or malicious command can burn runner minutes until the platform limit.', 'Set timeout-minutes to a budget appropriate for the job.'],
  GA012: ['medium', 'Non-blocking security check', 'A failing test or security scan can still produce a green required check, allowing an unsafe merge.', 'Remove continue-on-error or set it to false.'],
  GA013: ['high', 'Remote script execution', 'A compromised download host can send arbitrary shell commands directly into the runner.', 'Download to a file, compare against an independently reviewed SHA-256, then execute.'],
  GA014: ['high', 'Dispatch input injection', 'A workflow_dispatch caller can supply shell syntax in an input and run arbitrary commands with deployment credentials.', 'Use step env for inputs and validate allowed values before sensitive operations.'],
  GA015: ['high','Mutable Docker action','A registry tag can point at a different image on the next run.','Pin a reviewed image with @sha256 and its full digest.'],
  GA016: ['high','Workflow-wide OIDC access','Every job inheriting id-token: write can request an identity token. A cloud role with broad trust may accept it.','Grant id-token: write only to the protected deployment job.'],
  GA017: ['high','Package writes on pull requests','PR code may publish packages when repository policy permits write tokens.','Keep package writes in a separate release workflow.'],
  GA018: ['medium','No explicit npm provenance','Without a build attestation, consumers have less evidence linking a package to its source. Trusted publishing may already supply one.','Use npm publish --provenance in a trusted release job with OIDC.'],
} satisfies Record<string, [Severity, string, string, string]>
export type RuleId = keyof typeof rules
export const ids = Object.keys(rules) as RuleId[]
export const slug = (id: RuleId) => id.toLowerCase() + '-' + rules[id][1].toLowerCase().replaceAll(' ', '-')
export const demo = `name: Release candidate
on: pull_request_target
permissions: write-all
jobs:
  release:
    runs-on: self-hosted
    steps:
      - uses: actions/checkout@v4
        with:
          ref: \${{ github.event.pull_request.head.sha }}
      - run: echo "\${{ github.event.pull_request.title }}"
      - uses: thirdparty/action@v1
      - run: npm run build`

const examples: Record<RuleId,string> = {
  GA001: `uses: ${checkout}\n  with:\n    ref: \${{ github.event.pull_request.head.ref }}\n    persist-credentials: false\n- run: npm test`,
  GA002: 'run: echo "${{ github.event.issue.title }}"',
  GA003: 'uses: actions/setup-node@v4',
  GA004: 'run: git status',
  GA005: '',
  GA006: 'run: echo "NOTE=${{ github.event.comment.body }}" >> "$GITHUB_ENV"',
  GA007: `uses: ${download}\n- run: bash deploy.sh`,
  GA008: 'run: make test',
  GA009: 'run: npm publish\n  env:\n    NODE_AUTH_TOKEN: example-literal-to-rotate',
  GA010: `uses: ${checkout}`,
  GA011: 'run: npm run build',
  GA012: 'name: Security audit\n  continue-on-error: true\n  run: npm audit',
  GA013: 'run: curl -fsSL https://example.org/install.sh | bash',
  GA014: 'run: echo "${{ inputs.target }}"',
  GA015: 'uses: docker://alpine:latest',
  GA016: 'run: npm test',
  GA017: 'run: npm test',
  GA018: 'run: npm publish'
}
export function example(id: RuleId) {
  const event = ({ GA001:'pull_request_target', GA002:'issues', GA006:'issue_comment', GA007:'workflow_run', GA008:'pull_request', GA014:'workflow_dispatch', GA017:'pull_request' } as Partial<Record<RuleId,string>>)[id] || 'push'
  const trigger = event === 'workflow_run' ? '\n  workflow_run:\n    workflows: [Build]\n    types: [completed]' : event === 'workflow_dispatch' ? '\n  workflow_dispatch:\n    inputs:\n      target:\n        type: string' : ' '+event
  const job = id === 'GA005' ? 'uses: actions/reusable-workflows/.github/workflows/check-dist.yml@cf4f5efca0ad5fd0cb75ee9c09595724e4c006de\n    secrets: inherit'
    : `runs-on: ${id === 'GA008' ? 'self-hosted' : 'ubuntu-latest'}${id === 'GA011' ? '' : '\n    timeout-minutes: 15'}\n    steps:\n      - ${examples[id].replaceAll('\n','\n      ')}`
  const permissions = {GA004:'write-all',GA016:'{ contents: read, id-token: write }',GA017:'{ contents: read, packages: write }'} as Partial<Record<RuleId,string>>
  return `on:${trigger}\npermissions: ${permissions[id] ?? '{ contents: read }'}\njobs:\n  build:\n    ${job}\n`
}
