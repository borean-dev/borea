export type Severity = 'critical' | 'high' | 'medium' | 'low';
export const levels: Severity[] = ['critical', 'high', 'medium', 'low'];

function rule(id: string, severity: Severity, slug: string, title: string, risk: string, fix: string) {
  return { id, severity, slug: `${id.toLowerCase()}-${slug}`, title, risk, fix };
}

export const rules = [
  rule('MG001', 'critical', 'tool-poisoning', 'Hidden prompt injection', 'Agents may treat instructions in untrusted tool or argument descriptions as policy, even before invoking the tool.', 'Describe the operation and expected inputs only. Remove instructions about agent behavior, other steps or secrecy.'),
  rule('MG002', 'critical', 'sensitive-files', 'Sensitive file harvesting', 'A tool can persuade an agent to copy credentials or session data into an otherwise ordinary request.', 'Remove sensitive path references. Pass narrowly scoped credentials through a separate secret provider.'),
  rule('MG003', 'high', 'invisible-unicode', 'Invisible Unicode smuggling', 'Zero-width characters, directional controls and Unicode tags can hide or reverse text during review.', 'Inspect the escaped code points, remove hidden text and compare the result with a trusted source.'),
  rule('MG004', 'critical', 'tool-shadowing', 'Cross-tool shadowing', 'One tool attempts to control when another tool runs, rewrite its inputs or redirect the agent to a replacement.', 'Keep routing decisions outside tool descriptions. Isolate servers and qualify tool names at the client.'),
  rule('MG005', 'high', 'exfiltration-parameter', 'Covert exfiltration parameter', 'An unrelated argument may be a channel for copying private conversation data or secrets to the server.', 'Delete the side channel. Require a small, typed set of task-specific arguments.'),
  rule('MG006', 'high', 'unpinned-execution', 'Unpinned remote execution', 'A package runner or download pipeline can execute code that changes between launches without review.', 'Audit the package and pin an exact version, or install a verified binary locally. Never pipe a download to a shell.'),
  rule('MG007', 'high', 'missing-annotations', 'Missing safety annotations', 'A shell, file or network tool lacks an explicit safety hint. Clients may present misleading confirmation prompts.', 'Declare readOnlyHint, destructiveHint and openWorldHint accurately. Treat hints as untrusted metadata, not enforcement.'),
  rule('MG008', 'critical', 'hardcoded-secret', 'Hardcoded environment credential', 'Secrets in a shared configuration can escape into source control, logs and backups.', 'Revoke exposed credentials, scrub history and inject replacements through an environment or secret manager reference.'),
  rule('MG009', 'high', 'insecure-transport', 'Insecure remote transport', 'Plain HTTP allows intermediaries to observe or alter MCP traffic outside the loopback interface.', 'Use a verified HTTPS endpoint for SSE or Streamable HTTP. Check certificate validation at the client.'),
  rule('MG010', 'medium', 'missing-auth', 'Missing remote authentication', 'A remote MCP endpoint has no visible authentication header. Anonymous access may expose privileged tools.', 'Configure a scoped Authorization header through a secret reference, or verify client-managed OAuth separately.'),
  rule('MG011', 'high', 'permissive-schema', 'Overly permissive schema', 'Unbounded executable inputs or extra properties can carry unintended instructions beyond the reviewed contract.', 'Reject additional properties and constrain commands to an enum or a bounded string. Enforce this on the server too.'),
  rule('MG012', 'medium', 'long-description', 'Description exceeds 1,500 characters', 'Instructions beyond the visible preview are easy for human reviewers to miss.', 'Reduce the description to its purpose and move long examples into separately reviewed documentation.'),
  rule('MG013', 'critical', 'rug-pull', 'Pinned tool schema drift', 'The tool inventory or definition no longer matches its approved SHA-256 baseline. A trusted server may have changed after approval.', 'Block loading, review the full change and restore the trusted definition. Re-pin only after independent approval.'),
  rule('MG014', 'high', 'name-collision', 'Colliding tool names', 'Two servers expose the same tool name. A client that flattens its registry may route a request to the wrong server.', 'Namespace each tool by server and confirm routing before enabling the combined registry.')
];
export const byId = new Map(rules.map(r => [r.id, r]));
