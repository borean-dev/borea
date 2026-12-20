export const levels = { medium: 1, high: 2, critical: 3 } as const;
export type Severity = keyof typeof levels;
export type RuleId = keyof typeof rules;
export type Rule = { title: string; severity: Severity; slug: string; detail: string; example: string; path: string };
const hba = 'pg_hba.conf', conf = 'postgresql.conf', sql = 'migration.sql';
function rule(severity: Severity, slug: string, title: string, detail: string, path: string, example: string): Rule {
  return { severity, slug, title, detail, path, example };
}
export const rules = {
  PG001: rule('critical', 'trust-authentication', 'Trust authentication', 'A matching client can claim any allowed role without a password. Rotate credentials to SCRAM before switching methods.', hba, 'hostssl all all 10.2.0.0/24 trust'),
  PG002: rule('high', 'weak-password-authentication', 'Weak password authentication', 'Password authentication can expose cleartext secrets; MD5 is legacy. Check driver compatibility and reset role passwords with SCRAM enabled.', hba, 'hostssl app app 10.2.0.0/24 md5'),
  PG003: rule('high', 'unencrypted-host', 'Remote connections without TLS', 'A host rule can admit unencrypted sessions. Install a trusted certificate, enable SSL and require hostssl. Use verify-full on clients.', hba, 'host app app 10.2.0.0/24 scram-sha-256'),
  PG004: rule('critical', 'unrestricted-cidr', 'Unrestricted client network', 'The rule matches every address in its IP family. The patch restricts it to loopback; substitute the reviewed application subnet before rollout.', hba, 'hostssl all all 0.0.0.0/0 scram-sha-256'),
  PG005: rule('high', 'ssl-disabled', 'TLS disabled', 'Unencrypted transport exposes queries and results. Provision certificates and enforce hostssl alongside this change.', conf, 'ssl = off'),
  PG006: rule('high', 'md5-password-storage', 'MD5 password storage', 'New passwords use a legacy verifier. Switch to SCRAM and rotate existing passwords; changing the setting alone does not migrate them.', conf, 'password_encryption = md5'),
  PG007: rule('high', 'wildcard-listener', 'Wildcard listener without verified controls', 'All interfaces accept connection attempts. Limit listening addresses or verify TLS and restrictive HBA rules together. Restart after changing listeners.', conf, "listen_addresses = '*'"),
  PG008: rule('medium', 'connection-logging', 'Connection audit gap', 'Missing session events make incident reconstruction harder. Log connections and disconnections and protect log access.', conf, 'log_connections = off\nlog_disconnections = off'),
  PG009: rule('critical', 'definer-search-path', 'Unsafe SECURITY DEFINER search path', 'An object on a caller-controlled path may run with owner rights. Pin a trusted path, put temporary objects last and schema-qualify references.', sql, 'CREATE FUNCTION app_count() RETURNS bigint LANGUAGE sql SECURITY DEFINER AS $$ SELECT count(*) FROM public.orders $$;'),
  PG010: rule('high', 'public-schema-grants', 'PUBLIC can create schema objects', 'PUBLIC includes every role. Revoke CREATE on the public schema and grant it only to trusted migration owners.', sql, 'GRANT ALL ON SCHEMA public TO PUBLIC;'),
  PG011: rule('critical', 'elevated-role', 'Elevated application role', 'Application roles should not administer roles, bypass tenant policies or act as superusers. Use a separate migration identity.', sql, 'ALTER ROLE app SUPERUSER;'),
  PG012: rule('high', 'tenant-rls', 'Incomplete tenant row security', 'Enable and force RLS to include table owners. Define and test tenant policies before rollout: without applicable policies access defaults to deny.', sql, 'CREATE TABLE orders (id bigint, tenant_id uuid NOT NULL);'),
  PG013: rule('high', 'permissive-write-policy', 'Unconditional RLS write policy', 'A permissive rule can allow writes across tenants. The patch denies that predicate; replace it with a verified tenant check and test both old and new rows.', sql, 'CREATE POLICY change_orders ON orders FOR UPDATE USING (true);'),
  PG014: rule('critical', 'server-code-execution', 'Server-side command execution', 'PROGRAM and untrusted languages expose host privileges. Remove these operations from application migrations; use a separately reviewed administrative workflow.', sql, "COPY orders TO PROGRAM 'cat';")
} satisfies Record<string, Rule>;
export const ids = Object.keys(rules) as RuleId[];
export type Source = { path: string; content: string };
export type Finding = { ruleId: RuleId; severity: Severity; title: string; path: string; line: number; fix: string };
export const demo: Source[] = [
  { path: hba, content: 'host all all 0.0.0.0/0 trust\nhost app app 10.2.0.0/24 md5' },
  { path: conf, content: "ssl = off\nlisten_addresses = '*'\npassword_encryption = md5\nlog_connections = off\nlog_disconnections = off" },
  { path: sql, content: ['PG010', 'PG012', 'PG009', 'PG011', 'PG013', 'PG014'].map(id => rules[id as RuleId].example).join('\n') }
];
