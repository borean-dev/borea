export const levels = ['low', 'medium', 'high'] as const;
export type Severity = typeof levels[number];
function rule(severity: Severity, title: string, why: string) { return { severity, title, why }; }
export const rules = {
  DW001: rule('high', 'Index build stops writes', 'A plain index build holds SHARE through the scan. Build concurrently in autocommit.'),
  DW002: rule('high', 'Blocking index drop', 'DROP INDEX takes ACCESS EXCLUSIVE on the parent table. Drop one index concurrently outside a transaction.'),
  DW003: rule('high', 'Concurrent index inside transaction', 'PostgreSQL rejects concurrent index operations in a transaction block. Disable the runner transaction for this step.'),
  DW004: rule('high', 'Column type may rewrite the heap', 'Unless the conversion is metadata-only, PostgreSQL rewrites the table under ACCESS EXCLUSIVE. Expand and dual-write before cutover.'),
  DW005: rule('high', 'Potentially volatile default', 'A volatile default is evaluated per existing row under ACCESS EXCLUSIVE. Add nullable, set the future default and backfill in batches.'),
  DW006: rule('high', 'NOT NULL scan under exclusive lock', 'Without a validated proof PostgreSQL checks every row under ACCESS EXCLUSIVE. Validate a non-null CHECK separately first.'),
  DW007: rule('high', 'Foreign key checks existing rows', 'Validation holds SHARE ROW EXCLUSIVE on both relations during the scan. Add NOT VALID, then validate after commit.'),
  DW008: rule('high', 'Constraint builds a blocking index', 'UNIQUE and PRIMARY KEY build indexes under ACCESS EXCLUSIVE. Build a unique index concurrently, then attach it.'),
  DW009: rule('medium', 'No bounded lock_timeout', 'A waiting lock can queue later requests behind it. Bound lock acquisition time and retry with backoff.'),
  DW010: rule('high', 'VACUUM FULL rewrites the table', 'Compaction holds ACCESS EXCLUSIVE. Plain VACUUM permits traffic but does not guarantee disk reclamation.'),
  DW011: rule('high', 'CLUSTER rewrites the table', 'Physical reordering excludes readers and writers. Schedule a maintenance window for this operation.'),
  DW012: rule('high', 'Explicit lock blocks traffic', 'The requested table lock conflicts with normal writes until transaction end. Review the critical section and use NOWAIT.'),
  DW013: rule('high', 'Destructive table drop', 'Dropping the table excludes readers and removes data. Retire all callers and verify a recoverable backup first.'),
  DW014: rule('high', 'Destructive truncate', 'TRUNCATE excludes readers and removes all rows. Archive first and consider incremental retention deletes.'),
  DW015: rule('high', 'Blocking CHECK validation', 'An immediate CHECK scans existing rows under ACCESS EXCLUSIVE. Split installation from validation.'),
  DW016: rule('high', 'Unsupported PostgreSQL version', 'This syntax is newer than the selected PostgreSQL server.'),
  DW017: rule('high', 'Protected table change', 'Workspace policy requires explicit review of this relation.'),
  DW018: rule('high', 'Required column without a value', 'Existing rows cannot satisfy this NOT NULL constraint. Add a nullable column, populate it, then enforce.'),
  DW019: rule('low', 'Unbounded statement duration', 'The runner policy requires a statement_timeout in addition to the lock wait budget.'),
  DW020: rule('high', 'Column removal', 'Dropping a column is destructive and needs ACCESS EXCLUSIVE. Stop reading and writing it before removal.'),
};
export type RuleId = keyof typeof rules;
export const modes = ['ACCESS SHARE','ROW SHARE','ROW EXCLUSIVE','SHARE UPDATE EXCLUSIVE','SHARE','SHARE ROW EXCLUSIVE','EXCLUSIVE','ACCESS EXCLUSIVE'] as const;
export type Mode = typeof modes[number];
export function blocked(mode: Mode) {
  const operations: string[] = [];
  if (mode === 'ACCESS EXCLUSIVE') operations.push('SELECT');
  if (modes.indexOf(mode) >= modes.indexOf('SHARE')) operations.push('INSERT','UPDATE','DELETE');
  return operations;
}
