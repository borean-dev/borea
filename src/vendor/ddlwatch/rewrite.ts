export const timeout = "SET lock_timeout = '2s';";

// Keep names under PostgreSQL's 63-byte limit even for long quoted identifiers.
export function generated(table: string, field: string, suffix: string) {
  let hash = 2166136261;
  for (const c of table + ':' + field) hash = Math.imul(hash ^ c.charCodeAt(0), 16777619);
  return `dw_${field.replace(/[^a-z0-9_]/gi, '').slice(0, 32).toLowerCase()}_${(hash >>> 0).toString(36)}_${suffix}`;
}

export function enforce(table: string, col: string) {
  const alter = `ALTER TABLE ${table}`, proof = generated(table, col, 'nn');
  return `-- Ensure writers supply values; repair existing NULLs before validation.
${alter} ADD CONSTRAINT ${proof} CHECK (${col} IS NOT NULL) NOT VALID;
-- Commit before validation; run each following statement separately.
${alter} VALIDATE CONSTRAINT ${proof};
${alter} ALTER COLUMN ${col} SET NOT NULL;
${alter} DROP CONSTRAINT ${proof};`;
}

function batch(table: string, col: string, value: string, predicate: string) {
  return `-- Repeat in separate commits until zero rows; recheck for skipped rows.
WITH dw_batch AS (
  SELECT tableoid, ctid FROM ${table} WHERE ${predicate}
  LIMIT 1000 FOR UPDATE SKIP LOCKED
)
UPDATE ${table} SET ${col} = ${value}
WHERE (tableoid, ctid) IN (SELECT tableoid, ctid FROM dw_batch);
SELECT count(*) AS remaining FROM ${table} WHERE ${predicate};`;
}

export function expand(table: string, col: string, type: string, value: string, required: boolean) {
  const alter = `ALTER TABLE ${table}`;
  const add = `${alter} ADD COLUMN ${col} ${type};`;
  if (!value) return `${add}\n-- STOP: deploy writers and batch-fill existing rows with an approved business value.\n${enforce(table, col)}`;
  return `BEGIN;
${add}
${alter} ALTER COLUMN ${col} SET DEFAULT ${value};
COMMIT;
${batch(table, col, value, `${col} IS NULL`)}${required ? '\n' + enforce(table, col) : ''}`;
}

export function convert(table: string, col: string, type: string, expression: string) {
  const shadow = generated(table, col, 'new'), old = generated(table, col, 'old');
  const alter = `ALTER TABLE ${table}`;
  const value = expression || `CAST(${col} AS ${type})`;
  return `${alter} ADD COLUMN ${shadow} ${type};
-- Deploy dual writes using the same conversion before starting the backfill.
${batch(table, shadow, value, `${shadow} IS NULL AND ${col} IS NOT NULL`)}
-- STOP until parity, defaults, grants, constraints, indexes and dependent objects
-- are verified on the shadow column. Coordinate writer cutover with these renames.
BEGIN;
${alter} RENAME COLUMN ${col} TO ${old};
${alter} RENAME COLUMN ${shadow} TO ${col};
COMMIT;
-- Retain the original column for rollback; account for its write constraints.`;
}
