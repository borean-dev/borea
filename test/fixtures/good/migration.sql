-- CREATE INDEX idx ON orders(id);
CREATE INDEX CONCURRENTLY idx ON orders(id);
SET lock_timeout = '2s';
ALTER TABLE orders ALTER COLUMN status SET NOT NULL;
ALTER TABLE orders ALTER COLUMN quantity TYPE bigint;
