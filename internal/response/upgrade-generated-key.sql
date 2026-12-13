BEGIN;
SET LOCAL search_path = pg_catalog, pg_temp;

ALTER TABLE vetomesh_response.reservations
    ADD COLUMN derived_lifecycle_idempotency_key text COLLATE "C" GENERATED ALWAYS AS (
        'response-' || pg_catalog.encode(pg_catalog.sha256(
            (E'vetomesh-response-child-v1\n' || tenant_id || E'\n' || originating_transaction_id::text ||
             E'\n' || action::text || E'\n' || binding_id::text)::bytea
        ), 'hex')
    ) STORED NOT NULL;

-- Validate before replacing the old column. A mismatch aborts the transaction.
ALTER TABLE vetomesh_response.reservations
    ADD CONSTRAINT existing_lifecycle_key_matches
    CHECK (lifecycle_idempotency_key = derived_lifecycle_idempotency_key);

ALTER TABLE vetomesh_response.reservations
    DROP CONSTRAINT existing_lifecycle_key_matches,
    DROP COLUMN lifecycle_idempotency_key;
ALTER TABLE vetomesh_response.reservations
    RENAME COLUMN derived_lifecycle_idempotency_key TO lifecycle_idempotency_key;
ALTER TABLE vetomesh_response.reservations
    ADD UNIQUE (tenant_id, lifecycle_idempotency_key);

COMMIT;
