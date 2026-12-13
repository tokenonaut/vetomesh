BEGIN;
SET LOCAL search_path = pg_catalog, pg_temp;

CREATE SCHEMA vetomesh_response;
REVOKE ALL ON SCHEMA vetomesh_response FROM PUBLIC;

CREATE TABLE vetomesh_response.tenant_logins (
    login_role regrole PRIMARY KEY,
    tenant_id text COLLATE "C" NOT NULL CHECK (
        length(tenant_id) <= 128 AND tenant_id ~ '^[a-z][a-z0-9]*([._-][a-z0-9]+)*$'
    )
);

CREATE FUNCTION vetomesh_response.authorized_tenant()
RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
    SELECT t.tenant_id
    FROM vetomesh_response.tenant_logins AS t
    JOIN pg_catalog.pg_roles AS r ON r.oid = t.login_role
    WHERE r.rolname = session_user
$$;
REVOKE ALL ON FUNCTION vetomesh_response.authorized_tenant() FROM PUBLIC;

CREATE TABLE vetomesh_response.reservations (
    tenant_id text COLLATE "C" NOT NULL CHECK (
        length(tenant_id) <= 128 AND tenant_id ~ '^[a-z][a-z0-9]*([._-][a-z0-9]+)*$'
    ),
    originating_transaction_id uuid NOT NULL,
    binding_id uuid NOT NULL,
    action smallint NOT NULL CHECK (action BETWEEN 1 AND 3),
    request_digest text COLLATE "C" NOT NULL CHECK (request_digest ~ '^sha256:[0-9a-f]{64}$'),
    plan_digest text COLLATE "C" NOT NULL CHECK (plan_digest ~ '^sha256:[0-9a-f]{64}$'),
    response_id uuid NOT NULL DEFAULT pg_catalog.gen_random_uuid(),
    lifecycle_transaction_id uuid NOT NULL DEFAULT pg_catalog.gen_random_uuid(),
    -- The validated tuple encodes as ASCII and cannot contain bytea escape characters.
    lifecycle_idempotency_key text COLLATE "C" GENERATED ALWAYS AS (
        'response-' || pg_catalog.encode(pg_catalog.sha256(
            (E'vetomesh-response-child-v1\n' || tenant_id || E'\n' || originating_transaction_id::text ||
             E'\n' || action::text || E'\n' || binding_id::text)::bytea
        ), 'hex')
    ) STORED NOT NULL,
    PRIMARY KEY (tenant_id, originating_transaction_id),
    UNIQUE (tenant_id, response_id),
    UNIQUE (tenant_id, lifecycle_transaction_id),
    UNIQUE (tenant_id, lifecycle_idempotency_key)
);

ALTER TABLE vetomesh_response.reservations ENABLE ROW LEVEL SECURITY;
ALTER TABLE vetomesh_response.reservations FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_reservations ON vetomesh_response.reservations
    USING (tenant_id = (SELECT vetomesh_response.authorized_tenant()))
    WITH CHECK (tenant_id = (SELECT vetomesh_response.authorized_tenant()));

COMMIT;
