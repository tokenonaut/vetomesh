BEGIN;

CREATE SCHEMA vetomesh_fleet;
REVOKE ALL ON SCHEMA vetomesh_fleet FROM PUBLIC;

CREATE TABLE vetomesh_fleet.tenant_logins (
    login_role regrole PRIMARY KEY,
    tenant_id text COLLATE "C" NOT NULL CHECK (
        length(tenant_id) <= 128 AND tenant_id ~ '^[a-z][a-z0-9]*([._-][a-z0-9]+)*$'
    )
);

CREATE FUNCTION vetomesh_fleet.authorized_tenant()
RETURNS text LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
    SELECT t.tenant_id FROM vetomesh_fleet.tenant_logins AS t
    JOIN pg_catalog.pg_roles AS r ON r.oid = t.login_role
    WHERE r.rolname = session_user
$$;
REVOKE ALL ON FUNCTION vetomesh_fleet.authorized_tenant() FROM PUBLIC;

CREATE TABLE vetomesh_fleet.enrollments (
    tenant_id text COLLATE "C" NOT NULL,
    deployment_uid uuid NOT NULL,
    controller_login regrole NOT NULL,
    desired_generation bigint NOT NULL CHECK (desired_generation > 0),
    controller_epoch bigint NOT NULL CHECK (controller_epoch > 0),
    recovery_epoch bigint NOT NULL CHECK (recovery_epoch >= 0),
    PRIMARY KEY (tenant_id, deployment_uid)
);

CREATE TABLE vetomesh_fleet.decisions (
    tenant_id text COLLATE "C" NOT NULL,
    deployment_uid uuid NOT NULL,
    revision bigint NOT NULL CHECK (revision > 0),
    request_id uuid NOT NULL,
    request_digest text COLLATE "C" NOT NULL CHECK (request_digest ~ '^sha256:[0-9a-f]{64}$'),
    desired_generation bigint NOT NULL CHECK (desired_generation > 0),
    controller_epoch bigint NOT NULL CHECK (controller_epoch > 0),
    recovery_epoch bigint NOT NULL CHECK (recovery_epoch >= 0),
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    snapshot jsonb NOT NULL,
    decision jsonb NOT NULL,
    PRIMARY KEY (tenant_id, deployment_uid, revision),
    UNIQUE (tenant_id, deployment_uid, request_id)
);

ALTER TABLE vetomesh_fleet.decisions ENABLE ROW LEVEL SECURITY;
ALTER TABLE vetomesh_fleet.decisions FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_decisions ON vetomesh_fleet.decisions
    USING (tenant_id = (SELECT vetomesh_fleet.authorized_tenant()))
    WITH CHECK (tenant_id = (SELECT vetomesh_fleet.authorized_tenant()));

CREATE FUNCTION vetomesh_fleet.append_decision(
    p_expected_tenant text, p_deployment uuid, p_request uuid, p_previous bigint, p_generation bigint,
    p_controller bigint, p_recovery bigint, p_digest text, p_snapshot jsonb,
    p_decision jsonb, p_valid_until_ms bigint
) RETURNS timestamptz LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    tenant text;
    authority vetomesh_fleet.enrollments%ROWTYPE;
    prior vetomesh_fleet.decisions%ROWTYPE;
    stamp timestamptz;
    evaluation_ms bigint;
    recorded_ms bigint;
BEGIN
    IF p_expected_tenant IS NULL THEN
        RAISE EXCEPTION 'fleet login is not enrolled' USING ERRCODE = '42501';
    END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended('vetomesh-fleet:' || p_expected_tenant || ':' || p_deployment::text, 0));
    SELECT t.tenant_id INTO tenant FROM vetomesh_fleet.tenant_logins AS t
        JOIN pg_catalog.pg_roles AS r ON r.oid = t.login_role
        WHERE r.rolname = session_user FOR SHARE OF t;
    IF tenant COLLATE "C" IS DISTINCT FROM p_expected_tenant COLLATE "C" THEN
        RAISE EXCEPTION 'fleet login tenant enrollment changed' USING ERRCODE = '42501';
    END IF;
    SELECT * INTO authority FROM vetomesh_fleet.enrollments
        WHERE tenant_id = tenant AND deployment_uid = p_deployment FOR SHARE;
    IF NOT FOUND OR NOT EXISTS (
        SELECT FROM pg_catalog.pg_roles WHERE oid = authority.controller_login AND rolname = session_user
    ) THEN
        RAISE EXCEPTION 'deployment has no rollout enrollment for this login' USING ERRCODE = '42501';
    END IF;
    IF p_generation IS DISTINCT FROM authority.desired_generation OR
       p_controller IS DISTINCT FROM authority.controller_epoch OR p_recovery IS DISTINCT FROM authority.recovery_epoch THEN
        RAISE EXCEPTION 'fleet generation or epoch changed' USING ERRCODE = '40001';
    END IF;
    SELECT * INTO prior FROM vetomesh_fleet.decisions
        WHERE tenant_id = tenant AND deployment_uid = p_deployment ORDER BY revision DESC LIMIT 1;
    IF p_previous IS DISTINCT FROM coalesce(prior.revision, 0) OR
       p_generation < prior.desired_generation OR p_controller < prior.controller_epoch OR p_recovery < prior.recovery_epoch THEN
        RAISE EXCEPTION 'fleet journal head changed' USING ERRCODE = '40001';
    END IF;
    IF p_snapshot IS NULL OR p_decision IS NULL OR octet_length(p_snapshot::text) > 4000000 OR octet_length(p_decision::text) > 4000000 THEN
        RAISE EXCEPTION 'fleet record exceeds bounds' USING ERRCODE = '22023';
    END IF;
    IF p_decision->>'Revision' IS DISTINCT FROM (p_previous+1)::text OR
       p_decision->>'Generation' IS DISTINCT FROM p_generation::text OR
       p_decision->>'ControllerEpoch' IS DISTINCT FROM p_controller::text OR
       p_decision->>'RecoveryEpoch' IS DISTINCT FROM p_recovery::text OR
       jsonb_typeof(p_decision->'EvaluatedAt') IS DISTINCT FROM 'number' OR
       p_decision->>'EvaluatedAt' !~ '^[1-9][0-9]{0,18}$' OR
       jsonb_typeof(p_decision->'Complete') IS DISTINCT FROM 'boolean' OR
       coalesce(p_decision->>'Outcome', '') NOT IN ('HOLD','ADVANCE') OR
       (p_generation IS DISTINCT FROM prior.desired_generation AND coalesce(p_valid_until_ms, 0) <= 0) OR
       ((p_decision->>'Outcome' = 'ADVANCE' OR p_decision->'Complete' = 'true'::jsonb) AND (coalesce(p_valid_until_ms, 0) <= 0 OR
        p_decision->>'FreshThrough' IS DISTINCT FROM p_valid_until_ms::text)) THEN
        RAISE EXCEPTION 'fleet decision disagrees with append scope' USING ERRCODE = '22023';
    END IF;
    stamp := clock_timestamp();
    recorded_ms := floor(extract(epoch FROM stamp)*1000)::bigint;
    evaluation_ms := (p_decision->>'EvaluatedAt')::bigint;
    -- Keep the previous recording at its native precision when comparing to a millisecond evaluation.
    IF evaluation_ms < (prior.decision->>'EvaluatedAt')::bigint OR
       evaluation_ms < extract(epoch FROM prior.recorded_at)*1000 OR
       recorded_ms < evaluation_ms OR stamp < prior.recorded_at THEN
        RAISE EXCEPTION 'fleet evaluation clock precedes the journal' USING ERRCODE = '40001';
    END IF;
    IF p_valid_until_ms > 0 AND recorded_ms >= p_valid_until_ms THEN
        RAISE EXCEPTION 'fleet evidence expired before recording' USING ERRCODE = '40001';
    END IF;
    INSERT INTO vetomesh_fleet.decisions (tenant_id, deployment_uid, revision, request_id,
        request_digest, desired_generation, controller_epoch, recovery_epoch, recorded_at, snapshot, decision)
    VALUES (tenant, p_deployment, p_previous+1, p_request, p_digest,
        p_generation, p_controller, p_recovery, stamp, p_snapshot, p_decision);
    RETURN stamp;
END
$$;
REVOKE ALL ON FUNCTION vetomesh_fleet.append_decision(text, uuid, uuid, bigint, bigint, bigint, bigint, text, jsonb, jsonb, bigint) FROM PUBLIC;

COMMIT;
