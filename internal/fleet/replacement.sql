BEGIN;

CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE vetomesh_fleet.replacement_enrollments (
    tenant_id text COLLATE "C" NOT NULL,
    deployment_uid uuid NOT NULL,
    transition_uid uuid NOT NULL,
    observer_login regrole NOT NULL,
    scope_digest text COLLATE "C" NOT NULL CHECK (scope_digest ~ '^sha256:[0-9a-f]{64}$'),
    verifier_secret bytea NOT NULL CHECK (octet_length(verifier_secret) = 32),
    PRIMARY KEY (tenant_id, deployment_uid, transition_uid)
);
REVOKE ALL ON vetomesh_fleet.replacement_enrollments FROM PUBLIC;

CREATE TABLE vetomesh_fleet.replacement_history (
    tenant_id text COLLATE "C" NOT NULL,
    deployment_uid uuid NOT NULL,
    transition_uid uuid NOT NULL,
    phase text COLLATE "C" NOT NULL CHECK (phase IN ('ORIGINAL','SUCCESSOR')),
    scope_digest text COLLATE "C" NOT NULL CHECK (scope_digest ~ '^sha256:[0-9a-f]{64}$'),
    desired_generation bigint NOT NULL CHECK (desired_generation > 0),
    controller_epoch bigint NOT NULL CHECK (controller_epoch > 0),
    recovery_epoch bigint NOT NULL CHECK (recovery_epoch >= 0),
    recorded_at timestamptz NOT NULL,
    sample bytea NOT NULL CHECK (octet_length(sample) BETWEEN 1 AND 16384),
    terminal bytea CHECK (octet_length(terminal) BETWEEN 1 AND 16384),
    census bytea NOT NULL CHECK (octet_length(census) BETWEEN 1 AND 32768),
    admission bytea NOT NULL CHECK (octet_length(admission) BETWEEN 1 AND 8192),
    publication bytea CHECK (octet_length(publication) BETWEEN 1 AND 16384),
    CHECK ((phase = 'ORIGINAL' AND terminal IS NULL) OR (phase = 'SUCCESSOR' AND terminal IS NOT NULL)),
    PRIMARY KEY (tenant_id, deployment_uid, transition_uid, phase)
);
REVOKE ALL ON vetomesh_fleet.replacement_history FROM PUBLIC;

CREATE VIEW vetomesh_fleet.published_replacements WITH (security_barrier = true) AS
    SELECT tenant_id, deployment_uid, transition_uid, phase, scope_digest,
           desired_generation, controller_epoch, recovery_epoch, recorded_at, sample, terminal, census, publication
      FROM vetomesh_fleet.replacement_history
      WHERE tenant_id = (SELECT vetomesh_fleet.authorized_tenant()) AND publication IS NOT NULL;
REVOKE ALL ON vetomesh_fleet.published_replacements FROM PUBLIC;

CREATE FUNCTION vetomesh_fleet.replacement_writer_secret(
    p_tenant text, p_deployment uuid, p_transition uuid, p_scope text,
    p_generation bigint, p_controller bigint, p_recovery bigint
) RETURNS bytea
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    tenant text;
    authority vetomesh_fleet.enrollments%ROWTYPE;
    enrollment vetomesh_fleet.replacement_enrollments%ROWTYPE;
BEGIN
    IF p_tenant IS NULL OR current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'replacement recording requires an enrolled read-committed transaction' USING ERRCODE = '42501';
    END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended('vetomesh-fleet:' || p_tenant || ':' || p_deployment::text, 0));
    SELECT t.tenant_id INTO tenant FROM vetomesh_fleet.tenant_logins t
        JOIN pg_catalog.pg_roles r ON r.oid = t.login_role
        WHERE r.rolname = session_user FOR SHARE OF t;
    IF tenant COLLATE "C" IS DISTINCT FROM p_tenant COLLATE "C" THEN
        RAISE EXCEPTION 'replacement tenant changed' USING ERRCODE = '42501';
    END IF;
    SELECT * INTO enrollment FROM vetomesh_fleet.replacement_enrollments
        WHERE tenant_id = tenant AND deployment_uid = p_deployment AND transition_uid = p_transition FOR SHARE;
    IF NOT FOUND OR enrollment.scope_digest IS DISTINCT FROM p_scope OR NOT EXISTS (
        SELECT FROM pg_catalog.pg_roles WHERE oid = enrollment.observer_login AND rolname = session_user
    ) THEN
        RAISE EXCEPTION 'replacement scope is not enrolled for this login' USING ERRCODE = '42501';
    END IF;
    SELECT * INTO authority FROM vetomesh_fleet.enrollments
        WHERE tenant_id = tenant AND deployment_uid = p_deployment FOR SHARE;
    IF NOT FOUND OR p_generation IS DISTINCT FROM authority.desired_generation OR
       p_controller IS DISTINCT FROM authority.controller_epoch OR p_recovery IS DISTINCT FROM authority.recovery_epoch THEN
        RAISE EXCEPTION 'replacement fleet generation or epoch changed' USING ERRCODE = '40001';
    END IF;
    RETURN enrollment.verifier_secret;
END
$$;
REVOKE ALL ON FUNCTION vetomesh_fleet.replacement_writer_secret(text, uuid, uuid, text, bigint, bigint, bigint) FROM PUBLIC;

CREATE FUNCTION vetomesh_fleet.replacement_check_mac(secret bytea, audience text, body bytea, tag bytea)
RETURNS boolean LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    crypto_schema name;
    matches boolean;
BEGIN
    IF body IS NULL OR octet_length(body) > 16384 OR tag IS NULL OR octet_length(tag) <> 32 THEN
        RETURN false;
    END IF;
    SELECT n.nspname INTO crypto_schema
      FROM pg_catalog.pg_extension e JOIN pg_catalog.pg_namespace n ON e.extnamespace = n.oid
      WHERE e.extname = 'pgcrypto';
    IF NOT FOUND THEN
        RETURN false;
    END IF;
    -- The second MAC prevents bytea comparison timing from exposing tag prefixes.
    EXECUTE format('SELECT %1$I.hmac(%1$I.hmac($1,$2,''sha256''),$2,''sha256'') = %1$I.hmac($3,$2,''sha256'')', crypto_schema)
      INTO matches USING convert_to('vetomesh-replacement-storage-v1:' || audience, 'UTF8') || decode('00','hex') || body, secret, tag;
    RETURN matches;
END
$$;
REVOKE ALL ON FUNCTION vetomesh_fleet.replacement_check_mac(bytea, text, bytea, bytea) FROM PUBLIC;

CREATE FUNCTION vetomesh_fleet.record_replacement(
    p_tenant text, p_deployment uuid, p_transition uuid, p_phase text, p_scope text,
    p_generation bigint, p_controller bigint, p_recovery bigint,
    p_sample bytea, p_terminal bytea, p_census bytea, p_admission bytea, p_mac bytea
) RETURNS TABLE (recorded timestamptz, retained_admission bytea, retained_census bytea)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    secret bytea;
    claims jsonb;
    prior vetomesh_fleet.replacement_history%ROWTYPE;
    stamp timestamptz;
    stamp_us bigint;
BEGIN
    secret := vetomesh_fleet.replacement_writer_secret(p_tenant, p_deployment, p_transition, p_scope, p_generation, p_controller, p_recovery);
    IF NOT vetomesh_fleet.replacement_check_mac(secret, 'record', p_admission, p_mac) THEN
        RAISE EXCEPTION 'replacement verifier MAC is missing or invalid' USING ERRCODE = '42501';
    END IF;
    claims := convert_from(p_admission,'UTF8')::jsonb;
    IF claims->>'TenantID' IS DISTINCT FROM p_tenant OR claims->>'DeploymentUID' IS DISTINCT FROM p_deployment::text OR
       claims->>'TransitionUID' IS DISTINCT FROM p_transition::text OR claims->>'Phase' IS DISTINCT FROM p_phase OR
       claims->>'ScopeDigest' IS DISTINCT FROM p_scope OR claims->>'Generation' IS DISTINCT FROM p_generation::text OR
       claims->>'ControllerEpoch' IS DISTINCT FROM p_controller::text OR claims->>'RecoveryEpoch' IS DISTINCT FROM p_recovery::text OR
       claims->>'SampleDigest' IS DISTINCT FROM 'sha256:' || encode(sha256(p_sample),'hex') OR
       claims->>'TerminalDigest' IS DISTINCT FROM coalesce('sha256:' || encode(sha256(p_terminal),'hex'),'') OR
       claims->>'CensusDigest' IS DISTINCT FROM 'sha256:' || encode(sha256(p_census),'hex') OR
       claims->>'NotBeforeUS' IS NULL OR claims->>'ExpiresUS' IS NULL THEN
        RAISE EXCEPTION 'replacement admission differs from verifier MAC' USING ERRCODE = '42501';
    END IF;
    IF p_phase = 'SUCCESSOR' THEN
        SELECT * INTO prior FROM vetomesh_fleet.replacement_history
            WHERE tenant_id = p_tenant AND deployment_uid = p_deployment AND transition_uid = p_transition
              AND phase = 'ORIGINAL' AND publication IS NOT NULL;
        IF NOT FOUND OR prior.scope_digest <> p_scope OR prior.desired_generation <> p_generation OR
           prior.controller_epoch <> p_controller OR prior.recovery_epoch <> p_recovery OR
           claims->>'OriginalDigest' IS DISTINCT FROM 'sha256:' || encode(sha256(prior.sample), 'hex') THEN
            RAISE EXCEPTION 'replacement lacks the exact published original' USING ERRCODE = '40001';
        END IF;
    ELSIF p_phase IS DISTINCT FROM 'ORIGINAL' OR claims->>'OriginalDigest' IS DISTINCT FROM '' THEN
        RAISE EXCEPTION 'invalid replacement phase' USING ERRCODE = '22023';
    END IF;
    stamp := clock_timestamp();
    stamp_us := floor(extract(epoch FROM stamp)*1000000)::bigint;
    IF stamp_us < (claims->>'NotBeforeUS')::bigint OR stamp_us >= (claims->>'ExpiresUS')::bigint OR
       (p_phase = 'SUCCESSOR' AND stamp < prior.recorded_at) THEN
        RAISE EXCEPTION 'replacement evidence expired before recording' USING ERRCODE = '22023';
    END IF;
    PERFORM set_config('synchronous_commit', 'on', true);
    SELECT * INTO prior FROM vetomesh_fleet.replacement_history
        WHERE tenant_id = p_tenant AND deployment_uid = p_deployment AND transition_uid = p_transition AND phase = p_phase;
    IF FOUND THEN
        IF prior.scope_digest <> p_scope OR prior.sample IS DISTINCT FROM p_sample OR prior.terminal IS DISTINCT FROM p_terminal THEN
            RAISE EXCEPTION 'replacement phase already has a different observation' USING ERRCODE = '23505';
        END IF;
        RETURN QUERY SELECT prior.recorded_at, prior.admission, prior.census;
        RETURN;
    END IF;
    INSERT INTO vetomesh_fleet.replacement_history
        (tenant_id, deployment_uid, transition_uid, phase, scope_digest, desired_generation, controller_epoch, recovery_epoch, recorded_at, sample, terminal, census, admission)
    VALUES
        (p_tenant, p_deployment, p_transition, p_phase, p_scope, p_generation, p_controller, p_recovery, stamp, p_sample, p_terminal, p_census, p_admission);
    RETURN QUERY SELECT stamp, p_admission, p_census;
END
$$;
REVOKE ALL ON FUNCTION vetomesh_fleet.record_replacement(text, uuid, uuid, text, text, bigint, bigint, bigint, bytea, bytea, bytea, bytea, bytea) FROM PUBLIC;

CREATE FUNCTION vetomesh_fleet.publish_replacement(
    p_tenant text, p_deployment uuid, p_transition uuid, p_phase text, p_scope text,
    p_generation bigint, p_controller bigint, p_recovery bigint, p_proof bytea, p_mac bytea
) RETURNS bytea LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    secret bytea;
    proof jsonb;
    admission jsonb;
    record_us bigint;
    durable_us bigint;
    pending vetomesh_fleet.replacement_history%ROWTYPE;
BEGIN
    secret := vetomesh_fleet.replacement_writer_secret(p_tenant, p_deployment, p_transition, p_scope, p_generation, p_controller, p_recovery);
    IF NOT vetomesh_fleet.replacement_check_mac(secret, 'publish', p_proof, p_mac) THEN
        RAISE EXCEPTION 'replacement publication MAC is missing or invalid' USING ERRCODE = '42501';
    END IF;
    SELECT * INTO pending FROM vetomesh_fleet.replacement_history
        WHERE tenant_id = p_tenant AND deployment_uid = p_deployment AND transition_uid = p_transition AND phase = p_phase FOR UPDATE;
    IF NOT FOUND OR pending.scope_digest <> p_scope OR pending.desired_generation <> p_generation OR
       pending.controller_epoch <> p_controller OR pending.recovery_epoch <> p_recovery THEN
        RAISE EXCEPTION 'replacement publication has no matching staged evidence' USING ERRCODE = '40001';
    END IF;
    proof := convert_from(decode(convert_from(p_proof,'UTF8')::jsonb->>'payload','base64'),'UTF8')::jsonb;
    admission := convert_from(pending.admission,'UTF8')::jsonb;
    record_us := floor(extract(epoch FROM pending.recorded_at)*1000000)::bigint;
    durable_us := (proof->>'DurableUS')::bigint;
    IF proof->'Admission' IS DISTINCT FROM admission OR (proof->>'RecordedUS')::bigint IS DISTINCT FROM record_us OR
       durable_us IS NULL OR durable_us < record_us OR durable_us >= (admission->>'ExpiresUS')::bigint THEN
        RAISE EXCEPTION 'replacement was not durably observed inside its original window' USING ERRCODE = '22023';
    END IF;
    IF pending.publication IS NOT NULL THEN
        RETURN pending.publication;
    END IF;
    PERFORM set_config('synchronous_commit', 'on', true);
    UPDATE vetomesh_fleet.replacement_history SET publication = p_proof
        WHERE tenant_id = p_tenant AND deployment_uid = p_deployment AND transition_uid = p_transition AND phase = p_phase;
    RETURN p_proof;
END
$$;
REVOKE ALL ON FUNCTION vetomesh_fleet.publish_replacement(text, uuid, uuid, text, text, bigint, bigint, bigint, bytea, bytea) FROM PUBLIC;

COMMIT;
