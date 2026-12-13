BEGIN;

CREATE SCHEMA vetomesh_binding;
REVOKE ALL ON SCHEMA vetomesh_binding FROM PUBLIC;

CREATE TABLE vetomesh_binding.enrollments (
    tenant_id text COLLATE "C" NOT NULL,
    deployment_uid uuid NOT NULL,
    cluster_uid uuid NOT NULL,
    owner_mode text NOT NULL CHECK (owner_mode IN ('API','GITOPS')),
    recovery_login regrole NOT NULL,
    projector_login regrole NOT NULL CHECK (projector_login <> recovery_login),
    head_revision bigint NOT NULL DEFAULT 0 CHECK (head_revision >= 0),
    clock_floor timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, deployment_uid),
    FOREIGN KEY (tenant_id, deployment_uid) REFERENCES vetomesh_fleet.enrollments
);

CREATE TABLE vetomesh_binding.decisions (
    tenant_id text COLLATE "C" NOT NULL,
    deployment_uid uuid NOT NULL,
    revision bigint NOT NULL CHECK (revision > 0),
    decision_id uuid NOT NULL,
    target_key text COLLATE "C" NOT NULL,
    controller_epoch bigint NOT NULL,
    recovery_epoch bigint NOT NULL,
    desired_generation bigint NOT NULL,
    recorded_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL CHECK (expires_at > recorded_at),
    issuer name NOT NULL,
    request bytea NOT NULL CHECK (octet_length(request) <= 24576),
    spec bytea NOT NULL CHECK (octet_length(spec) <= 16384),
    approval_digest text NOT NULL,
    spec_digest text NOT NULL,
    PRIMARY KEY (tenant_id, deployment_uid, revision),
    UNIQUE (tenant_id, decision_id),
    FOREIGN KEY (tenant_id, deployment_uid) REFERENCES vetomesh_binding.enrollments
);

CREATE INDEX target_heads ON vetomesh_binding.decisions (tenant_id, deployment_uid, target_key, revision DESC);

CREATE TABLE vetomesh_binding.fences (
    tenant_id text COLLATE "C" NOT NULL,
    deployment_uid uuid NOT NULL,
    kind text NOT NULL CHECK (kind IN ('RECOVERY','CONTROLLER')),
    epoch bigint NOT NULL CHECK (epoch > 0),
    login name NOT NULL,
    recorded_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, deployment_uid, kind, epoch),
    FOREIGN KEY (tenant_id, deployment_uid) REFERENCES vetomesh_binding.enrollments
);

-- Fleet provisioning may update the enrolled generation. Once binding
-- authority exists, even that path cannot rewind the generation or fences.
CREATE FUNCTION vetomesh_binding.monotonic_enrollment() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    enrolled vetomesh_binding.enrollments%ROWTYPE;
BEGIN
    SELECT * INTO enrolled FROM vetomesh_binding.enrollments
        WHERE tenant_id=OLD.tenant_id AND deployment_uid=OLD.deployment_uid;
    IF FOUND AND (NEW.desired_generation < OLD.desired_generation OR NEW.recovery_epoch < OLD.recovery_epoch OR
       NEW.controller_epoch < OLD.controller_epoch OR NEW.controller_login IN (enrolled.recovery_login,enrolled.projector_login) OR
       (NEW.controller_login <> OLD.controller_login AND NEW.controller_epoch = OLD.controller_epoch)) THEN
        RAISE EXCEPTION 'binding authority enrollment cannot rewind generation or epochs, overlap actors, or replace a controller without fencing' USING ERRCODE = '40001';
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER binding_epoch_monotonic BEFORE UPDATE ON vetomesh_fleet.enrollments
    FOR EACH ROW EXECUTE FUNCTION vetomesh_binding.monotonic_enrollment();

CREATE FUNCTION vetomesh_binding.uuid_text(value text) RETURNS boolean
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, pg_temp AS $$
    SELECT coalesce(value COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
        AND value <> '00000000-0000-0000-0000-000000000000', false)
$$;

CREATE FUNCTION vetomesh_binding.identifier(value text) RETURNS boolean
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, pg_temp AS $$
    SELECT coalesce(length(value) <= 128 AND value COLLATE "C" ~ '^[a-z][a-z0-9]*([._-][a-z0-9]+)*$', false)
$$;

CREATE FUNCTION vetomesh_binding.version(value text) RETURNS boolean
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, pg_temp AS $$
    SELECT coalesce(length(value) BETWEEN 1 AND 4096 AND value <> '0' AND value COLLATE "C" !~ '[[:space:][:cntrl:]]', false)
$$;

CREATE FUNCTION vetomesh_binding.utc_time(value text) RETURNS timestamptz
LANGUAGE plpgsql STABLE SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF value IS NULL OR value COLLATE "C" !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?Z$' THEN
        RAISE EXCEPTION 'authority timestamp requires UTC' USING ERRCODE = '22023';
    END IF;
    RETURN value::timestamptz;
END
$$;

-- Every authority writer holds the same fleet enrollment row to commit.
-- Actor functions lock the session-user tenant mapping before that row.
CREATE FUNCTION vetomesh_binding.lock_scope(p_tenant text, p_cluster uuid, p_deployment uuid, p_actor text)
RETURNS vetomesh_fleet.enrollments LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    mapped text;
    caller regrole;
    fleet vetomesh_fleet.enrollments%ROWTYPE;
    enrolled vetomesh_binding.enrollments%ROWTYPE;
BEGIN
    SELECT t.tenant_id, t.login_role INTO mapped, caller FROM vetomesh_fleet.tenant_logins t
        JOIN pg_roles r ON r.oid=t.login_role WHERE r.rolname=session_user FOR SHARE OF t;
    IF mapped IS NULL OR mapped COLLATE "C" IS DISTINCT FROM p_tenant COLLATE "C" THEN
        RAISE EXCEPTION 'binding authority tenant is not enrolled' USING ERRCODE = '42501';
    END IF;
    SELECT * INTO fleet FROM vetomesh_fleet.enrollments
        WHERE tenant_id=mapped AND deployment_uid=p_deployment FOR UPDATE;
    SELECT * INTO enrolled FROM vetomesh_binding.enrollments WHERE tenant_id=mapped AND deployment_uid=p_deployment;
    IF fleet.deployment_uid IS NULL OR enrolled.cluster_uid IS DISTINCT FROM p_cluster OR p_cluster IS NULL OR
       enrolled.recovery_login=fleet.controller_login OR enrolled.projector_login=fleet.controller_login OR
       (p_actor='writer' AND caller IS DISTINCT FROM fleet.controller_login) OR
       (p_actor='recovery' AND caller IS DISTINCT FROM enrolled.recovery_login) THEN
        RAISE EXCEPTION 'binding authority scope or actor is not enrolled' USING ERRCODE = '42501';
    END IF;
    RETURN fleet;
END
$$;

-- Administrative entry points run with the database owner's permissions only.
CREATE FUNCTION vetomesh_binding.enroll(p_tenant text, p_cluster uuid, p_deployment uuid, p_owner text,
    p_recovery text, p_projector text) RETURNS void LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    fleet vetomesh_fleet.enrollments%ROWTYPE;
    recovery regrole;
    projector regrole;
BEGIN
    SELECT r.oid INTO recovery FROM vetomesh_fleet.tenant_logins t JOIN pg_roles r ON r.oid=t.login_role
        WHERE t.tenant_id=p_tenant AND r.rolname::text COLLATE "C"=p_recovery COLLATE "C" AND r.rolcanlogin FOR SHARE OF t;
    SELECT r.oid INTO projector FROM vetomesh_fleet.tenant_logins t JOIN pg_roles r ON r.oid=t.login_role
        WHERE t.tenant_id=p_tenant AND r.rolname::text COLLATE "C"=p_projector COLLATE "C" AND r.rolcanlogin FOR SHARE OF t;
    SELECT * INTO fleet FROM vetomesh_fleet.enrollments
        WHERE tenant_id=p_tenant AND deployment_uid=p_deployment FOR UPDATE;
    IF fleet.deployment_uid IS NULL OR recovery IS NULL OR projector IS NULL OR recovery=projector OR
       recovery=fleet.controller_login OR projector=fleet.controller_login OR
       NOT EXISTS (SELECT FROM vetomesh_fleet.tenant_logins t JOIN pg_roles r ON r.oid=t.login_role
           WHERE t.login_role=fleet.controller_login AND t.tenant_id=p_tenant AND r.rolcanlogin) OR
       NOT vetomesh_binding.uuid_text(p_cluster::text) OR NOT vetomesh_binding.uuid_text(p_deployment::text) THEN
        RAISE EXCEPTION 'binding authority enrollment requires a fleet enrollment and three separate tenant logins' USING ERRCODE = '42501';
    END IF;
    INSERT INTO vetomesh_binding.enrollments(tenant_id,deployment_uid,cluster_uid,owner_mode,recovery_login,projector_login)
        VALUES(p_tenant,p_deployment,p_cluster,p_owner,recovery,projector);
END
$$;

CREATE FUNCTION vetomesh_binding.failover(p_tenant text, p_cluster uuid, p_deployment uuid,
    p_previous bigint, p_next bigint, p_login text) RETURNS bigint LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    fleet vetomesh_fleet.enrollments%ROWTYPE;
    enrolled vetomesh_binding.enrollments%ROWTYPE;
    next_login regrole;
    stamp timestamptz;
BEGIN
    PERFORM set_config('synchronous_commit','on',true);
    SELECT r.oid INTO next_login FROM vetomesh_fleet.tenant_logins t JOIN pg_roles r ON r.oid=t.login_role
        WHERE t.tenant_id=p_tenant AND r.rolname::text COLLATE "C"=p_login COLLATE "C" AND r.rolcanlogin FOR SHARE OF t;
    SELECT * INTO fleet FROM vetomesh_fleet.enrollments
        WHERE tenant_id=p_tenant AND deployment_uid=p_deployment FOR UPDATE;
    SELECT * INTO enrolled FROM vetomesh_binding.enrollments WHERE tenant_id=p_tenant AND deployment_uid=p_deployment;
    IF fleet.deployment_uid IS NULL OR p_cluster IS NULL OR enrolled.cluster_uid IS DISTINCT FROM p_cluster OR
       next_login IS NULL OR next_login IN (enrolled.recovery_login,enrolled.projector_login) THEN
        RAISE EXCEPTION 'binding authority scope or replacement login is not enrolled' USING ERRCODE = '42501';
    END IF;
    IF fleet.controller_epoch IS DISTINCT FROM p_previous OR p_next IS NULL OR p_next <= p_previous OR next_login=fleet.controller_login THEN
        RAISE EXCEPTION 'controller failover requires the current epoch, a higher epoch and a different login' USING ERRCODE = '40001';
    END IF;
    stamp := greatest(clock_timestamp(), enrolled.clock_floor);
    UPDATE vetomesh_fleet.enrollments SET controller_epoch=p_next, controller_login=next_login
        WHERE tenant_id=p_tenant AND deployment_uid=p_deployment;
    UPDATE vetomesh_binding.enrollments SET clock_floor=stamp WHERE tenant_id=p_tenant AND deployment_uid=p_deployment;
    INSERT INTO vetomesh_binding.fences VALUES (p_tenant,p_deployment,'CONTROLLER',p_next,session_user,stamp);
    RETURN p_next;
END
$$;

CREATE FUNCTION vetomesh_binding.revoke(p_tenant text, p_cluster uuid, p_deployment uuid,
    p_previous bigint, p_next bigint) RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    fleet vetomesh_fleet.enrollments%ROWTYPE;
    stamp timestamptz;
BEGIN
    PERFORM set_config('synchronous_commit','on',true);
    fleet := vetomesh_binding.lock_scope(p_tenant,p_cluster,p_deployment,'recovery');
    IF fleet.recovery_epoch IS DISTINCT FROM p_previous OR p_next IS NULL OR p_next <= p_previous THEN
        RAISE EXCEPTION 'recovery requires the current epoch and a higher epoch' USING ERRCODE = '40001';
    END IF;
    -- Recovery must remain effective during a clock rollback.
    UPDATE vetomesh_binding.enrollments SET clock_floor=greatest(clock_timestamp(),clock_floor)
        WHERE tenant_id=p_tenant AND deployment_uid=p_deployment RETURNING clock_floor INTO stamp;
    UPDATE vetomesh_fleet.enrollments SET recovery_epoch=p_next WHERE tenant_id=p_tenant AND deployment_uid=p_deployment;
    INSERT INTO vetomesh_binding.fences VALUES (p_tenant,p_deployment,'RECOVERY',p_next,session_user,stamp);
    RETURN p_next;
END
$$;

CREATE FUNCTION vetomesh_binding.result(d vetomesh_binding.decisions, e vetomesh_binding.enrollments,
    f vetomesh_fleet.enrollments, stamp timestamptz, replayed boolean, superseded boolean) RETURNS jsonb
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
    SELECT CASE WHEN d.decision_id IS NULL THEN jsonb_build_object('state','UNKNOWN','replay',false) ELSE
    jsonb_build_object(
        'state', CASE
            WHEN d.controller_epoch <> f.controller_epoch OR d.recovery_epoch <> f.recovery_epoch OR
                 d.desired_generation <> f.desired_generation OR superseded THEN 'REVOKED'
            WHEN stamp < e.clock_floor OR stamp < d.recorded_at THEN 'UNKNOWN'
            WHEN stamp >= d.expires_at THEN 'EXPIRED'
            ELSE 'AUTHORIZED' END,
        'revision',d.revision,'originalExpiry',d.expires_at,'recordedAt',d.recorded_at,
        'approvalDigest',d.approval_digest,'specDigest',d.spec_digest,'replay',replayed,
        'approval',convert_from(d.request,'UTF8')::jsonb->'approval') END
$$;

CREATE FUNCTION vetomesh_binding.inspect(p_tenant text, p_cluster uuid, p_deployment uuid, p_decision uuid)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    response jsonb;
BEGIN
    IF pg_is_in_recovery() THEN
        RAISE EXCEPTION 'binding authority inspection requires the authoritative primary' USING ERRCODE = '25006';
    END IF;
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'binding authority inspection requires read committed isolation' USING ERRCODE = '25000';
    END IF;
    -- Read enrollment, identity, epochs and the target head in one fresh snapshot.
    SELECT vetomesh_binding.result(d,e,f,clock_timestamp(),false,EXISTS (
        SELECT FROM vetomesh_binding.decisions newer WHERE newer.tenant_id=d.tenant_id AND
            newer.deployment_uid=d.deployment_uid AND newer.target_key=d.target_key AND newer.revision>d.revision
    )) INTO response
        FROM vetomesh_binding.enrollments e
        JOIN vetomesh_fleet.tenant_logins t ON t.tenant_id=e.tenant_id AND t.login_role=e.projector_login
        JOIN pg_roles r ON r.oid=t.login_role
        JOIN vetomesh_fleet.enrollments f ON f.tenant_id=e.tenant_id AND f.deployment_uid=e.deployment_uid
        LEFT JOIN vetomesh_binding.decisions d ON d.tenant_id=e.tenant_id AND d.deployment_uid=e.deployment_uid
            AND d.decision_id=p_decision
        WHERE r.rolname=session_user AND e.tenant_id=p_tenant AND e.cluster_uid=p_cluster AND e.deployment_uid=p_deployment
            AND f.controller_login NOT IN (e.projector_login,e.recovery_login);
    IF NOT FOUND THEN
        RAISE EXCEPTION 'binding projector is not enrolled for this scope' USING ERRCODE = '42501';
    END IF;
    RETURN response;
END
$$;

CREATE FUNCTION vetomesh_binding.authorize(p_tenant text, p_cluster uuid, p_deployment uuid,
    p_request bytea, p_approval bytea, p_spec bytea) RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    fleet vetomesh_fleet.enrollments%ROWTYPE;
    enrolled vetomesh_binding.enrollments%ROWTYPE;
    prior vetomesh_binding.decisions%ROWTYPE;
    request jsonb;
    approval jsonb;
    expected jsonb;
    target jsonb;
    spec jsonb;
    auth jsonb;
    field text;
    decision_key uuid;
    approval_hash text;
    stamp timestamptz;
    issued timestamptz;
    observed timestamptz;
    evidence_until timestamptz;
    expiry timestamptz;
    key text;
BEGIN
    PERFORM set_config('synchronous_commit','on',true);
    fleet := vetomesh_binding.lock_scope(p_tenant,p_cluster,p_deployment,'writer');
    SELECT * INTO enrolled FROM vetomesh_binding.enrollments WHERE tenant_id=p_tenant AND deployment_uid=p_deployment;
    IF p_request IS NULL OR octet_length(p_request) > 24576 OR p_approval IS NULL OR octet_length(p_approval) > 16384 OR
       p_spec IS NULL OR octet_length(p_spec) > 16384 THEN
        RAISE EXCEPTION 'binding authority request exceeds bounds' USING ERRCODE = '22023';
    END IF;
    request := convert_from(p_request,'UTF8')::jsonb;
    approval := convert_from(p_approval,'UTF8')::jsonb;
    spec := convert_from(p_spec,'UTF8')::jsonb;
    auth := spec->'authorization';
    IF approval IS DISTINCT FROM request->'approval' OR spec IS DISTINCT FROM approval->'spec' OR NOT vetomesh_binding.uuid_text(auth->>'decision_id') THEN
        RAISE EXCEPTION 'approval must carry the exact binding spec and decision ID' USING ERRCODE = '22023';
    END IF;
    decision_key := (auth->>'decision_id')::uuid;
    approval_hash := 'sha256:'||encode(sha256(convert_to(E'vetomesh-binding-approval-v1\n','UTF8')||p_approval),'hex');
    SELECT d.* INTO prior FROM vetomesh_binding.decisions d WHERE d.tenant_id=p_tenant AND d.decision_id=decision_key;
    IF FOUND THEN
        IF prior.deployment_uid<>p_deployment OR prior.request IS DISTINCT FROM p_request OR prior.spec IS DISTINCT FROM p_spec OR prior.approval_digest<>approval_hash THEN
            RAISE EXCEPTION 'decision ID already records a different request' USING ERRCODE = '40001';
        END IF;
        RETURN vetomesh_binding.result(prior,enrolled,fleet,clock_timestamp(),true,EXISTS (
            SELECT FROM vetomesh_binding.decisions newer WHERE newer.tenant_id=prior.tenant_id AND
                newer.deployment_uid=prior.deployment_uid AND newer.target_key=prior.target_key AND newer.revision>prior.revision
        ));
    END IF;
    IF request - ARRAY['previousRevision','issuedAt','approval'] <> '{}' OR
       jsonb_typeof(request->'previousRevision') IS DISTINCT FROM 'number' OR
       request->>'previousRevision' IS DISTINCT FROM enrolled.head_revision::text OR enrolled.head_revision=9223372036854775807 OR
       jsonb_typeof(approval->'deploymentGeneration') IS DISTINCT FROM 'number' OR
       approval->>'deploymentGeneration' IS DISTINCT FROM fleet.desired_generation::text OR
       spec->>'fencingEpoch' IS DISTINCT FROM fleet.controller_epoch::text OR spec->>'recoveryEpoch' IS DISTINCT FROM fleet.recovery_epoch::text THEN
        RAISE EXCEPTION 'binding generation, revision or epoch changed' USING ERRCODE = '40001';
    END IF;
    target := approval->'target';
    expected := approval->'expected';
    IF approval - ARRAY['tenantID','deploymentUID','deploymentGeneration','deploymentResourceVersion','ownerMode','compatibilityID','target','expected','spec','channel'] <> '{}' OR
       approval->>'tenantID' COLLATE "C" IS DISTINCT FROM p_tenant COLLATE "C" OR approval->>'deploymentUID' IS DISTINCT FROM p_deployment::text OR
       spec->>'deploymentUID' IS DISTINCT FROM p_deployment::text OR target->>'clusterUID' IS DISTINCT FROM p_cluster::text OR
       approval->>'ownerMode' IS DISTINCT FROM enrolled.owner_mode OR NOT vetomesh_binding.version(approval->>'deploymentResourceVersion') OR
       NOT vetomesh_binding.identifier(approval->>'compatibilityID') OR target->>'scope' IS DISTINCT FROM 'POD' OR
       target - ARRAY['scope','clusterUID','namespaceUID','nodeUID','podUID','bootID','evidenceDigest','observedAt','expiresAt'] <> '{}' OR
       NOT vetomesh_binding.uuid_text(target->>'namespaceUID') OR NOT vetomesh_binding.uuid_text(target->>'nodeUID') OR
       NOT vetomesh_binding.uuid_text(target->>'podUID') OR NOT vetomesh_binding.uuid_text(target->>'bootID') OR
       spec->'node' IS DISTINCT FROM jsonb_build_object('cluster_uid',p_cluster::text,'node_uid',target->>'nodeUID','boot_id',target->>'bootID') THEN
        RAISE EXCEPTION 'binding approval scope, owner or target disagrees with enrollment' USING ERRCODE = '22023';
    END IF;
    IF approval ? 'channel' AND (
       jsonb_typeof(approval->'channel') IS DISTINCT FROM 'object' OR
       (approval->'channel') - ARRAY['id','sequence','envelopeDigest'] <> '{}' OR
       jsonb_typeof(approval->'channel'->'id') IS DISTINCT FROM 'string' OR
       NOT vetomesh_binding.identifier(approval->'channel'->>'id') OR
       jsonb_typeof(approval->'channel'->'sequence') IS DISTINCT FROM 'string' OR
       NOT coalesce((approval->'channel'->>'sequence') COLLATE "C" ~ '^[1-9][0-9]{0,19}$',false) OR
       (length(approval->'channel'->>'sequence') = 20 AND (approval->'channel'->>'sequence') COLLATE "C" > '18446744073709551615') OR
       jsonb_typeof(approval->'channel'->'envelopeDigest') IS DISTINCT FROM 'string' OR
       NOT coalesce((approval->'channel'->>'envelopeDigest') COLLATE "C" ~ '^sha256:[0-9a-f]{64}$',false)) THEN
        RAISE EXCEPTION 'binding approval has invalid signed channel provenance' USING ERRCODE = '22023';
    END IF;
    IF expected->>'state'='ABSENT' THEN
        IF expected <> '{"state":"ABSENT"}' OR spec->>'expectedGeneration' IS DISTINCT FROM '0' THEN
            RAISE EXCEPTION 'first binding requires confirmed absence' USING ERRCODE = '22023';
        END IF;
    ELSIF expected->>'state'='PRESENT' THEN
        IF expected - ARRAY['state','uid','resourceVersion','generation'] <> '{}' OR NOT vetomesh_binding.uuid_text(expected->>'uid') OR
           NOT vetomesh_binding.version(expected->>'resourceVersion') OR jsonb_typeof(expected->'generation') IS DISTINCT FROM 'number' OR
           NOT coalesce(expected->>'generation' ~ '^[1-9][0-9]{0,18}$',false) OR (expected->>'generation')::bigint <= 0 OR
           NOT coalesce(spec->>'expectedGeneration' ~ '^[1-9][0-9]{0,18}$',false) OR
           (spec->>'expectedGeneration')::bigint >= fleet.desired_generation THEN
            RAISE EXCEPTION 'binding update requires an exact predecessor' USING ERRCODE = '22023';
        END IF;
    ELSE
        RAISE EXCEPTION 'binding predecessor is unconfirmed' USING ERRCODE = '22023';
    END IF;
    IF spec - ARRAY['deploymentUID','node','intentDigest','targetSnapshotDigest','scenarioDigest','variantID','adapterDigest','authorization',
           'adaptationScope','notAfter','fencingEpoch','recoveryEpoch','planDigest','expectedGeneration','requiredEffect','restartAllowed','budgets','dependencyBindingUIDs'] <> '{}' OR
       spec->>'requiredEffect' IS DISTINCT FROM 'OBSERVE' OR spec->>'adaptationScope' IS DISTINCT FROM 'NODE_RUNTIME' OR
       spec->'restartAllowed' IS DISTINCT FROM 'false'::jsonb OR coalesce(spec->'dependencyBindingUIDs','null') NOT IN ('null','[]') OR
       jsonb_typeof(spec->'fencingEpoch') IS DISTINCT FROM 'string' OR jsonb_typeof(spec->'recoveryEpoch') IS DISTINCT FROM 'string' OR
       jsonb_typeof(spec->'expectedGeneration') IS DISTINCT FROM 'string' OR
       NOT vetomesh_binding.identifier(spec->>'variantID') OR NOT vetomesh_binding.identifier(auth->>'policy_id') OR
       auth - ARRAY['policy_id','decision_id','decision_digest','expires_at'] <> '{}' OR
       NOT coalesce(auth->>'decision_digest' COLLATE "C" ~ '^sha256:[0-9a-f]{64}$',false) OR
       NOT coalesce(target->>'evidenceDigest' COLLATE "C" ~ '^sha256:[0-9a-f]{64}$',false) OR NOT vetomesh_binding.valid_budgets(spec->'budgets') THEN
        RAISE EXCEPTION 'binding authority spec is incomplete or unsupported' USING ERRCODE = '22023';
    END IF;
    FOREACH field IN ARRAY ARRAY['intentDigest','targetSnapshotDigest','scenarioDigest','adapterDigest','planDigest'] LOOP
        IF NOT coalesce(spec->>field COLLATE "C" ~ '^sha256:[0-9a-f]{64}$',false) THEN
            RAISE EXCEPTION 'binding authority digest is invalid' USING ERRCODE = '22023';
        END IF;
    END LOOP;
    issued := vetomesh_binding.utc_time(request->>'issuedAt');
    observed := vetomesh_binding.utc_time(target->>'observedAt');
    evidence_until := vetomesh_binding.utc_time(target->>'expiresAt');
    expiry := vetomesh_binding.utc_time(spec->>'notAfter');
    stamp := clock_timestamp();
    IF issued < enrolled.clock_floor OR issued < observed OR issued > stamp OR stamp < enrolled.clock_floor OR
       evidence_until > observed + interval '60 seconds' OR stamp >= expiry OR expiry > evidence_until OR
       expiry > vetomesh_binding.utc_time(auth->>'expires_at') OR expiry <> date_trunc('second',expiry) THEN
        RAISE EXCEPTION 'binding authority evidence or issuance time is not current' USING ERRCODE = '40001';
    END IF;
    key := concat_ws(':',target->>'namespaceUID',target->>'podUID',target->>'nodeUID',target->>'bootID');
    INSERT INTO vetomesh_binding.decisions VALUES (p_tenant,p_deployment,enrolled.head_revision+1,decision_key,key,
        fleet.controller_epoch,fleet.recovery_epoch,fleet.desired_generation,stamp,expiry,session_user,p_request,p_spec,
        approval_hash,
        'sha256:'||encode(sha256(convert_to(E'vetomesh-binding-spec-v1\n','UTF8')||p_spec),'hex')) RETURNING * INTO prior;
    UPDATE vetomesh_binding.enrollments SET head_revision=prior.revision,clock_floor=stamp
        WHERE tenant_id=p_tenant AND deployment_uid=p_deployment RETURNING * INTO enrolled;
    RETURN vetomesh_binding.result(prior,enrolled,fleet,stamp,false,false);
END
$$;

CREATE FUNCTION vetomesh_binding.valid_budgets(b jsonb) RETURNS boolean LANGUAGE plpgsql IMMUTABLE
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    entry record;
BEGIN
    IF jsonb_typeof(b) IS DISTINCT FROM 'object' OR b->>'on_exceeded' IS DISTINCT FROM 'REJECT_OR_STOP_NEW_ACTIVATIONS_WITH_STATUS' OR
       b - ARRAY['max_programs','max_links','max_maps','max_map_bytes','max_pinned_bytes','max_events_per_second','max_event_bytes',
           'max_queue_bytes','max_plugin_memory_bytes','max_plugin_cpu_milli','max_decision_latency_micros','on_exceeded'] <> '{}' THEN
        RETURN false;
    END IF;
    FOR entry IN SELECT * FROM (VALUES ('max_programs','number',4096),('max_links','number',65536),('max_maps','number',4096),
        ('max_map_bytes','string',9007199254740991),('max_pinned_bytes','string',9007199254740991),('max_events_per_second','string',9007199254740991),
        ('max_event_bytes','number',1048576),('max_queue_bytes','string',9007199254740991),('max_plugin_memory_bytes','string',9007199254740991),
        ('max_plugin_cpu_milli','number',64000),('max_decision_latency_micros','string',9007199254740991)) AS v(key,kind,maximum) LOOP
        IF jsonb_typeof(b->entry.key) IS DISTINCT FROM entry.kind OR
           NOT coalesce(b->>entry.key ~ '^(0|[1-9][0-9]{0,15})$',false) OR
           (b->>entry.key)::bigint > entry.maximum OR (entry.key='max_event_bytes' AND b->>entry.key='0') THEN
            RETURN false;
        END IF;
    END LOOP;
    RETURN true;
END
$$;

REVOKE ALL ON ALL TABLES IN SCHEMA vetomesh_binding FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA vetomesh_binding FROM PUBLIC;

COMMIT;
