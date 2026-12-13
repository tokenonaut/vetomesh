BEGIN;

CREATE TABLE vetomesh_binding.audit_grants (
    revision bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id text COLLATE "C" NOT NULL,
    deployment_uid uuid NOT NULL,
    decision_id uuid NOT NULL,
    approval jsonb NOT NULL,
    expires_at timestamptz NOT NULL,
    UNIQUE (tenant_id, decision_id),
    FOREIGN KEY (tenant_id, deployment_uid) REFERENCES vetomesh_binding.enrollments
);
CREATE INDEX audit_scope_head ON vetomesh_binding.audit_grants (tenant_id,deployment_uid,revision DESC);

CREATE FUNCTION vetomesh_binding.authorize_audit(p_tenant text, p_cluster uuid, p_deployment uuid, p_decision uuid, p_approval jsonb)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    enrolled vetomesh_fleet.enrollments%ROWTYPE;
    binding vetomesh_binding.enrollments%ROWTYPE;
    existing jsonb;
    at_time timestamptz;
    expiry timestamptz;
BEGIN
    PERFORM set_config('synchronous_commit','on',true);
    enrolled := vetomesh_binding.lock_scope(p_tenant,p_cluster,p_deployment,'writer');
    SELECT * INTO binding FROM vetomesh_binding.enrollments WHERE tenant_id=p_tenant AND deployment_uid=p_deployment;
    IF p_approval IS NULL OR octet_length(p_approval::text)>16384 OR
       p_approval->>'tenantID' IS DISTINCT FROM p_tenant OR p_approval->>'clusterUID' IS DISTINCT FROM p_cluster::text OR
       p_approval->>'deploymentUID' IS DISTINCT FROM p_deployment::text OR p_approval->>'decisionID' IS DISTINCT FROM p_decision::text OR
       p_approval->>'ownerMode' IS DISTINCT FROM binding.owner_mode OR
       NOT vetomesh_binding.version(p_approval->>'resourceVersion') THEN
        RAISE EXCEPTION 'invalid Audit grant scope' USING ERRCODE='22023';
    END IF;
    SELECT approval INTO existing FROM vetomesh_binding.audit_grants WHERE tenant_id=p_tenant AND decision_id=p_decision;
    IF FOUND THEN
        IF existing IS DISTINCT FROM p_approval THEN
            RAISE EXCEPTION 'Audit decision already authorizes different input' USING ERRCODE='40001';
        END IF;
        RETURN existing;
    END IF;
    at_time := clock_timestamp();
    expiry := vetomesh_binding.utc_time(p_approval->>'expiresAt');
    IF p_approval->>'generation' IS DISTINCT FROM enrolled.desired_generation::text OR
       p_approval->>'controllerEpoch' IS DISTINCT FROM enrolled.controller_epoch::text OR
       p_approval->>'recoveryEpoch' IS DISTINCT FROM enrolled.recovery_epoch::text OR
       at_time < binding.clock_floor OR expiry <= at_time OR expiry > at_time + interval '60 seconds' THEN
        RAISE EXCEPTION 'Audit grant fences or expiry changed' USING ERRCODE='40001';
    END IF;
    INSERT INTO vetomesh_binding.audit_grants(tenant_id,deployment_uid,decision_id,approval,expires_at)
        VALUES(p_tenant,p_deployment,p_decision,p_approval,expiry);
    UPDATE vetomesh_binding.enrollments SET clock_floor=at_time WHERE tenant_id=p_tenant AND deployment_uid=p_deployment;
    RETURN p_approval;
END
$$;

CREATE FUNCTION vetomesh_binding.current_audit(p_tenant text, p_cluster uuid, p_deployment uuid, p_decision uuid)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    response jsonb;
BEGIN
    IF pg_is_in_recovery() THEN
        RAISE EXCEPTION 'Audit inspection requires the authoritative primary' USING ERRCODE='25006';
    END IF;
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'Audit inspection requires read committed isolation' USING ERRCODE='25000';
    END IF;
    -- Check the tenant, enrolled projector, epoch fences, and latest grant
    -- together without locking any row or requiring a write transaction.
    SELECT CASE WHEN g.decision_id=p_decision AND c.stamp>=e.clock_floor AND c.stamp<g.expires_at AND
        g.approval->>'generation'=f.desired_generation::text AND
        g.approval->>'controllerEpoch'=f.controller_epoch::text AND
        g.approval->>'recoveryEpoch'=f.recovery_epoch::text THEN g.approval END INTO response
        FROM vetomesh_binding.enrollments e
        JOIN vetomesh_fleet.tenant_logins t ON t.tenant_id=e.tenant_id AND t.login_role=e.projector_login
        JOIN pg_roles r ON r.oid=t.login_role
        JOIN vetomesh_fleet.enrollments f ON f.tenant_id=e.tenant_id AND f.deployment_uid=e.deployment_uid
        LEFT JOIN LATERAL (SELECT decision_id, approval, expires_at FROM vetomesh_binding.audit_grants
            WHERE tenant_id=e.tenant_id AND deployment_uid=e.deployment_uid ORDER BY revision DESC LIMIT 1) g ON true
        CROSS JOIN LATERAL (SELECT clock_timestamp() AS stamp) c
        WHERE r.rolname=session_user AND e.tenant_id=p_tenant AND e.cluster_uid=p_cluster AND e.deployment_uid=p_deployment
            AND f.controller_login NOT IN (e.projector_login,e.recovery_login);
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Audit projector is not enrolled' USING ERRCODE='42501';
    END IF;
    IF response IS NULL THEN
        RAISE EXCEPTION 'Audit grant is absent, expired, superseded or revoked' USING ERRCODE='40001';
    END IF;
    RETURN response;
END
$$;

REVOKE ALL ON FUNCTION vetomesh_binding.authorize_audit(text,uuid,uuid,uuid,jsonb),
    vetomesh_binding.current_audit(text,uuid,uuid,uuid) FROM PUBLIC;

COMMIT;
