BEGIN;

CREATE SCHEMA vetomesh_console;
REVOKE ALL ON SCHEMA vetomesh_console FROM PUBLIC;

-- The administrator assigns a dedicated login. Null revokes access without
-- deleting the stream. The session may not update its own enrollment.
CREATE TABLE vetomesh_console.streams (
    stream_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id text COLLATE "C" NOT NULL CHECK (octet_length(tenant_id) BETWEEN 1 AND 256),
    source_id text COLLATE "C" NOT NULL CHECK (octet_length(source_id) BETWEEN 1 AND 256),
    key_id text COLLATE "C" NOT NULL CHECK (key_id ~ '^sha256:[0-9a-f]{64}$'),
    login_role regrole UNIQUE,
    revision bigint NOT NULL DEFAULT 0 CHECK (revision >= 0),
    complete_revision bigint NOT NULL DEFAULT 0 CHECK (complete_revision BETWEEN 0 AND revision),
    chain text COLLATE "C" NOT NULL DEFAULT '',
    CHECK ((revision = 0 AND chain = '') OR (revision > 0 AND chain ~ '^sha256:[0-9a-f]{64}$')),
    UNIQUE (tenant_id, source_id)
);

CREATE TABLE vetomesh_console.reports (
    stream_id bigint NOT NULL REFERENCES vetomesh_console.streams,
    revision bigint NOT NULL CHECK (revision BETWEEN 1 AND 9007199254740991),
    snapshot_id text COLLATE "C" NOT NULL CHECK (octet_length(snapshot_id) BETWEEN 1 AND 512),
    digest text COLLATE "C" NOT NULL CHECK (digest ~ '^sha256:[0-9a-f]{64}$'),
    chain text COLLATE "C" NOT NULL CHECK (chain ~ '^sha256:[0-9a-f]{64}$'),
    complete boolean NOT NULL,
    body bytea NOT NULL CHECK (octet_length(body) BETWEEN 1 AND 4194304),
    signature bytea NOT NULL CHECK (octet_length(signature) = 64),
    PRIMARY KEY (stream_id, revision),
    UNIQUE (stream_id, snapshot_id),
    UNIQUE (stream_id, digest)
);

CREATE TABLE vetomesh_console.drafts (
    stream_id bigint NOT NULL,
    draft_id bigint GENERATED ALWAYS AS IDENTITY,
    snapshot_digest text COLLATE "C" NOT NULL,
    request_digest text COLLATE "C" NOT NULL CHECK (request_digest ~ '^sha256:[0-9a-f]{64}$'),
    preview jsonb NOT NULL CHECK (preview @> '{"allowed":true,"activationAuthorized":false,"effect":"OBSERVE"}'),
    PRIMARY KEY (stream_id, draft_id),
    UNIQUE (stream_id, request_digest),
    FOREIGN KEY (stream_id, snapshot_digest) REFERENCES vetomesh_console.reports(stream_id, digest)
);

-- Identify the original database login even inside a definer function.
CREATE FUNCTION vetomesh_console.enrolled_login() RETURNS oid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT oid FROM pg_catalog.pg_roles
     WHERE rolname = session_user AND rolcanlogin AND NOT rolsuper AND NOT rolbypassrls
       AND NOT pg_has_role(session_user, current_user, 'MEMBER')
$$;

CREATE FUNCTION vetomesh_console.enrolled_stream() RETURNS bigint
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT stream_id FROM vetomesh_console.streams
     WHERE login_role = vetomesh_console.enrolled_login()
$$;

ALTER TABLE vetomesh_console.reports ENABLE ROW LEVEL SECURITY;
ALTER TABLE vetomesh_console.reports FORCE ROW LEVEL SECURITY;
CREATE POLICY stream_reports ON vetomesh_console.reports
    USING (stream_id = (SELECT vetomesh_console.enrolled_stream()))
    WITH CHECK (stream_id = (SELECT vetomesh_console.enrolled_stream()));

ALTER TABLE vetomesh_console.drafts ENABLE ROW LEVEL SECURITY;
ALTER TABLE vetomesh_console.drafts FORCE ROW LEVEL SECURITY;
CREATE POLICY stream_drafts ON vetomesh_console.drafts
    USING (stream_id = (SELECT vetomesh_console.enrolled_stream()))
    WITH CHECK (stream_id = (SELECT vetomesh_console.enrolled_stream()));

-- A share lock keeps one head and enrollment stable for all read batches.
-- An update lock serializes publishers and draft validation across instances.
CREATE FUNCTION vetomesh_console.lock_stream(p_write boolean)
RETURNS vetomesh_console.streams LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    s vetomesh_console.streams;
BEGIN
    -- A driver may explicitly request READ WRITE even when the session
    -- defaults to read-only during a controlled switchover.
    IF pg_is_in_recovery() OR current_setting('default_transaction_read_only')::boolean
       OR current_setting('transaction_read_only')::boolean THEN
        RAISE EXCEPTION 'expected a writable primary' USING ERRCODE = '25006';
    END IF;
    IF p_write THEN
        SELECT * INTO s FROM vetomesh_console.streams
          WHERE login_role = vetomesh_console.enrolled_login() FOR UPDATE;
    ELSE
        SELECT * INTO s FROM vetomesh_console.streams
          WHERE login_role = vetomesh_console.enrolled_login() FOR SHARE;
    END IF;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'console login not enrolled' USING ERRCODE = '42501';
    END IF;
    RETURN s;
END;
$$;

-- Ed25519 verification, history validation and chain computation belong to Go.
-- SQL fences the append and moves both head pointers in the same transaction.
CREATE FUNCTION vetomesh_console.append_report(
    p_stream bigint, p_previous bigint, p_chain text, p_revision bigint,
    p_id text, p_digest text, p_next_chain text, p_complete boolean,
    p_body bytea, p_signature bytea
) RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    s vetomesh_console.streams;
BEGIN
    s := vetomesh_console.lock_stream(true);
    IF s.stream_id IS DISTINCT FROM p_stream OR s.revision IS DISTINCT FROM p_previous OR
       s.chain IS DISTINCT FROM p_chain COLLATE "C" OR p_revision <= s.revision THEN
        RAISE EXCEPTION 'console head changed' USING ERRCODE = '40001';
    END IF;
    INSERT INTO vetomesh_console.reports
        (stream_id, revision, snapshot_id, digest, chain, complete, body, signature)
        VALUES (p_stream, p_revision, p_id, p_digest, p_next_chain, p_complete, p_body, p_signature);
    UPDATE vetomesh_console.streams SET revision = p_revision, chain = p_next_chain,
        complete_revision = CASE WHEN p_complete THEN p_revision ELSE s.complete_revision END
        WHERE stream_id = p_stream;
END;
$$;

-- A restored historical draft is bound to an original complete cut. It never
-- changes the head, becomes a current approval or triggers a runtime action.
CREATE FUNCTION vetomesh_console.save_draft(
    p_stream bigint, p_revision bigint, p_request text, p_preview jsonb,
    p_restore boolean, p_expiry timestamptz
) RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    s vetomesh_console.streams;
    cut bigint;
BEGIN
    s := vetomesh_console.lock_stream(true);
    SELECT revision INTO cut FROM vetomesh_console.reports
        WHERE stream_id = s.stream_id AND digest = (p_preview->>'snapshotDigest') COLLATE "C" AND complete;
    IF NOT FOUND OR s.stream_id IS DISTINCT FROM p_stream OR s.revision IS DISTINCT FROM p_revision OR
       (p_restore IS NOT TRUE AND (cut <> s.revision OR p_expiry IS NULL OR clock_timestamp() >= p_expiry)) THEN
        RAISE EXCEPTION 'invalid draft cut' USING ERRCODE = '40001';
    END IF;
    INSERT INTO vetomesh_console.drafts (stream_id, snapshot_digest, request_digest, preview)
        VALUES (p_stream, p_preview->>'snapshotDigest', p_request, p_preview)
        ON CONFLICT (stream_id, request_digest) DO NOTHING;
END;
$$;

REVOKE ALL ON ALL FUNCTIONS IN SCHEMA vetomesh_console FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA vetomesh_console FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA vetomesh_console FROM PUBLIC;
COMMIT;
