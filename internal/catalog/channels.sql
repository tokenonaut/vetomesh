BEGIN;

CREATE TABLE vetomesh_catalog.channels (
    channel_id text COLLATE "C" PRIMARY KEY CHECK (
        length(channel_id) <= 128 AND channel_id ~ '^[a-z][a-z0-9]*([._-][a-z0-9]+)*$'
    ),
    scenario_id text COLLATE "C" NOT NULL,
    repository text COLLATE "C" NOT NULL,
    release_policy_id text COLLATE "C" NOT NULL,
    sequence numeric(20,0) NOT NULL CHECK (sequence BETWEEN 1 AND 18446744073709551615),
    digest text COLLATE "C" NOT NULL,
    release_present boolean NOT NULL,
    envelope bytea NOT NULL CHECK (octet_length(envelope) BETWEEN 1 AND 65536),
    CHECK (
        (digest = '' AND NOT release_present) OR digest ~ '^sha256:[0-9a-f]{64}$'
    )
);

CREATE FUNCTION vetomesh_catalog.advance_channel_only() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF OLD.release_present AND NOT NEW.release_present AND
        ROW(NEW.channel_id, NEW.scenario_id, NEW.repository, NEW.release_policy_id, NEW.sequence, NEW.digest, NEW.envelope)
        IS NOT DISTINCT FROM
        ROW(OLD.channel_id, OLD.scenario_id, OLD.repository, OLD.release_policy_id, OLD.sequence, OLD.digest, OLD.envelope)
    THEN
        RETURN NEW;
    END IF;
    IF NEW.sequence <= OLD.sequence
        OR ROW(NEW.channel_id, NEW.scenario_id, NEW.repository, NEW.release_policy_id)
            IS DISTINCT FROM ROW(OLD.channel_id, OLD.scenario_id, OLD.repository, OLD.release_policy_id)
    THEN
        RAISE EXCEPTION 'channel update must advance its sequence within the original scope';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER advance_channel_only BEFORE UPDATE ON vetomesh_catalog.channels
FOR EACH ROW EXECUTE FUNCTION vetomesh_catalog.advance_channel_only();

-- A complete snapshot replacement publishes this row only after installing all releases.
CREATE FUNCTION vetomesh_catalog.invalidate_removed_channel_releases() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    UPDATE vetomesh_catalog.channels AS ch
       SET release_present = false
     WHERE ch.release_present AND NOT EXISTS (
         SELECT 1 FROM vetomesh_catalog.releases r
         WHERE r.scenario_id = ch.scenario_id AND r.repository = ch.repository AND r.digest = ch.digest
     );
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION vetomesh_catalog.invalidate_removed_channel_releases() FROM PUBLIC;

CREATE TRIGGER invalidate_removed_channel_releases AFTER UPDATE OF identity ON vetomesh_catalog.current_snapshot
FOR EACH ROW EXECUTE FUNCTION vetomesh_catalog.invalidate_removed_channel_releases();

COMMIT;
