BEGIN;

CREATE TABLE vetomesh_catalog.release_evidence (
    scenario_id text COLLATE "C" NOT NULL,
    repository text COLLATE "C" NOT NULL,
    digest text COLLATE "C" NOT NULL CHECK (digest ~ '^sha256:[0-9a-f]{64}$'),
    policy_digest text COLLATE "C" NOT NULL CHECK (policy_digest ~ '^sha256:[0-9a-f]{64}$'),
    evidence_id text COLLATE "C" NOT NULL UNIQUE CHECK (evidence_id ~ '^sha256:[0-9a-f]{64}$'),
    record bytea NOT NULL CHECK (octet_length(record) BETWEEN 1 AND 262144),
    PRIMARY KEY (scenario_id, repository, digest, policy_digest)
);

COMMIT;
