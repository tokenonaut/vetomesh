BEGIN;

CREATE SCHEMA vetomesh_catalog;
REVOKE ALL ON SCHEMA vetomesh_catalog FROM PUBLIC;

CREATE TABLE vetomesh_catalog.current_snapshot (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    identity bytea NOT NULL CHECK (octet_length(identity) = 32),
    source_digest bytea NOT NULL CHECK (octet_length(source_digest) = 32)
);

INSERT INTO vetomesh_catalog.current_snapshot (identity, source_digest)
VALUES (decode(repeat('00', 32), 'hex'), decode(repeat('00', 32), 'hex'));

CREATE TABLE vetomesh_catalog.manifests (
    digest text COLLATE "C" PRIMARY KEY CHECK (digest ~ '^sha256:[0-9a-f]{64}$'),
    scenario_id text COLLATE "C" NOT NULL CHECK (
        length(scenario_id) <= 128 AND scenario_id ~ '^[a-z][a-z0-9]*([._-][a-z0-9]+)*$'
    ),
    UNIQUE (digest, scenario_id)
);

CREATE TABLE vetomesh_catalog.releases (
    ordinal integer PRIMARY KEY CHECK (ordinal BETWEEN 1 AND 100000),
    scenario_id text COLLATE "C" NOT NULL,
    repository text COLLATE "C" NOT NULL CHECK (octet_length(repository) BETWEEN 1 AND 255),
    digest text COLLATE "C" NOT NULL,
    UNIQUE (scenario_id, repository, digest),
    FOREIGN KEY (digest, scenario_id) REFERENCES vetomesh_catalog.manifests (digest, scenario_id)
);

CREATE INDEX releases_scenario_page ON vetomesh_catalog.releases (scenario_id, ordinal);

COMMIT;
