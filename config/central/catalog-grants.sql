-- Dedicated catalog database. Provision the four distinct login roles first.
BEGIN;

GRANT USAGE ON SCHEMA vetomesh_catalog TO
    catalog_reader, catalog_snapshot_publisher, catalog_channel_publisher, catalog_evidence_publisher;

GRANT SELECT ON vetomesh_catalog.current_snapshot, vetomesh_catalog.releases,
    vetomesh_catalog.channels, vetomesh_catalog.release_evidence TO catalog_reader;

GRANT SELECT, UPDATE (identity, source_digest) ON vetomesh_catalog.current_snapshot
    TO catalog_snapshot_publisher;
GRANT INSERT, DELETE ON vetomesh_catalog.manifests, vetomesh_catalog.releases
    TO catalog_snapshot_publisher;

GRANT SELECT ON vetomesh_catalog.current_snapshot, vetomesh_catalog.releases,
    vetomesh_catalog.channels TO catalog_channel_publisher;
GRANT INSERT, UPDATE (sequence, digest, release_present, envelope) ON vetomesh_catalog.channels
    TO catalog_channel_publisher;

GRANT SELECT ON vetomesh_catalog.current_snapshot TO catalog_evidence_publisher;
GRANT SELECT, INSERT ON vetomesh_catalog.release_evidence TO catalog_evidence_publisher;

COMMIT;
