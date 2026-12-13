# Release discovery catalog

`vetomesh-catalog` serves an administrator-provisioned snapshot of release locations. Each entry names a scenario, a canonical registry repository and an immutable OCI manifest digest. The OCI registry serves the artifact bytes. Consumers must independently authorize the repository and digest, verify the release and attestation, and check that the verified scenario matches the requested one.

## Index format

Write one JSON object per line with the three string fields `scenarioId`, `repository`, and `digest`. Use the scenario identifier from the published release, a lowercase repository such as `registry.example/security/observations`, and its complete lowercase `sha256:` manifest digest. Both modes reject the full file on duplicate rows, invalid fields, mutable references or unknown keys. Each digest must identify one scenario across the snapshot. Multiple repositories may mirror a release, and a scenario may have multiple release digests. An empty file publishes an empty catalog. The limits are 100,000 rows, 32 MiB of index data, and lines shorter than 4 KiB.

## Static mode

```sh
go build -o build/vetomesh-catalog ./cmd/vetomesh-catalog
build/vetomesh-catalog -index releases.ndjson
curl 'http://127.0.0.1:8080/v1/releases?limit=10'
```

The process validates the entire file and reads the snapshot once at startup. To publish a new snapshot, replace the file atomically and restart the service.

## PostgreSQL mode

Apply the [schema](../../internal/catalog/postgres.sql) once as the database administrator. Use a dedicated database and provision separate login roles for the publisher and HTTP server. The following grants assume existing login roles named `catalog_publisher` and `catalog_reader`.

```sh
psql -v ON_ERROR_STOP=1 -d vetomesh -f internal/catalog/postgres.sql
```

```sql
GRANT USAGE ON SCHEMA vetomesh_catalog TO catalog_publisher, catalog_reader;
GRANT SELECT ON vetomesh_catalog.current_snapshot, vetomesh_catalog.releases TO catalog_reader;
GRANT SELECT, UPDATE (identity, source_digest) ON vetomesh_catalog.current_snapshot TO catalog_publisher;
GRANT INSERT, DELETE ON vetomesh_catalog.manifests, vetomesh_catalog.releases TO catalog_publisher;
```

Set `VETOMESH_CATALOG_DSN` independently for each process. Use a protected PostgreSQL password file or another deployment-managed credential source. Use `sslmode=verify-full` with the database CA for network connections.

```sh
VETOMESH_CATALOG_DSN='postgres://catalog_publisher@db.example/vetomesh?sslmode=verify-full' \
  build/vetomesh-catalog -publish releases.ndjson
VETOMESH_CATALOG_DSN='postgres://catalog_reader@db.example/vetomesh?sslmode=verify-full' \
  build/vetomesh-catalog -postgres
```

The database starts with an empty catalog. Publication validates the entire input before updating the database. A single transaction replaces the active snapshot. Concurrent publishers serialize on the snapshot row. Importing the identical active file preserves its cursors. A successful replacement makes earlier cursors stale across all server instances, and the next request without a cursor starts from the new snapshot. A failed import leaves the active snapshot intact. If the command reports that it could not confirm the commit, inspect the active catalog before retrying.

Only the publisher role needs write privileges. The HTTP server serves the current snapshot through indexed queries and returns HTTP 503 when it cannot read the database. For an integration test, set `VETOMESH_CATALOG_TEST_DSN` to an empty disposable PostgreSQL database whose login can create a schema, then run `go test ./internal/catalog -run TestPostgresPublicationAndPagination -count=1`. Recreate that test database before another run.

## HTTP reads

- `GET /v1/releases` lists releases in lexicographic `scenarioId`, `repository`, `digest` order. Optional `scenarioId` selects an exact scenario. The response has a `releases` array and, when more entries exist, a `nextCursor`. Supply that value as `cursor` on the next request. The default `limit` is 50; accepted values are 1 through 100.
- `GET /v1/release?scenarioId=...&repository=...&digest=...` returns the exact three-field record or HTTP 404. Operators can use this lookup without scanning the catalog.
- Malformed queries and cursors from another filter or snapshot return HTTP 400. Restart pagination from its first page after an index change. Write methods return HTTP 405.

The default listener is `127.0.0.1:8080`. Use `-listen :8443 -tls-cert server.pem -tls-key server.key` for an external listener. Every connected client can read the entire catalog. Use an authenticated gateway to restrict access to private catalog metadata. A catalog import only publishes release locations. Signed release publication, authorized update channels and policy rollout have separate interfaces.

## Signed release channels

Apply the [channel migration](../../internal/catalog/channels.sql) after the [catalog schema](../../internal/catalog/postgres.sql). Upgrade all catalog writers before enabling channels so that channel publication and snapshot replacement share the same database lock. Use a separate channel publisher login to limit its database grants. The role names below are examples for already provisioned logins.

```sql
GRANT SELECT ON vetomesh_catalog.channels TO catalog_reader;
GRANT USAGE ON SCHEMA vetomesh_catalog TO channel_publisher;
GRANT SELECT ON vetomesh_catalog.current_snapshot, vetomesh_catalog.releases,
                vetomesh_catalog.channels TO channel_publisher;
GRANT INSERT, UPDATE (sequence, digest, release_present, envelope)
  ON vetomesh_catalog.channels TO channel_publisher;
```

Keep the channel trust policy on an administrator-controlled path independent of the envelope. It is a JSON object with `version` set to `v1alpha1` and a `channels` array of up to 256 pins. Each pin requires `channelId`, `scenarioId`, `repository`, `releasePolicyId`, `notBefore`, `notAfter`, and `signer`. The signer requires the `identity`, HTTPS `issuer`, and canonical padded standard-base64 `publicKey` encoding of the raw 32-byte Ed25519 public key. Configure one pin per channel. A pin fixes the channel's scenario, repository and release policy. Use a new channel ID to change the scope or release policy.

For signer rotation or revocation, stop old publisher jobs, revoke their database publication access, and terminate their existing database sessions. Remove readers using the old pin from traffic and let in-flight reads finish before changing the policy. Retain the channel scope and database high-water mark. Distribute the updated pin to publishers, readers and independent consumers. For rotation, publish a higher sequence using the new signing key and authorized database credentials. Return readers to service after they restart with the updated pin.

The envelope is DSSE with payload type `application/vnd.vetomesh.release-channel.v1alpha1+json`, standard-base64 `payload`, and exactly one entry in `signatures`. Its `keyid` is `sha256:` followed by the lowercase SHA-256 digest of the pinned raw public key. Its `sig` is the canonical standard-base64 Ed25519 signature over the DSSE pre-authentication bytes. These bytes are the ASCII string `DSSEv1 <type-byte-length> <type> <payload-byte-length> ` followed by the decoded payload bytes verbatim. The decoded payload is a UTF-8 JSON object with these fields.

| Field | Value |
|---|---|
| `version` | `v1alpha1` |
| `channelId`, `scenarioId`, `repository`, `releasePolicyId` | The pinned scope |
| `sequence` | A positive uint64 in canonical decimal string form |
| `publishedAt`, `expiresAt` | RFC 3339 UTC timestamps inside the pin's validity interval, at most seven days apart |
| `identity`, `issuer` | The externally pinned signer identity and issuer |
| `state`, `digest` | `release` with a pinned OCI SHA-256 digest, or `withdrawn` with an empty digest |

Use the publisher connection with the publication command and the separate reader connection with the server.

```sh
build/vetomesh-catalog -publish-channel release-channel.dsse.json -channel-policy channel-pins.json
build/vetomesh-catalog -postgres -channel-policy channel-pins.json
curl 'http://127.0.0.1:8080/v1/channel?channelId=stable'
```

An active publication must point to an exact scenario, repository and digest in the current release snapshot. Each channel retains its highest sequence in PostgreSQL. A byte-for-byte retry of the currently valid and available envelope succeeds. A different envelope at the same sequence and any lower sequence fail. Snapshot updates preserve a channel while its exact release stays present. A snapshot that removes the release invalidates the pointer, even when a later snapshot restores the same release. Publish a higher channel sequence after re-adding the release. Withdrawals keep the channel high-water mark regardless of later expiry and snapshot replacement. Use the catalog publication command for snapshot updates and retain the high-water rows during cleanup and backup recovery.

Both catalog and channel publication require a synchronous PostgreSQL commit. The durability of acknowledged sequence advances and release invalidations depends on PostgreSQL `fsync` being enabled and the storage backend honoring flush requests.

`GET /v1/channel` returns the exact signed envelope on HTTP 200. It returns HTTP 410 for expiration or release removal. A current, valid withdrawal returns HTTP 410 with the exact signed tombstone and no release digest. An invalid signature or a mismatch with the current pin makes the endpoint unavailable. Responses instruct clients to avoid caching. Publication and lookup require trusted application and database UTC clocks and retained database sequence state. Correlated clock rollback or restoration of an older database can invalidate these assumptions. Suspend channel use and recover trusted time and sequence state before resuming.

Consumers must independently verify the envelope against their own pins and expected scope. Persist the highest accepted sequence and envelope per channel across restarts. Reject lower sequences and different bytes at the same sequence. Independently verify the selected OCI release and attestation before using the digest. For disconnected use, transfer the exact signed envelope, independent pins and consumer high-water state. Offline consumers cannot learn about newer publications or withdrawals until they reconnect. Enforce the signed expiration against trusted UTC and suspend channel use after clock rollback or restoration of older high-water state until trust is reestablished.

To exercise the CLI, HTTP lookup and publication race against PostgreSQL, set `VETOMESH_CHANNEL_TEST_DSN` to an administrator connection URL for an empty disposable database. Run `go test -race -count=1 -run '^TestPostgresSignedChannelCLI$' ./cmd/vetomesh-catalog`. The test provisions both schemas and temporary logins. Discard its database and login roles afterward.

## Immutable release evidence

Apply the [evidence migration](../../internal/catalog/evidence.sql) after the [catalog schema](../../internal/catalog/postgres.sql). Use an evidence publisher login with `SELECT` on `current_snapshot` and `SELECT, INSERT` on `release_evidence`. The HTTP reader needs `SELECT` on `release_evidence` in addition to its existing grants. Preserve the table as an archive independent of the current release index.

The publication input is one JSON object with `version` set to `v1alpha1`, a `release` object containing `scenarioId`, `repository`, and `digest`, and `publisher` and `attestation` fields. The latter fields contain standard base64 of the complete original signed envelope files. They are bounded to 64 KiB each after decoding. The complete input and output records are limited to 256 KiB. Supply the administrator's local T02 policy separately.

```sh
build/vetomesh-catalog -publish-evidence evidence-input.json -evidence-policy release-policy.json
build/vetomesh-catalog -postgres -channel-policy channel-pins.json -release-evidence \
  -listen :8443 -tls-cert server.pem -tls-key server.key
```

By default publication verifies the OCI release from its pinned HTTPS repository. Use `-evidence-layout DIR` to verify against an administrator-prepared OCI layout instead. Publication performs the existing T02 verification of the signed documents, the pinned OCI bytes and the attested report, then checks the signed scenario ID. Use the same exact local policy snapshot for publication and retrieval. The catalog never distributes that policy.

`GET /v1/release-evidence` requires `scenarioId`, `repository`, `digest`, and `policyDigest`. The policy digest is the SHA-256 of the entire independently provisioned policy file, with the canonical `sha256:` prefix. Optional `evidenceId` selects the exact record identity. The endpoint returns the signed bytes, their evidence ID and an administrative metadata view. The view records the verified release's declared applicability, evidence maturity, local validation and source references, with signed payload and report digests and a validity cutoff. The view describes the stored release under the named policy snapshot. It carries no finding about current target applicability, installed protection or activation authority.

The table admits one immutable record per exact release and policy digest. An exact retry is idempotent while verification passes. A different signed pair under the same release and policy is a conflict. For key rotation or evidence renewal, distribute the updated trusted policy separately and publish the verified evidence under its new policy digest. Retained old rows remain exact historical records. The verifier applies the operator's current expiry and revocation rules. Evidence remains independently retrievable even if the release is removed from the current index. Normal operator channel resolution still requires a current active channel.

For the two-release operator integration test, provision an empty disposable PostgreSQL database and set `VETOMESH_RELEASE_EVIDENCE_TEST_DSN` to its administrator connection URL. Run `go test -race -count=1 -run '^TestPreviewCLIWithCatalog$/^PostgreSQL_release_evidence_channel_update$' ./cmd/vetomesh-operator`. The test provisions the catalog schemas and uses locally generated keys and loopback TLS.

To exercise the catalog publication CLI independently, set `VETOMESH_RELEASE_EVIDENCE_CLI_TEST_DSN` to a separate empty disposable database and run `go test -race -count=1 -run '^TestPostgresReleaseEvidenceCLI$' ./cmd/vetomesh-catalog`.
