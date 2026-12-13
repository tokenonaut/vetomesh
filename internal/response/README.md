# Response reservations

`ReserveResponse` persists the mapping from a tenant's originating transaction to a response ID, child lifecycle transaction ID and child idempotency key. A repeat with the same originating request digest, plan digest, action and binding returns the same mapping. Changing any of these fields for the same tenant and originating transaction returns `CONFLICT`. The same originating UUID can be used independently by different tenants.

Open the store using a database pool authenticated as an administrator-enrolled tenant login. The reservation arguments carry no tenant selector. PostgreSQL row-level security restricts reads and writes to the authenticated login's tenant. The store also binds the pool to that tenant at startup and checks equality on each call. Give one tenant's service or trusted broker its own database pool and protect its login credentials.

Apply [postgres.sql](postgres.sql) once as the database administrator. Provision each reservation login separately as a non-owner without `BYPASSRLS`, administrative privileges or membership in other tenant roles. This example assumes the `response_tenant_a` login already exists.

```sql
INSERT INTO vetomesh_response.tenant_logins (login_role, tenant_id)
SELECT oid, 'tenant-a' FROM pg_catalog.pg_roles WHERE rolname = 'response_tenant_a';
GRANT USAGE ON SCHEMA vetomesh_response TO response_tenant_a;
GRANT EXECUTE ON FUNCTION vetomesh_response.authorized_tenant() TO response_tenant_a;
GRANT SELECT ON vetomesh_response.reservations TO response_tenant_a;
GRANT INSERT (tenant_id, originating_transaction_id, binding_id, action,
              request_digest, plan_digest)
  ON vetomesh_response.reservations TO response_tenant_a;
```

PostgreSQL generates the child idempotency key from the stored tenant, originating transaction UUID, numeric action, and binding UUID. The key is `response-` followed by the lowercase SHA-256 hex of `vetomesh-response-child-v1` and those four values in order. Separate the five ASCII fields with newlines and use no trailing newline. The store verifies the returned key before it hands the mapping to the caller. The tenant writer has column-level `INSERT` on the source fields and cannot update or delete existing reservations. [PostgreSQL 16 generated columns](https://www.postgresql.org/docs/16/ddl-generated-columns.html)

For an existing installation with a writable key column, pause reservation writers and apply [upgrade-generated-key.sql](upgrade-generated-key.sql) as the database administrator before starting the updated store. The migration locks the table, checks every old key against the generated value, and preserves existing mappings and the documented writer grants. A mismatch aborts the transaction and leaves the original mappings available for investigation.

Enrollment binds the login role's database identity. When retiring a login, remove its enrollment row before dropping the role. Enroll a replacement login explicitly, including when reusing the old name. Keep the enrollment table accessible only to its administrator and the enrollment lookup function.

In the trusted caller, pass the verified canonical originating request digest along with the typed action, binding and authorized plan digest. Use the returned child transaction ID and idempotency key when building the child lifecycle envelope after the required authorization and ownership checks. Compute that child envelope's own request digest. A reservation establishes only the mapping. Lifecycle authorization, fencing, recovery and execution remain the broker's responsibility.

The store returns a success only after PostgreSQL confirms the commit. If the commit outcome is unconfirmed, retry with the exact original key and digest. Use `sslmode=verify-full` for network database connections and keep PostgreSQL fsync enabled. A single database commit provides no separate replication or failover guarantee.

Run the integration test against a disposable PostgreSQL 16.16 container from the repository root.

```sh
bash internal/response/check-postgres.sh
```

The test covers simultaneous retries and competing requests for one origin, tenant isolation, attempts to supply a child key, the legacy key migration, and recovery after a lost commit acknowledgement. To use an existing disposable PostgreSQL server, set `VETOMESH_RESPONSE_TEST_DSN` to an administrator connection URL for an empty test database and run `go test -mod=readonly -race -count=1 ./internal/response`. The test creates temporary tenant logins and a schema in that database. Discard the database and test roles afterward.
