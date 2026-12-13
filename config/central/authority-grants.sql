-- Dedicated authority database. Provision distinct tenant-scoped login roles first.
BEGIN;

GRANT USAGE ON SCHEMA vetomesh_binding TO binding_decision, binding_recovery, binding_projector;
GRANT EXECUTE ON FUNCTION vetomesh_binding.authorize(text,uuid,uuid,bytea,bytea,bytea) TO binding_decision;
GRANT EXECUTE ON FUNCTION vetomesh_binding.revoke(text,uuid,uuid,bigint,bigint) TO binding_recovery;
GRANT EXECUTE ON FUNCTION vetomesh_binding.inspect(text,uuid,uuid,uuid) TO binding_projector;

COMMIT;
