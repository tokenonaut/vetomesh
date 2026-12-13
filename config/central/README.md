# Install the VetoMesh central services

The chart installs the HTTPS release catalog, a continuous Binding projector, and the HTTPS collector. Enable each component explicitly. The projector reconciles one enrolled Deployment and target using a signed channel or pinned digest and independent authority. Its output describes desired intent. Kubernetes Binding status and node enforcement require their own writers and evidence.

Run commands from the repository root with a Helm 4 client, kubectl, and a Kubernetes cluster that serves the CRD and validating admission APIs. Helm lint was checked with Helm 4.1.3. Use a protected administrator kubeconfig for the selected cluster. The examples below use Bash.

```bash
kube() { kubectl --kubeconfig "$VETOMESH_KUBECONFIG" --context "$VETOMESH_CONTEXT" "$@"; }
mesh_helm() { helm --kubeconfig "$VETOMESH_KUBECONFIG" --kube-context "$VETOMESH_CONTEXT" "$@"; }
kube config current-context
```

## Trust and access

| Identity | Access |
| --- | --- |
| Cluster and database administrators | Provision the CRDs, namespaces, enrollment, bindings for approved identities, credentials, volumes, schemas, and logins. Restrict Pods, exec, and Secret access in the service namespace to trusted administrators. |
| Intent owner | Owns the exact MitigationDeployment spec. Give the GitOps writer or approved API writer access for its enrolled owner mode. |
| Binding decision authority | Uses the `binding_decision` login for the authorization function. Separately writes the named approval ConfigMap under dedicated Kubernetes credentials. |
| Independent recovery authority | Uses the `binding_recovery` login for the revocation function. Separately writes the named fence ConfigMap under dedicated Kubernetes credentials. |
| Cluster projector | Uses its projected Kubernetes service account token and `binding_projector` to inspect authority. Gets, lists and watches the named intent using the name field selector. Reads the enrolled Kubernetes observations and named ConfigMaps. It lists and creates Bindings in the dedicated policy namespace and can get or patch only the derived Binding name. |
| Catalog reader | The service uses `catalog_reader` for SELECT on the snapshot, releases, channels and archived evidence. The HTTPS API serves those reads without client authentication. Use a private authorized network or an authenticated gateway for private metadata. |
| Catalog publishers | Use the separate snapshot, channel and evidence publisher logins for their respective commands. Keep publisher credentials, private signing keys, and signing systems outside the chart. |
| Collector producers | Each producer uses a client certificate enrolled for one stream identity. Protect the pre-submission redaction boundary and the producer key. |
| Collector receipt observer | An independently enrolled mTLS client can read receipt metadata for an exact stream at its named destination. Its private key stays with the observer. |
| Collector export administrator | A trusted store administrator runs the scoped export CLI under the store UID in an isolated administrative session with approved policy and profile. The store UID can access all retained data, so a tenant receives only the explicitly authorized command output. [Collector re-export](../../internal/collector/README.md#re-export-a-committed-observation) |

Use distinct approval and recovery namespaces. Create the authority ConfigMaps as an administrator before granting the two authority writers named `get` and `patch` permissions in their respective namespaces. The writers must preserve the enrolled UIDs. Give each writer only its own SQL and Kubernetes credential. The projector has GET access to these ConfigMaps and no write access. Kubernetes RBAC grants Binding create at namespace scope. Dedicate each policy namespace to the trusted projector and its intent owner.

## Provision PostgreSQL and state

Use separate dedicated catalog and authority databases with administrator-owned schemas, authenticated TLS, verified hostnames, and a durable authoritative primary. Create the login roles in the grant files before applying them. Use independent least-privilege logins without administrative attributes or membership in other tenant roles. Restrict database CONNECT privileges to the administrators and enrolled logins. Obtain the database address and credentials through the administrator's secret store.

Apply the following once for new databases, in order. For an existing catalog, apply only migrations absent from its recorded inventory and upgrade all catalog writers before enabling channels. For an existing authority database, preserve the fleet and binding ledger and apply only pending migrations.

```bash
psql -X -v ON_ERROR_STOP=1 "$CATALOG_ADMIN_DSN" \
  -f internal/catalog/postgres.sql -f internal/catalog/channels.sql \
  -f internal/catalog/evidence.sql -f config/central/catalog-grants.sql
psql -X -v ON_ERROR_STOP=1 "$AUTHORITY_ADMIN_DSN" \
  -f internal/fleet/postgres.sql -f internal/bindingauthority/postgres.sql \
  -f config/central/authority-grants.sql
```

Apply the Audit extension and its additional grants only if you will bootstrap the initial OBSERVE Audit status. The base authority install supports the fleet journal schema. Fleet access still requires its own enrollment and grants.

Use credential files or equivalent administrator-managed credentials with these invocations. Keep passwords out of command arguments and shell history. Run the signed release publisher tools with the three role-specific credentials. Publish the release snapshot and immutable evidence for the enrolled repository and exact release-policy bytes, then publish the signed channel. [Catalog publication](../../cmd/vetomesh-catalog/README.md)

Register the distinct binding logins in `vetomesh_fleet.tenant_logins`. Register the Deployment UID, its generation, decision login, and both epoch floors in `vetomesh_fleet.enrollments`. Use the administrator's `vetomesh-operator binding-authority enroll` command to pin the scope. Prepare qualified target and release evidence, authorize the complete decision through the decision login, and publish its ConfigMap and the separate fence. Keep the approved Deployment resource version, target identity, channel sequence and expiry aligned with the live inputs. [Authority enrollment and recovery](../../internal/bindingauthority/README.md#set-up-the-database) · [Binding approval and fence](../../internal/operator/binding-writer.md#provision-authority-and-credentials)

Provision distinct external PVCs for the writer journal, channel checkpoint, and retained collector events. Use retained persistent local Linux storage with reliable file and directory fsync, atomic same-directory rename, exclusive create, and advisory flock. Mount each private directory at the root of its PVC with owner and group `65532:65532` and mode `0700`. Keep storage administration independent of the projector. Use the same claims across process replacement. Use volume and filesystem monitoring for available bytes and inodes. The chart references existing claims, adds no filesystem group, and leaves reclaim policy and encryption to the storage administrator. The optional read-only release layout claim contains an administrator-owned OCI layout with regular files and directories.

Initialize virgin channel and file-backed collector claims with [bootstrap.example.yaml](bootstrap.example.yaml). Copy the file to an administrator workspace and set its namespace, claim names, collector destination ID, and verified image pins. The writer uses the existing private journal directory directly. Keep each Job separate from the Helm release. Run the matching Job only for a new empty volume while its serving workload is stopped. Preserve the initialized checkpoint and destination markers across restarts.

```bash
kube create -f "$BOOTSTRAP_MANIFEST"
kube -n vetomesh-central wait --for=condition=complete --timeout=120s \
  job/initialize-channel-state job/initialize-retained-events
```

Inspect Job logs and verify the volume binding, ownership and marker if initialization fails. Missing, damaged, or rolled back state on an existing installation is a recovery incident. An empty replacement writer journal can lose single-attempt history and requires independent reconciliation of the authority ledger and Bindings before resuming.

### Select collector storage

The default `collector.storageFormat: files` uses the existing file-backed destination and its original initializer. It supports the existing exporter and administrative re-export tools. The `compact` profile provides bounded ingestion and group commit to one named local destination. Select an image that supports `-format=compact` and the compact limits. Set `collector.compactReexport: true` to enable the compact receiver's local lookup for `reexport`, `read-native` and `deliver-vector`. Run the trusted administrative launcher as the storage owner with the mounted private ledger. OTLP export requires file-backed storage. [Collector storage profiles](../../internal/collector/README.md)

For a compact destination, provision a new empty PVC backed by independent storage, assign a new destination ID, and use a separate Helm release and service identity. Use [collector-compact.example-values.yaml](collector-compact.example-values.yaml) with the separate [compact bootstrap Job](bootstrap.compact.example.yaml). Copy both examples to the administrator workspace. Use the same namespace for the Job and release. Set the same verified collector image, PVC name, destination ID, and exact limits in both files. The examples set `collector.compactMaxRecords` to `2000000` and `collector.compactMaxBytes` to `4294967296`. If you change either, put the same integer in the matching Job argument. The byte limit includes the reserved store metadata and must accommodate the destination filesystem's minimum allocation.

Run the external Job before starting the compact release. The following example assumes the local copies contain the verified images and actual enrollment.

```bash
kube create -f "$COMPACT_BOOTSTRAP_MANIFEST"
kube -n vetomesh-central wait --for=condition=complete --timeout=120s job/initialize-compact-events
mesh_helm upgrade --install central-compact config/central --namespace vetomesh-central \
  -f "$COMPACT_VALUES" --wait --timeout 5m
```

The compact Deployment's immutable selector binds the storage format, claim, destination ID and limits. Preserve these values during image upgrades and TLS rotations. A change to this identity requires a separate deployment with its own initialized storage. Start by draining or retaining the old producer spools against their original collector. Configure the new producer enrollment and spools for the new HTTPS endpoint and destination ID. Preserve the old claim and its acknowledged records. Keep initialization Jobs away from live or previously initialized claims and use ordinary upgrades for compatible changes. [Deployment selector immutability](https://kubernetes.io/docs/concepts/workloads/controllers/deployment/#label-selector-updates) · [Node spool delivery](../../cmd/vetomesh-node-spool/README.md)

## Prepare images, Kubernetes resources and configuration

Build the images from one committed revision with the pinned Go compiler from `go.mod`, Python 3 and Docker Buildx. Supply a new output directory. The builder checks the exported manifest and blob digests and writes the image pins to `digests.txt`. Import the OCI archives into an isolated node image store under the exact references selected in values, or transfer them with preserved digests to an explicitly authorized registry. Keep placeholders out of a running installation.

```bash
bash scripts/build-central-images.sh "$REVISION" "$IMAGE_OUTPUT"
cat "$IMAGE_OUTPUT/digests.txt"
```

Verify the provisioned service, policy, workload, approval and recovery namespaces before applying the existing resources. The catalog and collector use ClusterIP Services on HTTPS port 8443. The TLS certificates must cover the service name clients use. Restrict access to the namespace and target ports according to the identities above. A private registry requires administrator-provisioned kubelet pull access.

```bash
kube apply --server-side --validate=strict \
  -f config/crd/mitigationdeployments.yaml -f config/crd/mitigationbindings.yaml
kube wait --for=condition=Established --timeout=60s \
  crd/mitigationdeployments.vetomesh.security.example \
  crd/mitigationbindings.vetomesh.security.example
kube apply --server-side --validate=strict -f config/crd/mitigationbinding-status-policy.yaml
```

Create these versioned immutable Secrets in the Helm release namespace. Use local files from the administrator's secret store and set `immutable: true` in the protected provisioning flow. Keep Secret contents out of values, manifests in version control, and logs. The values contain Secret names only.

| Values reference | Required keys |
| --- | --- |
| `catalog.identitySecret` | `tls.crt`, `tls.key` |
| `catalog.channelPolicySecret` | `channel-policy.json` |
| `catalog.databaseSecret` | `dsn` for `catalog_reader`, `ca.crt` for PostgreSQL |
| `operator.databaseSecret` | `dsn` for `binding_projector`, `ca.crt` for PostgreSQL |
| `operator.trustSecret` | `enrollment.json`, `write-authorities.json`, `trust-policy.json`, `channel-policy.json`, `catalog-ca.crt`, `registry-ca.crt` |
| `collector.identitySecret` | `tls.crt`, `tls.key`, `client-ca.crt`, `enrollments.json` |
| `collector.receiptReadersSecret` (optional) | `receipt-readers.json` |

Use `sslmode=verify-full` and `sslrootcert=/database/ca.crt` in the two application DSNs. Use a PEM bundle that trusts the enrolled registry for `registry-ca.crt`. The catalog policy and the independently provisioned operator channel policy must authorize the enrolled channel. The operator requires an independent release trust policy and verifies the returned evidence under its exact bytes. The namespace must provide the Kubernetes `kube-root-ca.crt` ConfigMap. In the default approval profile the API client rereads the rotating projected token per request. The guarded profile also checks that the installed credential bytes stay current. Trust files mounted with `subPath` stay pinned for the Pod's lifetime.

Copy [example-values.yaml](example-values.yaml) to the administrator workspace. Set the exact enrollment names and binding name. Derive the binding name as `vm-` followed by lowercase unpadded Base32 SHA-256 of `policyNamespace/deploymentUID\nclusterUID/nodeUID/bootID/podUID`, where `\n` is one newline. A replacement target needs new enrollment, a current approval, and updated projector RBAC. If providing an optional layout PVC, set `operator.layoutClaim`. The default operator resolves and verifies content through the enrolled registry.

## Enable enrolled runtime proof

The default profile uses independently qualified target evidence supplied by the decision authority. To require the projector to acquire and hold its own live mTLS and Kubernetes lineage proof, use an operator image built from a revision that supports guarded `reconcile-bindings` and Kubernetes projected credential files. Add [runtime.example-values.yaml](runtime.example-values.yaml) as an overlay. This profile retains the existing release verification, approval and recovery ConfigMaps, exact ledger grant, and durable writer journal. After `WAITING_FOR_APPROVAL`, the independent decision authority must commit the exact selected target and proof digest from the current attempt within its original expiry.

The chart adds two separate service accounts in the service namespace. For the `central` release, `central-pod-reader` has only Pod LIST/WATCH in `operator.workloadNamespace`, and `central-node-reader` has only cluster-wide Node LIST/WATCH. Complete lists establish each watch lineage. The projector gets its own Pod-bound API token. The kubelet's service account token source issues credentials for that Pod's account. An independent administrator issues the two reader tokens and stores them in distinct externally managed Secrets. The chart grants the projector neither TokenRequest creation nor Secret reads through the API. Keep administrator, decision, and recovery credentials outside the Pod.

Provision `operator.runtime.identitySecret` as a versioned immutable Secret with `enrollment.json`, `client-ca.crt`, `tls.crt`, and `tls.key`. Use the administrator's enrolled runtime source document as `enrollment.json`. The client CA trusts the dedicated runtime identity. Issue the server certificate for the exact stable Service DNS name the enrolled producer dials. For the example release and cluster DNS suffix, use `central-runtime.vetomesh-central.svc.cluster.local:9443`. The Service forwards raw mTLS to the operator. Restrict its network access to the authorized producers. When a challenge arrives, dial the configured Service name and use the exact challenge fields. The challenge's `address` is the Pod's listen address, which can be a wildcard. The listener is available during an active challenge. Use the operator conditions and a synthetic enrolled exchange to verify the path. [Runtime enrollment and wire format](../../internal/operator/runtime-target.md)

The following initial guarded install creates the two reader accounts first. Omit `--wait` until the reader Secrets are provisioned. The projector cannot start with a missing credential.

```bash
mesh_helm upgrade --install central config/central --namespace vetomesh-central \
  -f "$CENTRAL_VALUES" -f "$RUNTIME_VALUES"
kube -n vetomesh-central create secret generic operator-pod-reader-token
kube -n vetomesh-central create secret generic operator-node-reader-token
```

In the service namespace, issue a short-lived TokenRequest for each reader account, bound to its own mutable Secret. The default audience is the Kubernetes API. If the cluster uses a selected API audience, set it in `operator.runtime.apiAudience` for the writer projection and pass that same value using `--audience` to both reader TokenRequests. An audience unrelated to this API will fail authentication. Use an administrator or separately controlled issuer with named TokenRequest and Secret permissions. The following example retains mountable files only in a private temporary directory and keeps bearer values out of the command arguments.

```bash
rotate_runtime_readers() (
  set -euo pipefail
  umask 077
  work=$(mktemp -d)
  trap 'rm -rf -- "$work"' EXIT
  for reader in pod node; do
    secret="operator-$reader-reader-token"
    kube -n vetomesh-central create token "central-$reader-reader" \
      --duration=1h --bound-object-kind=Secret --bound-object-name="$secret" \
      > "$work/token"
    kube -n vetomesh-central create secret generic "$secret" \
      --from-file=token="$work/token" --dry-run=client -o yaml |
      kube -n vetomesh-central apply --server-side --field-manager=vetomesh-token-issuer -f -
  done
)
rotate_runtime_readers
kube -n vetomesh-central rollout status deployment/central-operator --timeout=120s
```

If issuing with an explicit audience, add `--audience="$VETOMESH_API_AUDIENCE"` to the TokenRequest in this function. Adjust the example names to match the release, namespace, and values. The actual JWT expiry is set by the API server. Schedule both short-lived reader renewals and projector restarts before credential expiry or kubelet token rotation. The three Kubernetes credential volumes remain live so a projected token or CA change can invalidate pending proof. A guarded process that observes a pinned credential change withdraws its installation. Reissue the rotated reader tokens, confirm both Secret updates, then run `kube -n vetomesh-central rollout restart deployment/central-operator` to install the new bytes. Keep the existing volumes and verify that the replacement establishes fresh watches and a new runtime challenge. If a reader credential is compromised, remove its scoped RBAC binding, delete its bound Secret, and suspend projection while replacing the credential. For runtime client key or trust revocation, use the independent recovery procedure, stop the old projector, and install the new immutable identity before resuming.

## Run an enrolled OBSERVE assessment

Run the one-shot `vetomesh-operator` commands on Linux. Provision fleet enrollment for one named MitigationDeployment and one isolated workload namespace. Give the operator a private administrator enrollment for the exact desired generation and epochs, the pinned signed OCI release, and the cohort signed by an independent eligibility authority. Supply three separately scoped Kubernetes token files for the exact Deployment GET, namespace Pod LIST/WATCH, and cluster Node LIST/WATCH. Optional enrolled mTLS agent presence covers an exact node, boot, agent, and spool epoch. [Enrollment and input reference](../../internal/fleet/README.md#record-an-enrolled-observe-assessment)

Register a fleet history reader distinct from the deployment's enrolled controller. Both logins need tenant-scoped SELECT on journal decisions and access to `vetomesh_fleet.authorized_tenant()`. Grant `vetomesh_fleet.append_decision(...)` only to the enrolled controller. Set `VETOMESH_FLEET_WRITER_DSN` for the controller command and `VETOMESH_FLEET_DSN` for history and coverage queries. Run these under their respective identities. [Fleet PostgreSQL enrollment and grants](../../internal/fleet/README.md#postgresql-and-query)

### Bootstrap the initial Audit status when needed

If the exact enrolled generation already reports `Audit` with its matching `observedGeneration`, go directly to assessment. For initial publication, use the existing binding authority enrollment for that Deployment. The administrator applies the optional migration once, after the base fleet and binding authority schemas. The example uses the login names from the base grants. [Audit authority schema](../../internal/bindingauthority/audit_status.sql) · [Binding authority enrollment](../../internal/bindingauthority/README.md#set-up-the-database)

```bash
psql -X -v ON_ERROR_STOP=1 "$AUTHORITY_ADMIN_DSN" \
  -f internal/bindingauthority/audit_status.sql
```

```sql
GRANT EXECUTE ON FUNCTION vetomesh_binding.authorize_audit(text,uuid,uuid,uuid,jsonb)
  TO binding_decision;
GRANT EXECUTE ON FUNCTION vetomesh_binding.current_audit(text,uuid,uuid,uuid)
  TO binding_projector;
```

The enrolled controller uses its own `VETOMESH_BINDING_AUTHORITY_DSN` to issue the short-lived approval. The fleet enrollment pins one controller login for that deployment, so the approval and assessment grants both apply to that login when it performs both operations. Keep the projector and recovery logins separate. Give the projector `current_audit` on the authoritative primary for read-committed inspection. Keep revocation and epoch fencing with the independent recovery authority. [Audit approval fields and expiry](../../internal/fleet/README.md#publish-the-initial-audit-status)

```bash
vetomesh-operator binding-authority authorize-audit --request "$AUDIT_APPROVAL"
```

Run publication with the projector login in `VETOMESH_BINDING_AUTHORITY_DSN`. Bind a separate Kubernetes principal to the named status Role, adjusted for the enrolled Deployment name and namespace. Pass its protected token file as `--status-token`. The principal can patch only the named status subresource. Keep Deployment spec writes with the intent owner and reads with their enrolled principals. [Example named status Role](../rbac/vetomesh-operator-audit-status.yaml)

```bash
vetomesh-operator publish-observe-audit --config "$OBSERVE_ENROLLMENT" \
  --decision-id "$AUDIT_DECISION_ID" --status-token "$AUDIT_STATUS_TOKEN_FILE"
```

Initial publication requires an unset phase and zero observed generation. The patch tests UID, resource version, and generation, and sets `status.phase` and `status.observedGeneration`. With current authority and unchanged intent, a retry can finish an undelivered patch or confirm a completed publication. PostgreSQL approval and Kubernetes status publication commit separately. Revocation can overlap an in-flight inert patch. The resulting status records the phase. [Publication and retry semantics](../../internal/fleet/README.md#publish-the-initial-audit-status)

### Record and read the decision

Run the assessment with the enrolled fleet writer. Use previous revision `0` for the first assessment. Use the same enrollment bytes, request ID, and previous revision to recover an uncertain response. An exact retry returns `HISTORICAL_REPLAY` with the stored evidence. A new accepted assessment returns `RECORDED`. [Assessment and journal semantics](../../internal/fleet/README.md#record-an-enrolled-observe-assessment)

```bash
vetomesh-operator assess-observe-fleet --config "$OBSERVE_ENROLLMENT" \
  --request-id "$ASSESSMENT_REQUEST_ID" --previous-revision "$PREVIOUS_REVISION"
```

Run history and coverage with the separate fleet reader. Use an existing revision for `THROUGH_REVISION` within the query's 32-revision window. [History and coverage queries](../../internal/fleet/README.md#historical-coverage)

```bash
vetomesh-operator rollout-history --deployment-uid "$DEPLOYMENT_UID" --after 0 --limit 16
vetomesh-operator coverage --tenant "$FLEET_TENANT" --deployment-uid "$DEPLOYMENT_UID" \
  --effect OBSERVE --after 0 --through "$THROUGH_REVISION"
```

Presence expiry leaves eligible cohort members in the denominator. This workflow leaves confirmed effect coverage `F=0` because it supplies no exact workload operation evidence. The recorded Audit phase and journal decision grant no runtime activation. [Coverage evidence boundary](../../internal/fleet/README.md#evidence-boundary)

## Enable enrolled receipt lookup

Keep `collector.receiptReadersSecret` empty to disable receipt lookup. To enable it, select a digest-pinned collector image with `-receipt-readers` support. The chart uses the existing HTTPS Service on port 8443 for both storage formats. Receipt lookup needs only the independent enrollment file. The storage profile and administrative re-export are configured separately.

Have the observer hold its own client private key. The collector's configured client CA bundle must trust the observer's client certificate chain. A trusted enrollment administrator independently pins the SHA-256 of the certificate's DER leaf and grants one exact stream and the collector's existing `destinationID`. Use a different leaf for each reader enrollment and for every producer enrollment. Obtain the leaf fingerprint with `openssl x509 -in "$RECEIPT_CLIENT_CERT" -outform DER | sha256sum`. The reader authenticates the collector against a trusted server CA and the enrolled HTTPS DNS name.

Prepare `receipt-readers.json` as a JSON array like this, with the original scope and a lowercase 64-character fingerprint.

```json
[
  {
    "leafSHA256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    "destinationID": "collector-a",
    "stream": {
      "TenantID": "lab",
      "ClusterUID": "cluster",
      "NodeUID": "node",
      "BootID": "boot",
      "AgentInstanceID": "source",
      "Epoch": 1
    }
  }
]
```

Create a separate versioned immutable Secret in the collector's namespace. The `RECEIPT_READERS_FILE` variable points to the administrator's original enrollment file.

```bash
kube -n vetomesh-central create secret generic collector-receipt-readers-v1 \
  --from-file=receipt-readers.json="$RECEIPT_READERS_FILE"
kube -n vetomesh-central patch secret collector-receipt-readers-v1 \
  --type=merge -p '{"immutable":true}'
```

In the reviewed Helm values, set `collector.receiptReadersSecret: collector-receipt-readers-v1` and use the normal install or upgrade. The chart mounts only `receipt-readers.json` read-only. Keep the observer key outside the collector Pod and Secrets. For enrollment rotation, provision a new immutable Secret version, update the reference and verify the replacement Pod. If a reader credential is compromised, remove the collector from traffic or stop it before removing the pin and restarting on the existing claim.

### Observe a durable receipt for G5

The independent observer queries `GET /v1/receipts/<tenant>/<cluster>/<node>/<boot>/<agent>/<epoch>/<sequence>` using its enrolled certificate. A successful response contains the original receipt metadata for the exact event. Its fields include the event ID, envelope and native digests, destination boundary, acknowledgment ID and original commit timestamp. The reader can retrieve receipts for opaque native bytes. Producer writes, raw bytes and storage administration remain under their existing roles.

For one approved sequence, choose a new directory under a private evidence parent. Use the actual enrolled Service DNS name and exact stream path in `RECEIPT_URL`.

```bash
(
  set -eu
  umask 077
  mkdir -- "$SINK_OBSERVATION_DIR"
  printf '%s\n' "$RECEIPT_URL" > "$SINK_OBSERVATION_DIR/url"
  status=$(curl --disable --silent --show-error --proto '=https' --max-time 10 \
    --cacert "$COLLECTOR_SERVER_CA" --cert "$RECEIPT_CLIENT_CERT" --key "$RECEIPT_CLIENT_KEY" \
    --output "$SINK_OBSERVATION_DIR/receipt.json" --write-out '%{http_code}' \
    "$RECEIPT_URL" 2>"$SINK_OBSERVATION_DIR/transport-error")
  date -u '+%Y-%m-%dT%H:%M:%S.%NZ' > "$SINK_OBSERVATION_DIR/observed-at"
  printf '%s\n' "$status" > "$SINK_OBSERVATION_DIR/http-status"
)
```

For HTTP 200, validate the original receipt against the independently measured append and destination. Retain the original bytes, exact query scope, authenticated endpoint identity, HTTP status, observer timestamp and clock calibration. Use the time after receipt acquisition for `confirmation.observedAt` and the digest of that retained observation for `confirmation.reportDigest`. The receipt's `committedAt` may precede persistence. An authenticated HTTP 404 records healthy absence for that exact lookup. Enter `MISSING` only after the agreed drain and independent health checks. Authorization failures, HTTP 503 and transport errors leave readback unresolved.

For [G5-OPERATIONS delivery evidence](../../docs/development/qualification-evidence.md#verify-operational-measurements), record the exact receipt in the matching `FOUND` row of `sink.ndjson`. Keep the enrolled plan and final health and drain audit with the originals. The independent observer signs the original readback bytes as `sink.sig` using the enrolled sink Ed25519 key and the documented DSSE encoding. Keep that key separate from the producer, QA and transport keys.

## Install and verify

```bash
helm lint --strict config/central -f "$CENTRAL_VALUES"
mesh_helm upgrade --install central config/central --namespace vetomesh-central \
  -f "$CENTRAL_VALUES" --wait --timeout 5m
kube -n vetomesh-central get deploy,svc,pvc
kube -n vetomesh-central logs deployment/central-operator
```

Enable the catalog and collector first if the publisher or enrollment inputs are still being prepared. Enable the operator after publishing signed inputs and provisioning its independent authority. Deployments use the existing service entry points. The stateful operator and collector each have one replica and use Recreate to stop the old Pod before the replacement.

Check the catalog from an authorized client over verified TLS. A ready catalog returns HTTP 200 on `/v1/releases?limit=1`. Its readiness probe checks the HTTP query result but Kubernetes HTTPS probes skip server-certificate validation. Verify channel and evidence routes with the enrolled client and exact trust pins. The collector readiness probe proves its TCP listener exists. Verify TLS client authentication and submit one separately enrolled synthetic observation to check the durable receipt.

Check the operator's newline-delimited stdout conditions for the enrolled Deployment. An exact live approval can produce `RECORDED_DESIRED_INTENT` with its original deadline and confirmed Binding UID. `WAITING_FOR_TRUSTED_INPUT`, `DEGRADED_READ`, `CONFLICT`, and `COMMIT_UNCERTAIN` identify input, read, conflict and commit boundaries. The Pod being Ready reports process availability. Use the condition reason to diagnose effects of missing or unauthorized inputs. [Reconciliation conditions](../../internal/operator/binding-writer.md#run-continuous-reconciliation)

For isolated lab acceptance, render and install these exact manifests on the selected local cluster with a real PostgreSQL service, verified digest images, initialized test volumes and synthetic signed records. Preserve the release values and image revision as evidence. Verify signed release consumption, a useful operator condition when named read permission is removed, explicitly denied unauthorized writes, and the same collector receipt after restarting the process and replaying the same event. Keep permission changes and synthetic submissions confined to that cluster.

The offline render check uses Helm and the Python development requirements. Run `python3 -B tests/qualification/central/check-render.py` from the repository root.

## Upgrade, rotate and recover

1. Verify the healthy authoritative PostgreSQL primary, current epoch and channel floors, state volumes, and remaining storage. Stop affected writers before changing schemas or trust. Preserve the chart revision, image pins and configuration references, and take consistent recoverable backups with the database and storage administrators.
2. Read the migration and compatibility notes for the new revision. Apply only required forward migrations through the administrator, then upgrade and verify publisher compatibility before republishing catalog content. Change image pins and immutable Secret names in the reviewed values and run the same Helm upgrade command. Preserve both operator claims and the collector's storage format, claim, destination ID, and limits. Initialize a separate destination when switching collector formats.
3. Check services, signed-channel and replay behavior after rollout. For an image rollback, explicitly install the previous reviewed image pins with the **current** compatible Secret references and volume claims. Verify schema and durable state compatibility first. Preserve current recovery and channel floors, active revocations, and acknowledged receipts. Suspend the relevant service if a rollback would require stale trust or older durable data.

For emergency authority revocation, use the independent recovery credential to raise the ledger recovery floor and update the enrolled fence. Pause projection until the current fence and ledger are consistent. The two operations have separate boundaries. The ledger remains authoritative and live even when the projector's local trust files are pinned. A revocation racing an in-flight Kubernetes write can leave an inert projection. Resolve uncertain attempts against the authoritative ledger and current Binding before issuing a new decision.

For suspected signing-key compromise, stop the projector and remove catalog readers using the old pin from traffic. Stop publisher jobs, revoke their database publication access, and terminate their sessions. Preserve channel sequence history. Distribute new immutable Secret versions and restart the affected Pods, including the operator, before resuming consumption. Use a greater signed sequence if resuming a channel with a new key. Follow the [channel rotation procedure](../../cmd/vetomesh-catalog/README.md#signed-release-channels).

For leaked producer certificates or revoked collector enrollment, remove the collector from traffic or stop it, provision a new identity or enrollment Secret, and restart on its existing event claim. Replay ambiguous deliveries with the same stream identity, sequence and body. For storage failure or suspected rollback, suspend service and recover the authoritative acknowledged state before resuming. Keep the authority unavailable after a PostgreSQL failover until the old primary is fenced and the new primary contains all acknowledged authority WAL.
