# Projected marker capture

This Linux qualification helper records one independently enrolled benign exec for the projected Tetragon marker profile. The capture owner runs on the same worker as the node source and export. The source must have a distinct nonroot UID. Provision root-controlled export and report paths. Give the source group read access to the export and search access to its directory. Set the report directory to root and the source group, mode 0750. The helper publishes a root-owned 0640 report.

Build the scoped CRI witness from the repository root.

```bash
go build -mod=readonly -o /trusted/staging/cri-sample ./tests/qualification/marker-capture
```

Provide a root-owned 0600 JSON kubeconfig with one cluster, one context and a short-lived bearer token. Grant GET on the enrolled Node and Pod and exec on that Pod. Independently pin the HTTPS origin and SHA-256 of the decoded CA bundle. Install the three executable inputs under root-controlled paths.

Initialize the node source with the enrolled nonce before capture. Run the helper as the independent capture owner.

```bash
python3 capture.py --source-config "$SOURCE_CONFIG" --kubeconfig "$CAPTURE_KUBECONFIG" \
  --context "$KUBE_CONTEXT" --api-origin "$API_ORIGIN" --api-ca-sha256 "$CA_SHA256" \
  --kubectl "$KUBECTL" --setpriv "$SETPRIV" --cri-sample "$CRI_SAMPLE" \
  --source-uid "$SOURCE_UID" --source-gid "$SOURCE_GID" --cri-gid "$CRI_GID"
```

The helper samples Kubernetes and scoped CRI before and after the exec. It checks the original labeled line and publishes one report with its file identity, byte range and digest. Keep the report and export available through WAL admission. Collect the receiver receipt separately. If directory sync fails after publication, inspect the existing report before starting a fresh enrollment.

Run the local synthetic checks from this directory with `python3 -B -m unittest -v`. The distinct-UID permission test requires Linux root.
