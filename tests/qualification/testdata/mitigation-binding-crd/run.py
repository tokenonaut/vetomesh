"""Exercise the binding CRD on a fresh loopback Kubernetes API and etcd."""

import argparse
import json
import time
from copy import deepcopy
from pathlib import Path
from runpy import run_path
from urllib.error import HTTPError

import yaml


TESTDATA = Path(__file__).resolve().parents[1]
LAB = run_path(str(TESTDATA / "mitigation-deployment-crd/run.py"))
ROOT, GROUP, VERSION, NS = (LAB[key] for key in ("ROOT", "GROUP", "VERSION", "NAMESPACE"))
resource, rejected = LAB["resource"], LAB["assert_rejected"]
COLLECTION = f"/apis/{VERSION}/namespaces/{NS}/mitigationbindings"
DIGEST = "sha256:" + "a" * 64
UINT64_MAX = "18446744073709551615"
DEPLOYMENT_UID = "a0f751b0-b8f8-4c44-82b0-6c719644a17b"
POD_UID = "7dca92b1-f821-485c-a967-72cd4813233f"
NODE = {"cluster_uid": "11111111-1111-4111-8111-111111111111", "node_uid": "22222222-2222-4222-8222-222222222222",
        "boot_id": "048b2ffa-5fe6-43d2-8a63-d8824e65b511"}


def binding(name):
    data = resource("MitigationBinding", VERSION, name, spec={
        "deploymentUID": DEPLOYMENT_UID, "node": deepcopy(NODE), "intentDigest": DIGEST,
        "targetSnapshotDigest": DIGEST, "scenarioDigest": DIGEST, "variantID": "observe-test", "adapterDigest": DIGEST,
        "authorization": {"policy_id": "test-authority", "decision_id": "36f83cac-9ef8-4ae1-b17d-9f2ae6723a33",
                          "decision_digest": DIGEST, "expires_at": "2026-12-06T00:02:00.123456789Z"},
        "adaptationScope": "NODE_RUNTIME", "notAfter": "2026-12-06T00:01:00Z",
        "fencingEpoch": UINT64_MAX, "recoveryEpoch": "0", "planDigest": DIGEST, "expectedGeneration": "0",
        "requiredEffect": "OBSERVE", "restartAllowed": False,
        "budgets": {"max_programs": 0, "max_links": 0, "max_maps": 0, "max_map_bytes": "0", "max_pinned_bytes": "0",
                    "max_events_per_second": "9007199254740991", "max_event_bytes": 4096, "max_queue_bytes": "4096",
                    "max_plugin_memory_bytes": "0", "max_plugin_cpu_milli": 0, "max_decision_latency_micros": "0",
                    "on_exceeded": "REJECT_OR_STOP_NEW_ACTIVATIONS_WITH_STATUS"},
        "dependencyBindingUIDs": None,
    })
    data["metadata"].update(annotations={f"{GROUP}/pod-uid": POD_UID, f"{GROUP}/deployment-generation": "3"},
                            ownerReferences=[dict(apiVersion=VERSION, kind="MitigationDeployment", name="test-intent",
                                                  uid=DEPLOYMENT_UID, controller=True)])
    return data


def operation(uid):
    observation_time = "2026-12-06T00:00:00.001Z"
    violation = {"code": "COVERAGE_MISMATCH", "field_path": "operation.targets", "reason": "Synthetic gap",
                 "affected_target_ids": ["test-target"]}
    return {"transaction_id": "11111111-1111-4111-9111-111111111111", "binding_id": uid, "node": deepcopy(NODE),
            "state": "DEGRADED", "desired_generation": UINT64_MAX, "observed_generation": "0",
            "fencing_epoch": UINT64_MAX, "recovery_epoch": "0", "plan_digest": None, "observed_at": observation_time,
            "owned_handles": ["test-handle"], "coverage_state": "MISMATCH", "effective_effect": None,
            "coverage_gaps": [violation], "lease_state": "EXPIRED",
            "lease_deadline": {"node": deepcopy(NODE), "clock": "NODE_LOCAL_MONOTONIC", "deadline_ns": UINT64_MAX,
                               "issued_at": observation_time, "duration_ms": 60000},
            "irreversible_effects": ["Synthetic message"],
            "errors": [{"code": "COVERAGE_MISMATCH", "message": "Synthetic observation", "retryable": False,
                        "violations": [deepcopy(violation)], "current_generation": None}]}


def wait_for_status_policy(call, path, body):
    bad_status = deepcopy(body)
    bad_status["status"]["operation"]["errors"][0]["violations"][0]["field_path"] = "é" * 1025
    for _ in range(100):
        try:
            call(path + "/status?dryRun=All", "PUT", bad_status)
        except HTTPError as err:
            detail = json.load(err)
            assert err.code == 422 and "nested violation text" in detail["message"], detail
            break
        time.sleep(0.1)
    else:
        raise AssertionError("the status admission policy did not reject oversized nested diagnostic text")


def exercise(call):
    request = binding("observe")
    request["status"] = {"observedGeneration": 5}
    saved = call(COLLECTION, "POST", request)
    assert saved["spec"] == request["spec"], saved
    assert "status" not in saved, saved
    for field in ("annotations", "ownerReferences"):
        assert saved["metadata"][field] == request["metadata"][field], saved
    path = f"{COLLECTION}/{saved['metadata']['name']}"

    negative = [
        ("deploymentUID", "", "spec.deploymentUID"),
        ("node.node_uid", "node-name", "spec.node.node_uid"),
        ("node.boot_id", "0" * 8 + "-0000-0000-0000-000000000000", "zero UUID"),
        ("node.cluster_uid", "11111111-1111-4111-8111-11111111111A", "spec.node.cluster_uid"),
        ("intentDigest", "a:latest", "spec.intentDigest"),
        ("scenarioDigest", "sha256:" + "A" * 64, "spec.scenarioDigest"),
        ("targetSnapshotDigest", "wrong", "spec.targetSnapshotDigest"),
        ("adapterDigest", "wrong", "spec.adapterDigest"),
        ("variantID", "not_a_valid_id_", "spec.variantID"),
        ("authorization", {}, "spec.authorization.decision_digest"),
        ("authorization.policy_id", "not a typed ID", "spec.authorization.policy_id"),
        ("authorization.expires_at", "2026-12-06T00:02:00+00:00", "spec.authorization.expires_at"),
        ("authorization.expires_at", "2026-02-31T00:02:00Z", "spec.authorization.expires_at"),
        ("notAfter", "2026-12-06T00:03:00Z", "must not exceed"),
        ("fencingEpoch", UINT64_MAX + "0", "spec.fencingEpoch"),
        ("recoveryEpoch", "18446744073709551616", "unsigned 64-bit"),
        ("expectedGeneration", 1, "spec.expectedGeneration"),
        ("expectedGeneration", "01", "spec.expectedGeneration"),
        ("planDigest", "wrong", "spec.planDigest"),
        ("requiredEffect", "KILL", "spec.requiredEffect"),
        ("adaptationScope", "HOST", "spec.adaptationScope"),
        ("budgets.max_map_bytes", "9007199254740992", "budget limit"),
        ("budgets.max_event_bytes", 0, "spec.budgets.max_event_bytes"),
        ("budgets.on_exceeded", "IGNORE", "spec.budgets.on_exceeded"),
    ]
    for field, value, message in negative:
        body = binding("invalid")
        location = body["spec"]
        keys = field.split(".")
        for key in keys[:-1]:
            location = location[key]
        location[keys[-1]] = value
        rejected(call, "POST", COLLECTION, 422, body, expected=message)

    bad_field = binding("unknown")
    bad_field["spec"]["authorization"]["decisionId"] = bad_field["spec"]["authorization"]["decision_id"]
    rejected(call, "POST", COLLECTION, 400, bad_field, expected="unknown field")
    ambiguous = json.dumps(binding("duplicate")).replace('"recoveryEpoch": "0"', '"recoveryEpoch": "1", "recoveryEpoch": "0"')
    rejected(call, "POST", COLLECTION, 400, ambiguous.encode(), expected="duplicate field")

    for field, value in (("deploymentUID", NODE["node_uid"]), ("node", {**NODE, "boot_id": NODE["node_uid"]})):
        update = deepcopy(saved)
        update["spec"][field] = value
        rejected(call, "PUT", path, 422, update, expected="immutable")

    posted = deepcopy(saved)
    posted["spec"]["intentDigest"] = "sha256:" + "b" * 64
    posted["status"] = {"observedGeneration": 1, "backendBuildDigest": DIGEST, "operation": operation(saved["metadata"]["uid"]),
                        "snapshotExpiresAt": "2026-12-06T00:03:00Z", "incompatibilityReasons": ["Test reason"],
                        "conditions": [{"type": "Ready", "status": "False", "lastTransitionTime": "2026-12-06T00:00:00Z",
                                        "reason": "CoverageMismatch", "message": "Synthetic result"}],
                        "receiptReferences": [{"bundle_digest": DIGEST, "artifact_id": "observe-receipt", "digest": DIGEST,
                                               "media_type": "application/example", "size_bytes": UINT64_MAX}]}
    wait_for_status_policy(call, path, posted)
    bad_status = deepcopy(posted)
    bad_status["status"]["operation"]["errors"][0]["violations"][0]["reason"] = "é" * 1025
    rejected(call, "PUT", path + "/status", 422, bad_status, expected="nested violation text")
    valid_violation = posted["status"]["operation"]["errors"][0]["violations"][0]
    valid_violation["field_path"] = "p" * 2048
    valid_violation["reason"] = "é" * 1024
    bad_status = deepcopy(posted)
    bad_status["status"]["receiptReferences"][0]["media_type"] = "é" * 1025
    rejected(call, "PUT", path + "/status", 422, bad_status, expected="2048 UTF-8 bytes")
    bad_status = deepcopy(posted)
    bad_status["status"]["operation"]["state"] = "UNSPECIFIED"
    rejected(call, "PUT", path + "/status", 422, bad_status, expected="status.operation.state")
    observed = call(path + "/status", "PUT", posted)
    assert observed["spec"] == saved["spec"] and observed["status"] == posted["status"], observed
    assert observed["metadata"]["generation"] == saved["metadata"]["generation"], observed

    main_update = deepcopy(observed)
    main_update["spec"]["intentDigest"] = posted["spec"]["intentDigest"]
    main_update["status"]["operation"]["state"] = "ACTIVE"
    updated = call(path, "PUT", main_update)
    assert updated["spec"] == main_update["spec"] and updated["status"] == observed["status"], updated
    assert updated["metadata"]["generation"] == saved["metadata"]["generation"] + 1, updated
    [binding_item] = call(COLLECTION)["items"]
    assert binding_item["metadata"]["uid"] == updated["metadata"]["uid"], binding_item
    assert binding_item["spec"]["node"] == binding_item["status"]["operation"]["node"] == NODE, binding_item
    assert binding_item["status"]["operation"]["binding_id"] == saved["metadata"]["uid"], binding_item
    retrieved = call(path)
    assert retrieved == binding_item, retrieved
    assert call(COLLECTION.replace(f"/{NS}/", "/other/"))["items"] == []
    print(f"PASS binding identity, observation metadata, status isolation, ABI round trips, {len(negative) + 8} rejected writes")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("assets", type=Path, help="directory containing kube-apiserver and etcd")
    args = parser.parse_args()
    with LAB["api_environment"](args.assets) as (call, install, _):
        install(ROOT / "config/crd/mitigationbindings.yaml", COLLECTION)
        policy = ROOT / "config/crd/mitigationbinding-status-policy.yaml"
        policy_path = "/apis/admissionregistration.k8s.io/v1"
        admission_policy, policy_binding = yaml.safe_load_all(policy.read_text(encoding="utf-8"))
        call(policy_path + "/validatingadmissionpolicies", "POST", admission_policy)
        call(policy_path + "/validatingadmissionpolicybindings", "POST", policy_binding)
        exercise(call)


if __name__ == "__main__":
    main()
