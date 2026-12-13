"""Verify exact OBSERVE status authority using real ServiceAccount tokens."""

import json
import re
import sys
import time
from copy import deepcopy
from pathlib import Path
from runpy import run_path
from urllib.error import HTTPError
from urllib.request import Request

import yaml


FIXTURE = run_path(str(Path(__file__).with_name("run.py")))
LAB = FIXTURE["LAB"]
ROOT, NS, COL = (FIXTURE[k] for k in ("ROOT", "NS", "COLLECTION"))
NAME, SA = "example-binding", "observe-node-status"
STATUS = f"{COL}/{NAME}/status"
ACCOUNTS = f"/api/v1/namespaces/{NS}/serviceaccounts"
ADMISSION = "/apis/admissionregistration.k8s.io/v1"
PB = f"/apis/rbac.authorization.k8s.io/v1/namespaces/{NS}"
TEMPLATE = ROOT / "config/rbac/vetomesh-observe-binding-status.example.yaml"


def patch_request(*args, **kwargs):
    if kwargs.get("method") == "PATCH":
        kwargs["headers"]["Content-Type"] = "application/json-patch+json"
    return Request(*args, **kwargs)


def expect_denial(call, path, body, token, reason=None):
    try:
        call(path, "PATCH", body, token=token)
    except HTTPError as err:
        response = json.load(err)
        assert err.code == (403 if reason is None else 422) and (reason is None or reason in response["message"]), response
    else:
        raise AssertionError("request unexpectedly changed Kubernetes status")


def account(call):
    obj = call(ACCOUNTS, "POST", {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": SA}})
    uid = obj["metadata"]["uid"]
    token = call(f"{ACCOUNTS}/{SA}/token", "POST", {
        "apiVersion": "authentication.k8s.io/v1", "kind": "TokenRequest", "spec": {"expirationSeconds": 600}
    })["status"]["token"]
    review = call("/apis/authentication.k8s.io/v1/tokenreviews", "POST", {
        "apiVersion": "authentication.k8s.io/v1", "kind": "TokenReview", "spec": {"token": token}
    })["status"]
    assert review["authenticated"] and review["user"]["uid"] == uid
    assert review["user"]["username"] == f"system:serviceaccount:{NS}:{SA}"
    return uid, token


def grant(uid, binding):
    replacements = {
        "example-namespace": NS,
        "11111111-1111-4111-8111-111111111111": uid,
        "22222222-2222-4222-8222-222222222222": binding["metadata"]["uid"],
        "33333333-3333-4333-8333-333333333333": binding["spec"]["node"]["cluster_uid"],
        "44444444-4444-4444-8444-444444444444": binding["spec"]["node"]["node_uid"],
        "55555555-5555-4555-8555-555555555555": binding["spec"]["node"]["boot_id"],
    }
    return tuple(yaml.safe_load_all(re.sub("|".join(replacements), lambda m: replacements[m[0]], TEMPLATE.read_text())))


def payload(binding):
    status = deepcopy(binding.get("status", {}))
    operation = FIXTURE["operation"](binding["metadata"]["uid"])
    for field in ("owned_handles", "effective_effect", "coverage_gaps", "irreversible_effects", "errors"):
        operation.pop(field)
    operation.update(transaction_id="66666666-6666-4666-8666-666666666666", desired_generation="3",
                     observed_generation="1", state="UNKNOWN", coverage_state="UNKNOWN", lease_state="VALID",
                     plan_digest="sha256:" + "b" * 64)
    status["operation"] = operation
    status["snapshotExpiresAt"] = "2026-12-06T00:00:04Z"
    status.setdefault("conditions", []).append({
        "type": "ObservationReadback", "status": "True", "observedGeneration": 1,
        "lastTransitionTime": "2026-12-06T00:00:00Z", "reason": "OwnedObservationPresent",
        "message": "The broker inspected the enrolled OBSERVE handle.",
    })
    return [{"op": "add", "path": "/status", "value": status}]


def apply_when_ready(call, body, token):
    bad = deepcopy(body)
    bad[0]["value"]["operation"]["effective_effect"] = "OBSERVE"
    detail = {}
    for _ in range(30):
        try:
            call(STATUS + "?dryRun=All", "PATCH", bad, token=token)
        except HTTPError as err:
            detail = json.load(err)
            if "scoped inert OBSERVE readback" in detail["message"]:
                break
        time.sleep(0.1)
    else:
        raise AssertionError(f"OBSERVE status policy did not enforce the inert shape: {detail}")
    try:
        return call(STATUS, "PATCH", body, token=token)
    except HTTPError as err:
        detail = json.load(err)
        if err.code not in (403, 422):
            raise AssertionError(f"authorized status PATCH failed: {detail}") from err
        err.msg = detail["message"]
        raise


def main(assets):
    environment = LAB["api_environment"]
    environment.__wrapped__.__globals__["Request"] = patch_request
    with environment(assets) as (call, install, _):
        install(ROOT / "config/crd/mitigationbindings.yaml", COL)
        binding = call(COL, "POST", FIXTURE["binding"](NAME))
        sibling = call(COL, "POST", FIXTURE["binding"]("sibling"))
        origin = deepcopy(binding)
        origin["status"] = {"observedGeneration": 91, "incompatibilityReasons": ["OtherOwner"], "conditions": [{
            "type": "OtherCondition", "status": "Unknown", "observedGeneration": 0, "reason": "OtherOwner",
            "message": "An unrelated status owner", "lastTransitionTime": "2026-12-06T00:00:00.123456789Z",
        }]}
        binding = call(STATUS, "PUT", origin)
        uid, token = account(call)
        policy, enable, role, role_binding = grant(uid, binding)
        control = call(f"{ADMISSION}/validatingadmissionpolicies", "POST", policy)
        call(f"{ADMISSION}/validatingadmissionpolicybindings", "POST", enable)
        call(f"{PB}/roles", "POST", role)
        call(f"{PB}/rolebindings", "POST", role_binding)
        projected = payload(binding)
        saved = apply_when_ready(call, projected, token)
        assert saved["spec"] == origin["spec"] and saved["status"] == projected[0]["value"]
        expect_denial(call, COL + "/" + NAME, projected, token)
        expect_denial(call, COL + "/" + sibling["metadata"]["name"] + "/status", projected, token)
        for field, value, reason in (
            ("effective_effect", "OBSERVE", "scoped inert OBSERVE"),
            ("state", "ACTIVE", "scoped inert OBSERVE"),
            ("coverage_state", "VERIFIED", "scoped inert OBSERVE"),
            ("binding_id", sibling["metadata"]["uid"], "scoped inert OBSERVE"),
            ("recovery_epoch", "1", "scoped inert OBSERVE"),
        ):
            change = deepcopy(projected)
            change[0]["value"]["operation"][field] = value
            expect_denial(call, STATUS, change, token, reason)
        change = deepcopy(projected)
        del change[0]["value"]["incompatibilityReasons"]
        expect_denial(call, STATUS, change, token, "preserve unrelated status")
        change = deepcopy(projected)
        change[0]["value"]["operation"]["node"]["boot_id"] = "77777777-7777-4777-8777-777777777777"
        expect_denial(call, STATUS, change, token, "scoped inert OBSERVE")
        change = deepcopy(projected)
        change[0]["value"]["snapshotExpiresAt"] = "2026-12-06T00:00:05Z"
        expect_denial(call, STATUS, change, token, "retain the original evidence cutoff")
        unavailable = deepcopy(projected)
        unavailable[0]["value"]["operation"]["lease_state"] = "UNKNOWN"
        unavailable[0]["value"]["conditions"][-1].update(
            status="Unknown", reason="EvidenceUnavailable", message="No current OBSERVE handle evidence is available.")
        stored = call(STATUS, "PATCH", unavailable, token=token)
        assert stored["status"] == unavailable[0]["value"]
        expect_denial(call, STATUS, projected, token, "retain the original evidence cutoff")

        concurrent = deepcopy(stored)
        concurrent["status"]["observedGeneration"] = 92
        current = call(STATUS, "PUT", concurrent)
        assert current["status"]["observedGeneration"] == 92
        stale = [{"op": "test", "path": "/metadata/resourceVersion", "value": stored["metadata"]["resourceVersion"]}]
        try:
            call(STATUS, "PATCH", stale + unavailable, token=token)
        except HTTPError as err:
            assert err.code == 422
        else:
            raise AssertionError("stale CAS overwrote concurrent status")
        assert call(COL + "/" + NAME)["status"]["observedGeneration"] == 92
        changed = deepcopy(current)
        changed["spec"]["recoveryEpoch"] = "1"
        latest = call(COL + "/" + NAME, "PUT", changed)
        assert latest["metadata"]["generation"] != binding["metadata"]["generation"]
        expect_denial(call, STATUS, unavailable, token, "Binding identity changed")

        call(COL + "/" + NAME, "DELETE")
        replacement = call(COL, "POST", FIXTURE["binding"](NAME))
        assert replacement["metadata"]["uid"] != binding["metadata"]["uid"]
        expect_denial(call, STATUS, payload(replacement), token, "Binding identity changed")

        renewed, *_ = grant(uid, replacement)
        policy_path = f"{ADMISSION}/validatingadmissionpolicies/{control['metadata']['name']}"
        renewed["metadata"]["resourceVersion"] = call(policy_path)["metadata"]["resourceVersion"]
        call(policy_path, "PUT", renewed)
        for _ in range(60):
            try:
                apply_when_ready(call, payload(replacement), token)
                break
            except HTTPError as err:
                assert err.code in (403, 422)
                time.sleep(0.1)
        else:
            raise AssertionError("administrator's exact new Binding enrollment could not publish")
        call(f"{ACCOUNTS}/{SA}", "DELETE")
        next_uid, next_token = account(call)
        assert next_uid != uid
        expect_denial(call, STATUS, payload(replacement), next_token, "service account or Binding identity changed")
        print("PASS real ServiceAccount token, UID and generation CEL, status-only admission, same-name Binding and ServiceAccount reuse")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
