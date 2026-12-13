"""Verify the synthetic central install configuration without cluster access."""

import subprocess
from copy import deepcopy
from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[3]
CHART = "config/central"
VALUES = f"{CHART}/example-values.yaml"


def render(*overrides: str, runtime: bool = False, values: str = VALUES) -> subprocess.CompletedProcess[str]:
    args = ["helm", "template", "central", CHART, "-n", "vetomesh-central", "-f", values]
    if runtime:
        args.extend(("-f", f"{CHART}/runtime.example-values.yaml"))
    for override in overrides:
        args.extend(("--set", override))
    return subprocess.run(args, cwd=ROOT, capture_output=True, text=True, check=False)


def resource(resources: list[dict], kind: str, name: str) -> dict:
    match, = [obj for obj in resources if obj["kind"] == kind and obj["metadata"]["name"] == name]
    return match


def check_runtime(base: list[dict]) -> None:
    rendered = render("operator.runtime.apiAudience=https://api.example", runtime=True)
    rendered.check_returncode()
    resources = list(yaml.safe_load_all(rendered.stdout))
    for kind, name in (
        ("Role", "central-operator.vetomesh-central-policy"),
        ("ClusterRole", "central-operator.vetomesh-central"),
    ):
        assert resource(resources, kind, name) == resource(base, kind, name)
    operator = resource(resources, "Deployment", "central-operator")
    pod = operator["spec"]["template"]["spec"]
    assert pod["serviceAccountName"] == "central-operator"
    container, = pod["containers"]
    assert set(container["args"]) >= {
        "--listen=:9443", "--runtime-enrollment=/runtime/enrollment.json",
        "--runtime-ca=/runtime/client-ca.crt", "--runtime-cert=/runtime/tls.crt",
        "--runtime-key=/runtime/tls.key", "--pod-list-token=/readers/pods/token",
        "--node-list-token=/readers/nodes/token",
    }
    mounts = {m["mountPath"]: m for m in container["volumeMounts"]}
    volumes = {v["name"]: v for v in pod["volumes"]}
    projection, ca = volumes["kube"]["projected"]["sources"]
    assert projection["serviceAccountToken"] == {
        "audience": "https://api.example", "expirationSeconds": 3600, "path": "token",
    }
    assert ca["configMap"]["name"] == "kube-root-ca.crt"
    assert "subPath" not in mounts["/kube"]
    for path in ("enrollment.json", "client-ca.crt", "tls.crt", "tls.key"):
        mount = mounts[f"/runtime/{path}"]
        assert mount["subPath"] == path and mount["readOnly"]
    for noun, kind, namespace in (("pod", "Role", "apps"), ("node", "ClusterRole", None)):
        account = f"central-{noun}-reader"
        role_name = f"{account}.vetomesh-central"
        service_account = resource(resources, "ServiceAccount", account)
        assert service_account["automountServiceAccountToken"] is False
        role = resource(resources, kind, role_name)
        assert role["metadata"].get("namespace") == namespace
        assert role["rules"] == [{"apiGroups": [""], "resources": [noun + "s"], "verbs": ["list", "watch"]}]
        binding = resource(resources, kind + "Binding", role_name)
        assert binding["subjects"] == [{"kind": "ServiceAccount", "name": account, "namespace": "vetomesh-central"}]
        mount = mounts[f"/readers/{noun}s"]
        assert mount["readOnly"] and "subPath" not in mount
        assert volumes[mount["name"]]["secret"]["secretName"] == f"operator-{noun}-reader-token"
    service = resource(resources, "Service", "central-runtime")
    assert service["spec"]["ports"] == [{"name": "runtime", "port": 9443, "targetPort": "runtime"}]
    assert service["spec"]["selector"] == operator["spec"]["selector"]["matchLabels"]

    for override, error in (
        ("operator.runtime.nodeTokenSecret=operator-pod-reader-token", "separate token Secrets"),
        ("operator.runtime.identitySecret=", "operator.runtime.identitySecret is required"),
    ):
        rejected = render(override, runtime=True)
        assert rejected.returncode != 0 and error in rejected.stderr, rejected.stderr


def check_collector(base: list[dict]) -> None:
    files = resource(base, "Deployment", "central-collector")["spec"]
    files_pod = files["template"]["spec"]
    files_args = files_pod["containers"][0]["args"]
    assert files_args == [
        "-dir=/events", "-id=collector-a", "-listen=:8443", "-cert=/identity/tls.crt",
        "-key=/identity/tls.key", "-client-ca=/identity/client-ca.crt", "-enrollments=/identity/enrollments.json",
    ]
    assert files["selector"]["matchLabels"] == {
        "app.kubernetes.io/instance": "central", "app.kubernetes.io/component": "collector",
    }

    compact_values = ("collector.storageFormat=compact", "collector.eventStoreClaim=retained-compact",
                      "collector.destinationID=collector-compact")
    rendered = render(*compact_values)
    rendered.check_returncode()
    compact = list(yaml.safe_load_all(rendered.stdout))
    spec = resource(compact, "Deployment", "central-collector")["spec"]
    pod = spec["template"]["spec"]
    compact_flags = {"-format=compact", "-compact-max-records=2000000", "-compact-max-bytes=4294967296"}
    assert set(pod["containers"][0]["args"]) == compact_flags | (set(files_args) - {"-id=collector-a"}) | {"-id=collector-compact"}
    enabled = render(*compact_values, "collector.compactReexport=true")
    enabled.check_returncode()
    readable = resource(list(yaml.safe_load_all(enabled.stdout)), "Deployment", "central-collector")["spec"]
    assert readable["selector"] == spec["selector"]
    assert set(readable["template"]["spec"]["containers"][0]["args"]) == set(pod["containers"][0]["args"]) | {"-compact-reexport"}
    for invalid in (render("collector.compactReexport=true"), render(*compact_values, "collector.compactReexport=arbitrary")):
        assert invalid.returncode != 0 and "collector.compactReexport" in invalid.stderr
    assert {"name": "events", "persistentVolumeClaim": {"claimName": "retained-compact"}} in pod["volumes"]
    selector = spec["selector"]["matchLabels"]
    assert selector != files["selector"]["matchLabels"]
    assert selector == spec["template"]["metadata"]["labels"]
    service = resource(compact, "Service", "central-collector")["spec"]
    assert service == resource(base, "Service", "central-collector")["spec"]
    assert service["selector"].items() <= selector.items()
    assert spec["strategy"]["type"] == "Recreate" and spec["replicas"] == 1
    assert all(obj["kind"] not in {"PersistentVolumeClaim", "Job"} for obj in compact)

    overridden = render(*compact_values, "collector.compactMaxRecords=250", "collector.compactMaxBytes=67108864")
    overridden.check_returncode()
    changed = resource(list(yaml.safe_load_all(overridden.stdout)), "Deployment", "central-collector")["spec"]
    assert {"-compact-max-records=250", "-compact-max-bytes=67108864"} <= set(changed["template"]["spec"]["containers"][0]["args"])
    assert changed["selector"] != spec["selector"]
    for override in ("collector.eventStoreClaim=retained-compact-next", "collector.destinationID=collector-compact-next"):
        rebound = render(*compact_values, override)
        rebound.check_returncode()
        assert resource(list(yaml.safe_load_all(rebound.stdout)), "Deployment", "central-collector")["spec"]["selector"] != spec["selector"]
    rotated = render(*compact_values, "collector.identitySecret=collector-tls-v2")
    rotated.check_returncode()
    assert resource(list(yaml.safe_load_all(rotated.stdout)), "Deployment", "central-collector")["spec"]["selector"] == spec["selector"]

    for override, error in (
        ("collector.storageFormat=unexpected", "collector.storageFormat must be files or compact"),
        ("collector.compactMaxRecords=0", "collector.compactMaxRecords must be an integer"),
        ("collector.compactMaxRecords=4194305", "collector.compactMaxRecords must be an integer"),
        ("collector.compactMaxBytes=1.5", "collector.compactMaxBytes must be an integer"),
        ("collector.compactMaxBytes=8192", "collector.compactMaxBytes must be an integer"),
        ("collector.compactMaxBytes=34359738369", "collector.compactMaxBytes must be an integer"),
    ):
        rejected = render(*compact_values, override)
        assert rejected.returncode != 0 and error in rejected.stderr, rejected.stderr

    example = render(values=f"{CHART}/collector-compact.example-values.yaml")
    example.check_returncode()
    example_resources = list(yaml.safe_load_all(example.stdout))
    assert {obj["kind"] for obj in example_resources} == {"Deployment", "Service"}
    example_pod = resource(example_resources, "Deployment", "central-collector")["spec"]["template"]["spec"]
    job = yaml.safe_load((ROOT / CHART / "bootstrap.compact.example.yaml").read_text(encoding="utf-8"))
    assert job["kind"] == "Job"
    job_pod = job["spec"]["template"]["spec"]
    job_container, = job_pod["containers"]
    example_container, = example_pod["containers"]
    assert set(job_container["args"]) == compact_flags | {"-init", "-dir=/events", "-id=collector-compact-a"}
    assert set(job_container["args"]) - {"-init"} <= set(example_container["args"])
    assert job_container["image"] == example_container["image"]
    example_events, = [v for v in example_pod["volumes"] if v["name"] == "events"]
    assert job_pod["volumes"] == [example_events]

    reader_secret = "collector-receipt-readers.v1"
    for baseline, profile_values in ((base, ()), (compact, compact_values)):
        omitted = render(*profile_values, "collector.receiptReadersSecret=null")
        omitted.check_returncode()
        assert list(yaml.safe_load_all(omitted.stdout)) == baseline

        enabled = render(*profile_values, f"collector.receiptReadersSecret={reader_secret}")
        enabled.check_returncode()
        expected = deepcopy(baseline)
        reader_pod = resource(expected, "Deployment", "central-collector")["spec"]["template"]["spec"]
        container, = reader_pod["containers"]
        container["args"].append("-receipt-readers=/receipt-readers/receipt-readers.json")
        container["volumeMounts"].append({
            "name": "receipt-readers", "mountPath": "/receipt-readers", "readOnly": True,
        })
        reader_pod["volumes"].append({
            "name": "receipt-readers",
            "secret": {
                "secretName": reader_secret, "defaultMode": 0o444,
                "items": [{"key": "receipt-readers.json", "path": "receipt-readers.json"}],
            },
        })
        assert list(yaml.safe_load_all(enabled.stdout)) == expected

    for override, error in (
        ("collector.receiptReadersSecret=true", "collector.receiptReadersSecret must be a string"),
        ("collector.receiptReadersSecret=collector-tls-v1", "must be distinct from collector.identitySecret"),
        ("collector.receiptReadersSecret=bad secret", "collector.receiptReadersSecret must be a Kubernetes Secret name"),
    ):
        rejected = render(override)
        assert rejected.returncode != 0 and error in rejected.stderr, rejected.stderr


def main() -> None:
    rendered = render()
    rendered.check_returncode()
    resources = list(yaml.safe_load_all(rendered.stdout))
    deployments = {
        obj["metadata"]["name"]: obj["spec"] for obj in resources if obj["kind"] == "Deployment"
    }
    assert set(deployments) == {"central-operator", "central-collector", "central-catalog"}
    for name, spec in deployments.items():
        pod = spec["template"]["spec"]
        assert spec["replicas"] == 1
        assert pod["automountServiceAccountToken"] is False
        assert pod["securityContext"]["runAsUser"] == 65532
        assert pod["securityContext"]["runAsGroup"] == 65532
        assert "fsGroup" not in pod["securityContext"]
        container, = pod["containers"]
        assert container["securityContext"]["readOnlyRootFilesystem"]
        assert container["securityContext"]["capabilities"]["drop"] == ["ALL"]
        assert "initContainers" not in pod
        if name != "central-catalog":
            assert spec["strategy"]["type"] == "Recreate"

    operator = deployments["central-operator"]["template"]["spec"]
    assert operator["containers"][0]["args"][0] == "reconcile-bindings"
    files = [m for m in operator["containers"][0]["volumeMounts"] if m["name"] == "trust"]
    assert len(files) == 6 and all(m["mountPath"] == "/trust/" + m["subPath"] for m in files)
    assert all(m["readOnly"] for m in files)
    assert {v["persistentVolumeClaim"]["claimName"] for v in operator["volumes"]
            if "persistentVolumeClaim" in v} == {"channel-state", "writer-state"}
    policy, = [obj for obj in resources
               if obj["kind"] == "Role" and obj["metadata"]["namespace"] == "policies"]
    assert policy["rules"] == [
        {"apiGroups": ["vetomesh.security.example"], "resources": ["mitigationdeployments"],
         "resourceNames": ["audit"], "verbs": ["get", "list", "watch"]},
        {"apiGroups": ["vetomesh.security.example"], "resources": ["mitigationbindings"],
         "verbs": ["list", "create"]},
        {"apiGroups": ["vetomesh.security.example"], "resources": ["mitigationbindings"],
         "resourceNames": ["vm-replace-with-derived-binding-name"], "verbs": ["get", "patch"]},
    ]
    assert all(obj["kind"] not in {"Secret", "PersistentVolumeClaim", "Job"} for obj in resources)
    assert [obj["metadata"]["name"] for obj in resources if obj["kind"] == "ServiceAccount"] == ["central-operator"]
    assert "--listen=:9443" not in operator["containers"][0]["args"]

    for override, error in (
        ("operator.image=vetomesh-operator:latest", "require a repository@sha256"),
        ("operator.writerStateClaim=channel-state", "operator volumes must use distinct claims"),
        ("collector.eventStoreClaim=writer-state", "collector and operator volumes must use distinct claims"),
        ("operator.recoveryNamespace=approvals", "approval and recovery namespaces must be distinct"),
    ):
        rejected = render(override)
        assert rejected.returncode != 0 and error in rejected.stderr, rejected.stderr
    check_runtime(resources)
    check_collector(resources)
    print("PASS: central rendering, scoped RBAC, credentials, volume separation, digest pins, collector storage, and receipt reader opt-in")


if __name__ == "__main__":
    main()
