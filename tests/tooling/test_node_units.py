"""Check installation authority tiers without starting a service or reading host enrollment."""

from collections import defaultdict
import importlib.util
from pathlib import Path
import tempfile
import unittest


PACKAGE = Path(__file__).resolve().parents[2] / "config/node-observe"
SPEC = importlib.util.spec_from_file_location("node_unit_stager", PACKAGE / "stage.py")
stager = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(stager)


def settings(filename):
    values = defaultdict(list)
    for line in (PACKAGE / filename).read_text().splitlines():
        if line and not line.startswith(("#", "[")):
            name, value = line.split("=", 1)
            values[name].append(value)
    return values


def paths(unit, directive):
    return {path for line in unit[directive] for path in line.split()}


class NodeUnitBoundaries(unittest.TestCase):
    def unit(self, name):
        filename = f"vetomesh-observe-{name}.service"
        self.assertTrue((PACKAGE / filename).is_file(), f"missing unit {filename}")
        return settings(filename)

    def test_target_runs_only_enrolled_roles(self):
        target = settings("vetomesh-observe.target")
        roles = {"broker", "supervisor", "binding-producer", "capability-producer"}
        names = {f"vetomesh-observe-{role}.service" for role in roles}
        self.assertEqual(paths(target, "Requires"), names)
        self.assertEqual(paths(target, "After"), names)
        self.assertEqual(target["ConditionHost"], ["vm37-node"])
        users = {"broker": "root", "supervisor": "vm-supervisor",
                 "binding-producer": "vm-bind-probe", "capability-producer": "vm-cap-probe"}
        commands = {"broker": "serve", "supervisor": "binding-supervise",
                    "binding-producer": "binding-source-serve", "capability-producer": "capability-source-serve"}
        for role in roles:
            unit = self.unit(role)
            self.assertEqual(unit["User"], [users[role]])
            self.assertEqual(unit["ExecStart"], ["/usr/bin/vetomesh node-runtime " + commands[role]])
            self.assertEqual(unit["PartOf"], ["vetomesh-observe.target"])
            self.assertEqual(unit["ConditionHost"], ["vm37-node"])
        self.assertEqual(self.unit("marker-source")["ConditionHost"], ["vm34-node"])
        self.assertEqual(self.unit("marker-source")["ExecStart"],
                         ["/usr/bin/vetomesh-node-source run --config /etc/vetomesh/node-source.json"])

    def test_role_filesystem_views_and_capabilities(self):
        contracts = {
            "broker": ("broker", {"/run/vetomesh", "/var/lib/vetomesh/node-observe"}),
            "broker-init": ("broker", {"/var/lib/vetomesh/node-observe"}),
            "supervisor": ("supervisor", {"/var/lib/vetomesh/node-binding-supervisor"}),
            "binding-producer": ("binding", {"/run/vetomesh/binding-producer"}),
            "capability-producer": ("capability", {"/run/vetomesh/capability-producer"}),
            "marker-source": ("marker-source", {"/var/lib/vetomesh/marker-cursor", "/var/lib/vetomesh/marker-spool"}),
            "marker-init": ("marker-source", {"/var/lib/vetomesh/marker-cursor", "/var/lib/vetomesh/marker-spool"}),
        }
        for role, (view, writes) in contracts.items():
            unit = self.unit(role)
            self.assertEqual(unit["RootDirectory"], ["/opt/vetomesh/observe-root"])
            self.assertEqual(unit["ProtectSystem"], ["strict"])
            self.assertEqual(unit["NoNewPrivileges"], ["yes"])
            self.assertEqual(unit["CapabilityBoundingSet"], ["CAP_CHOWN CAP_DAC_OVERRIDE" if role == "broker" else ""])
            self.assertEqual(paths(unit, "BindPaths"), writes)
            self.assertEqual(paths(unit, "ReadWritePaths"), {"+" + p for p in writes})
            inputs = paths(unit, "BindReadOnlyPaths")
            configs = {p for p in inputs if p.endswith(":/etc/vetomesh")}
            if role == "broker-init":
                self.assertEqual(inputs, {"/etc/vetomesh-roles/broker/node-runtime.json:/etc/vetomesh/node-runtime.json"})
            else:
                self.assertEqual(configs, {f"/etc/vetomesh-roles/{view}:/etc/vetomesh"})
            if role in {"binding-producer", "capability-producer", "marker-init", "marker-source"}:
                proxy = view if role.endswith("producer") else "marker"
                self.assertIn(f"/run/vetomesh-cri-read/{proxy}:/run/k3s/containerd", inputs)
                self.assertFalse(any(p.startswith("/run/k3s") or p.startswith("/run/containerd") for p in inputs))
                self.assertNotIn("/run/vetomesh", inputs)
                self.assertNotIn("/run/tetragon", inputs)
            self.assertEqual("-/run/vetomesh/sensor-identity" in inputs,
                             role == "capability-producer")
            if role == "capability-producer":
                self.assertEqual(unit["ProtectProc"], ["invisible"])
            if role.endswith("init"):
                self.assertEqual(unit["Type"], ["oneshot"])
                self.assertFalse(unit["WantedBy"])
                self.assertFalse(unit["Restart"])

    def test_broker_units_pin_private_run_mount(self):
        for role in ("broker", "broker-init", "worker-broker", "worker-broker-init"):
            with self.subTest(role=role):
                self.assertEqual(self.unit(role)["TemporaryFileSystem"],
                                 ["/run:ro,nosuid,nodev,noexec,mode=0755"])

    def test_worker_stages_only_manually_started_enrolled_roles(self):
        self.assertEqual(stager.PROFILES.get("enrolled-worker"), ("vetomesh", (
            "worker-broker-init.service", "worker-broker.service",
            "worker-binding-producer.service", "worker-capability-producer.service", "worker-sensor-proof.service",
            "worker-offline-recovery.service", "worker-supervisor.service",
        )))
        self.assertNotIn("worker-", (PACKAGE / "vetomesh-observe.target").read_text())
        self.assertNotIn("worker-supervisor.service", stager.PROFILES["vm37"][1])
        self.assertNotIn("approval.service", stager.PROFILES["enrolled-worker"][1])
        self.assertNotIn("approval-supply@.service", stager.PROFILES["enrolled-worker"][1])
        for role, command in (("worker-broker-init", "init"), ("worker-broker", "serve")):
            unit = self.unit(role)
            self.assertEqual(unit["Type"], ["oneshot" if command == "init" else "exec"])
            self.assertEqual(unit["ExecStart"], ["/usr/bin/vetomesh node-runtime " + command])
            self.assertEqual(unit["RootDirectory"], ["/opt/vetomesh/observe-root"])
            self.assertEqual(unit["User"], ["root"])
            self.assertEqual(unit["ProtectSystem"], ["strict"])
            self.assertEqual(unit["NoNewPrivileges"], ["yes"])
            for entry in ("WantedBy", "RequiredBy", "PartOf", "Wants", "Requires"):
                self.assertFalse(unit[entry], entry)

    def test_worker_supervisor_has_only_role_inputs_and_private_state(self):
        unit = self.unit("worker-supervisor")
        self.assertEqual(unit["ExecStart"], ["/usr/bin/vetomesh node-runtime binding-supervise"])
        self.assertEqual(unit["RootDirectory"], ["/opt/vetomesh/observe-root"])
        self.assertEqual(unit["Type"], ["exec"])
        self.assertEqual(unit["User"], ["vm-supervisor"])
        self.assertEqual(unit["Group"], ["vm-supervisor"])
        self.assertEqual(unit["CapabilityBoundingSet"], [""])
        self.assertFalse(unit["AmbientCapabilities"])
        self.assertEqual(unit["NoNewPrivileges"], ["yes"])
        self.assertEqual(unit["ProtectSystem"], ["strict"])
        self.assertEqual(unit["ProtectProc"], ["invisible"])
        self.assertEqual(unit["UMask"], ["0077"])
        self.assertEqual(unit["RestrictAddressFamilies"], ["AF_UNIX AF_INET AF_INET6"])
        self.assertEqual(unit["TemporaryFileSystem"], ["/run:ro,nosuid,nodev,noexec,mode=0755"])
        self.assertEqual(unit["Restart"], ["on-failure"])
        self.assertEqual(paths(unit, "After"), {
            "vetomesh-observe-worker-broker.service", "vetomesh-observe-worker-binding-producer.service",
            "vetomesh-observe-worker-capability-producer.service",
        })
        for key in ("WantedBy", "RequiredBy", "PartOf", "Wants", "Requires", "BindsTo", "ConditionHost"):
            self.assertFalse(unit[key], key)
        state = "/var/lib/vetomesh/node-binding-supervisor"
        self.assertEqual(paths(unit, "BindPaths"), {state})
        self.assertEqual(paths(unit, "ReadWritePaths"), {"+" + state})
        self.assertEqual(paths(unit, "BindReadOnlyPaths"), {
            "-/etc/resolv.conf", "/etc/vetomesh-roles/worker-supervisor:/etc/vetomesh", "/run/vetomesh",
        })
        declared = (PACKAGE / "worker-tmpfiles.conf").read_text().splitlines()
        self.assertIn(f"d {state} 0700 vm-supervisor vm-supervisor -", declared)
        self.assertIn("d /etc/vetomesh-roles/worker-supervisor 0750 root vm-supervisor -", declared)
        self.assertIn("d /run/vetomesh/binding-approval 2750 vm-approval vm-supervisor -", declared)

    def test_worker_offline_recovery_is_a_manual_private_oneshot(self):
        unit = self.unit("worker-offline-recovery")
        self.assertEqual(unit["Type"], ["oneshot"])
        self.assertEqual(unit["ExecStart"], ["/usr/bin/vetomesh node-runtime offline-recovery-service"])
        self.assertEqual(unit["RootDirectory"], ["/opt/vetomesh/observe-root"])
        self.assertEqual(unit["User"], ["root"])
        self.assertEqual(unit["Group"], ["root"])
        self.assertEqual(unit["StandardInput"], ["null"])
        self.assertEqual(unit["StandardOutput"], ["journal"])
        self.assertEqual(unit["StandardError"], ["journal"])
        self.assertEqual(unit["TimeoutStartSec"], ["40s"])
        self.assertEqual(unit["CapabilityBoundingSet"], ["CAP_DAC_OVERRIDE"])
        self.assertEqual(unit["NoNewPrivileges"], ["yes"])
        self.assertEqual(unit["ProtectSystem"], ["strict"])
        self.assertEqual(unit["TemporaryFileSystem"], ["/run:ro,nosuid,nodev,noexec,mode=0755"])
        self.assertEqual(unit["RestrictAddressFamilies"], ["AF_UNIX AF_INET AF_INET6"])
        for key in ("WantedBy", "RequiredBy", "PartOf", "Wants", "Requires", "BindsTo", "Conflicts", "Restart",
                    "ExecStartPre", "ExecStartPost", "ExecStop", "RemainAfterExit"):
            self.assertFalse(unit[key], key)
        journal = "/var/lib/vetomesh/node-observe"
        self.assertEqual(paths(unit, "BindPaths"), {journal})
        self.assertEqual(paths(unit, "ReadWritePaths"), {"+" + journal})
        self.assertEqual(paths(unit, "BindReadOnlyPaths"), {
            "-/etc/resolv.conf", "/etc/vetomesh-roles/worker-broker:/etc/vetomesh",
            "-/etc/vetomesh-roles/worker-recovery/worker-api.token:/run/vetomesh/worker-api.token",
            "/run/vetomesh-recovery", "-/run/tetragon", "-/run/vetomesh-sensor-proof",
        })
        self.assertEqual(paths(unit, "InaccessiblePaths"), {"-+/etc/vetomesh/node-plan.json"})
        declared = (PACKAGE / "worker-tmpfiles.conf").read_text().splitlines()
        self.assertIn("d /run/vetomesh-recovery 0700 root root -", declared)
        self.assertIn("d /etc/vetomesh-roles/worker-recovery 0700 root root -", declared)
        self.assertFalse(any("/run/vetomesh-recovery/" in line for line in declared))

    def test_worker_broker_only_sees_enrolled_inputs_and_private_state(self):
        broker = self.unit("worker-broker")
        initializer = self.unit("worker-broker-init")
        journal = "/var/lib/vetomesh/node-observe"
        token = "/run/vetomesh/worker-api.token"
        self.assertEqual(paths(initializer, "BindReadOnlyPaths"), {
            "/etc/vetomesh-roles/worker-broker/node-runtime.json:/etc/vetomesh/node-runtime.json",
        })
        self.assertEqual(paths(initializer, "BindPaths"), {journal})
        self.assertEqual(paths(initializer, "ReadWritePaths"), {"+" + journal})
        self.assertEqual(initializer["CapabilityBoundingSet"], [""])
        self.assertEqual(initializer["RestrictAddressFamilies"], ["AF_UNIX"])
        self.assertFalse(initializer["Restart"])
        self.assertEqual(paths(broker, "BindReadOnlyPaths"), {
            "-/etc/resolv.conf", "/etc/vetomesh-roles/worker-broker:/etc/vetomesh",
            "/etc/vetomesh-roles/worker-adapter/worker-api.token:" + token,
            "/var/lib/vetomesh/observe-layout", "/run/tetragon", "-/run/vetomesh-sensor-proof",
        })
        self.assertEqual(paths(broker, "BindPaths"), {"/run/vetomesh", journal})
        self.assertEqual(paths(broker, "ReadWritePaths"), {"+/run/vetomesh", "+" + journal})
        self.assertEqual(paths(broker, "InaccessiblePaths"), {
            "-+/run/vetomesh/binding-approval", "-+/run/vetomesh/binding-producer",
            "-+/run/vetomesh/capability-producer",
        })
        self.assertEqual(broker["CapabilityBoundingSet"], ["CAP_CHOWN CAP_DAC_OVERRIDE"])
        self.assertEqual(broker["RestrictAddressFamilies"], ["AF_UNIX AF_INET AF_INET6"])
        self.assertEqual(broker["MountAPIVFS"], ["yes"])
        tmpfiles = (PACKAGE / "worker-tmpfiles.conf").read_text().splitlines()
        self.assertIn(f"f {token} 0600 root root -", tmpfiles)
        self.assertIn(f"d {journal} 0700 root root -", tmpfiles)
        self.assertIn("d /etc/vetomesh-roles/worker-adapter 0700 root root -", tmpfiles)

    def test_worker_sensor_proof_has_only_its_dependency_caps_and_mounts(self):
        unit = self.unit("worker-sensor-proof")
        self.assertEqual(unit["ExecStart"], ["/usr/bin/vetomesh node-runtime sensor-proof-serve"])
        self.assertEqual(unit["RootDirectory"], ["/opt/vetomesh/observe-root"])
        self.assertEqual(unit["User"], ["vm-sensor-proof"])
        self.assertEqual(unit["Group"], ["vm-sensor-proof"])
        self.assertEqual(unit["CapabilityBoundingSet"], ["CAP_SYS_PTRACE"])
        self.assertEqual(unit["AmbientCapabilities"], ["CAP_SYS_PTRACE"])
        self.assertEqual(unit["NoNewPrivileges"], ["yes"])
        self.assertEqual(unit["PrivateNetwork"], ["yes"])
        self.assertEqual(unit["RestrictAddressFamilies"], ["AF_UNIX"])
        self.assertEqual(unit["ProcSubset"], ["pid"])
        self.assertEqual(unit["ProtectProc"], ["invisible"])
        self.assertTrue({"connect", "pidfd_getfd", "ptrace", "process_vm_readv", "process_vm_writev"} <= paths(unit, "SystemCallFilter"))
        self.assertEqual(unit["SystemCallErrorNumber"], ["EPERM"])
        self.assertEqual(unit["TemporaryFileSystem"], ["/run:ro,nosuid,nodev,noexec,mode=0755"])
        self.assertEqual(paths(unit, "BindReadOnlyPaths"), {
            "/etc/vetomesh-roles/worker-sensor-proof/sensor-proof.json:/etc/vetomesh/sensor-proof.json",
        })
        self.assertEqual(paths(unit, "BindPaths"), {"/run/vetomesh-sensor-proof"})
        self.assertEqual(paths(unit, "ReadWritePaths"), {"+/run/vetomesh-sensor-proof"})
        self.assertFalse(unit["WantedBy"])

    def test_worker_producers_have_only_their_role_config_and_proxy(self):
        tmpfiles = (PACKAGE / "worker-tmpfiles.conf").read_text().splitlines()
        accounts = (PACKAGE / "sysusers.conf").read_text().splitlines()
        self.assertIn("d /run/vetomesh/sensor-identity 0750 root vm-cap-probe -", tmpfiles)
        for role, account in (("binding", "vm-bind-probe"), ("capability", "vm-cap-probe")):
            with self.subTest(role=role):
                unit = self.unit(f"worker-{role}-producer")
                socket_dir = f"/run/vetomesh/{role}-producer"
                self.assertEqual(unit["ExecStart"], [f"/usr/bin/vetomesh node-runtime {role}-source-serve"])
                self.assertEqual(unit["RootDirectory"], ["/opt/vetomesh/observe-root"])
                self.assertEqual(unit["User"], [account])
                self.assertEqual(unit["Group"], [account])
                self.assertEqual(unit["CapabilityBoundingSet"], [""])
                self.assertEqual(unit["ProtectProc"], ["invisible"])
                self.assertEqual(unit["ProtectSystem"], ["strict"])
                self.assertEqual(unit["NoNewPrivileges"], ["yes"])
                self.assertEqual(unit["TemporaryFileSystem"], ["/run:ro,nosuid,nodev,noexec,mode=0755"])
                inputs = {"-/etc/resolv.conf", f"/etc/vetomesh-roles/worker-{role}:/etc/vetomesh",
                          f"/run/vetomesh-cri-read/{role}"}
                if role == "capability":
                    inputs.add("-/run/vetomesh/sensor-identity")
                self.assertEqual(paths(unit, "BindReadOnlyPaths"), inputs)
                self.assertEqual(paths(unit, "BindPaths"), {socket_dir})
                self.assertEqual(paths(unit, "ReadWritePaths"), {"+" + socket_dir})
                for entry in ("WantedBy", "RequiredBy", "PartOf", "Wants", "Requires"):
                    self.assertFalse(unit[entry], entry)
                self.assertIn(f"d {socket_dir} 2750 {account} vm-supervisor -", tmpfiles)
                self.assertIn(f"d /etc/vetomesh-roles/worker-{role} 0750 root {account} -", tmpfiles)
                self.assertTrue(any(line.startswith(f"u {account} - ") for line in accounts))

    def test_role_directory_ownership(self):
        entries = {}
        for file in ("tmpfiles.conf", "marker-tmpfiles.conf"):
            for line in (PACKAGE / file).read_text().splitlines():
                if line.startswith("d "):
                    _, path, mode, owner, group, _ = line.split()
                    entries[path] = (mode, owner, group)
        for role, account in (("binding-producer", "vm-bind-probe"), ("capability-producer", "vm-cap-probe"),
                              ("binding-approval", "vm-approval")):
            self.assertEqual(entries["/run/vetomesh/" + role], ("2750", account, "vm-supervisor"))
        self.assertEqual(entries["/var/lib/vetomesh/node-binding-supervisor"], ("0700", "vm-supervisor", "vm-supervisor"))
        self.assertEqual(entries["/var/lib/vetomesh/node-observe"], ("0700", "root", "root"))
        self.assertEqual(entries["/run/vetomesh/sensor-identity"], ("0750", "root", "vm-cap-probe"))
        for name in ("marker-cursor", "marker-spool"):
            self.assertEqual(entries["/var/lib/vetomesh/" + name], ("0700", "root", "root"))

    def test_failed_pin_leaves_no_package(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            source = path / "candidate"
            source.write_bytes(b"fixture")
            output = path / "staging"
            with self.assertRaisesRegex(ValueError, "digest differs"):
                stager.stage("vm37", source, "0" * 64, output)
            self.assertFalse(output.exists())
            output.mkdir()
            with self.assertRaisesRegex(ValueError, "new staging"):
                stager.stage("vm37", source, "0" * 64, output)
