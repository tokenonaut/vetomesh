"""Check the optional approval units without installing or starting them."""

from collections import defaultdict
from pathlib import Path
import unittest

from stage import PROFILES


HERE = Path(__file__).resolve().parent
STATE = "/var/lib/vetomesh/node-binding-approval"
SOCKET_DIR = "/run/vetomesh/binding-approval"


def directives(name):
    result = defaultdict(list)
    for line in (HERE / name).read_text().splitlines():
        if line and not line.startswith(("#", "[")):
            key, value = line.split("=", 1)
            result[key].append(value)
    return result


class ApprovalUnits(unittest.TestCase):
    def test_only_manual_vm37_units_are_staged(self):
        names = {"approval.service", "approval-supply@.service"}
        self.assertLessEqual(names, set(PROFILES["vm37"][1]))
        self.assertTrue(names.isdisjoint(PROFILES["vm34-marker"][1]))
        for unit in HERE.glob("*.service"):
            if unit.name.removeprefix("vetomesh-observe-") not in names:
                self.assertNotIn("vetomesh-observe-approval", unit.read_text())
        self.assertNotIn("vetomesh-observe-approval", (HERE / "vetomesh-observe.target").read_text())
        for name in names:
            unit = directives("vetomesh-observe-" + name)
            for entry in ("PartOf", "WantedBy", "RequiredBy", "Wants", "Requires", "After"):
                self.assertFalse(unit[entry], entry)

    def test_approval_account_private_inputs_and_writes(self):
        specs = {
            "approval.service": ("exec", "binding-approval-serve", [SOCKET_DIR, STATE]),
            "approval-supply@.service": ("oneshot", "binding-approval-supply sha256:%i", [STATE]),
        }
        for name, (kind, command, writes) in specs.items():
            unit = directives("vetomesh-observe-" + name)
            self.assertEqual(unit["Type"], [kind])
            self.assertEqual(unit["ExecStart"], ["/usr/bin/vetomesh node-runtime " + command])
            self.assertEqual(unit["User"], ["vm-approval"])
            self.assertEqual(unit["Group"], ["vm-approval"])
            self.assertEqual(unit["CapabilityBoundingSet"], [""])
            self.assertEqual(unit["NoNewPrivileges"], ["yes"])
            self.assertEqual(unit["RestrictAddressFamilies"], ["AF_UNIX"])
            self.assertEqual(unit["BindReadOnlyPaths"], ["/etc/vetomesh-roles/approval:/etc/vetomesh"])
            self.assertEqual(unit["BindPaths"], writes)
            self.assertEqual(unit["ReadWritePaths"], ["+" + path for path in writes])
            self.assertFalse(unit["LoadCredential"])
            self.assertFalse(unit["EnvironmentFile"])
        self.assertFalse(directives("vetomesh-observe-approval-supply@.service")["Restart"])

    def test_persistent_state_and_existing_socket_ownership(self):
        entries = (HERE / "tmpfiles.conf").read_text().splitlines()
        self.assertIn(f"d {STATE} 0700 vm-approval vm-approval -", entries)
        self.assertIn(f"d {SOCKET_DIR} 2750 vm-approval vm-supervisor -", entries)
        self.assertIn("d /etc/vetomesh-roles/approval 0750 root vm-approval -", entries)


if __name__ == "__main__":
    unittest.main()
