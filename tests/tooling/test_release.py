"""Check release inputs and archive contents without contacting GitHub."""

import hashlib
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest

from scripts.checklib import strict_yaml
from scripts.release import dependency_notices, package, write_archive
from scripts.tools.toolchain import ROOT, go_environment, verify_go


class ReleaseTests(unittest.TestCase):
    def test_console_is_packaged_with_embedded_assets(self):
        with tempfile.TemporaryDirectory(dir=ROOT / "build") as directory:
            output = Path(directory)
            package("v0.1.0", output)
            name = "vetomesh-v0.1.0-linux-amd64"
            with tarfile.open(output / f"{name}.tar.gz") as archive:
                for tool in ("vetomesh-console", "vetomesh-host-report"):
                    member = archive.getmember(f"{name}/{tool}")
                    self.assertTrue(member.isfile())
                    self.assertEqual(member.mode, 0o755)
                    self.assertEqual(archive.extractfile(member).read(4), b"\x7fELF")
                schema = archive.getmember(f"{name}/console-postgres.sql")
                self.assertEqual(schema.mode, 0o644)
                self.assertEqual(archive.extractfile(schema).read(),
                                 (ROOT / "internal/console/ledger/postgres.sql").read_bytes())

    def test_strict_version(self):
        for version in ("v0.1.0", "v12.0.10-rc.1", "v1.2.3-rc.20", "1.2.3", "v01.2.3",
                        "v1.2", "v1.2.3+", "v1.2.3-rc.0", "v1.2.3-rc.01", "v1.2.3\n",
                        "v1.2.3/../main", "v1.2.3;exit", "v١.2.3"):
            with self.subTest(version=version):
                result = subprocess.run(
                    [sys.executable, "-B", "scripts/release.py", "--check-version", version],
                    cwd=ROOT, capture_output=True, text=True, check=False,
                )
                valid = version in ("v0.1.0", "v12.0.10-rc.1", "v1.2.3-rc.20")
                self.assertEqual(result.returncode == 0, valid, result.stderr)

    def test_archive_has_stable_bytes_modes_and_checksum(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            binary = output / "binary"
            fixture = output / "example"
            binary.write_bytes(b"fixture executable")
            fixture.write_bytes(b"disabled")
            files = {"vetomesh": binary, "scenario.example.yaml": fixture}
            archive = output / "vetomesh-v0.1.0-linux-amd64.tar.gz"
            write_archive(output, "v0.1.0", files)
            first = archive.read_bytes()
            binary.chmod(0o700)
            fixture.touch()
            write_archive(output, "v0.1.0", dict(reversed(files.items())))
            self.assertEqual(archive.read_bytes(), first)
            checksum = hashlib.sha256(first).hexdigest()
            self.assertEqual((output / "SHA256SUMS").read_text(), f"{checksum}  {archive.name}\n")
            with tarfile.open(archive) as package:
                prefix = "vetomesh-v0.1.0-linux-amd64/"
                self.assertEqual(set(package.getnames()), {prefix + name for name in files})
                self.assertEqual(package.getmember(prefix + "vetomesh").mode, 0o755)
                self.assertEqual(package.getmember(prefix + "scenario.example.yaml").mode, 0o644)
                self.assertEqual(package.extractfile(prefix + "scenario.example.yaml").read(), b"disabled")

    def test_archive_includes_licenses_for_compiled_forks(self):
        env = go_environment()
        env["CGO_ENABLED"] = "0"
        notices = dependency_notices(verify_go(), env, ["./cmd/vetomesh-operator"])
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            write_archive(output, "v0.1.0", notices)
            with tarfile.open(output / "vetomesh-v0.1.0-linux-amd64.tar.gz") as package:
                for module, nested in (("apimachinery", "third_party"), ("utils", "internal/third_party")):
                    suffix = f"/{nested}/forked/golang/LICENSE"
                    matches = [name for name in package.getnames()
                               if f"/licenses/k8s.io/{module}@" in name and name.endswith(suffix)]
                    self.assertEqual(len(matches), 1, module)
                    source = Path(env["GOMODCACHE"]) / matches[0].split("/licenses/")[1]
                    self.assertEqual(package.extractfile(matches[0]).read(), source.read_bytes())
                package.getmember("vetomesh-v0.1.0-linux-amd64/licenses/go/src/vendor/golang.org/x/net/LICENSE")

    def test_publication_requires_matching_tag_fresh_release_and_intact_archive(self):
        workflow = strict_yaml((ROOT / ".github/workflows/release.yml").read_text())
        publish = workflow["jobs"]["publish"]["steps"][-1]["run"]
        # Exercise the actual shell step without any GitHub access or inherited credentials.
        stub = """
        gh() {
          case "$*" in
            "api --paginate "*) echo "$EXISTING" ;;
            "api repos/local/test/commits/refs/tags/$GITHUB_REF_NAME "*) echo "$TARGET" ;;
            "release create "*) echo "$@" ;;
            *) exit 2 ;;
          esac
        }
        """
        for state in ("new", "candidate", "duplicate", "moved", "corrupt"):
            with self.subTest(state=state), tempfile.TemporaryDirectory() as directory:
                tag = "v1.0.0-rc.2" if state == "candidate" else "v1.0.0"
                archive = Path(directory) / f"vetomesh-{tag}-linux-amd64.tar.gz"
                archive.write_bytes(b"fixture")
                digest = hashlib.sha256(b"fixture").hexdigest()
                (archive.parent / "SHA256SUMS").write_text(f"{digest}  {archive.name}\n")
                if state == "corrupt":
                    archive.write_bytes(b"changed")
                result = subprocess.run(
                    ["bash", "-c", stub + publish], cwd=directory, text=True, capture_output=True,
                    env={"GITHUB_REF_NAME": tag, "GITHUB_SHA": "tested", "GH_REPO": "local/test",
                         "EXISTING": tag if state == "duplicate" else "v0.1.0",
                         "TARGET": "other" if state == "moved" else "tested"},
                )
                if state in ("new", "candidate"):
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn(f"release create {tag} {archive.name} SHA256SUMS", result.stdout)
                    self.assertIn("--verify-tag", result.stdout)
                    self.assertEqual("--prerelease" in result.stdout, state == "candidate")
                else:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertNotIn("release create", result.stdout)


if __name__ == "__main__":
    unittest.main()
