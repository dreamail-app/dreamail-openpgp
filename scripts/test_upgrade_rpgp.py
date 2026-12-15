"""Tests for the supply-chain checks of upgrade_rpgp.py: the gate that
decides whether an rPGP upgrade may merge by itself.

Run: python3 -m unittest discover -s scripts -p 'test_*.py' -v
"""
import datetime
import importlib.util
import unittest
import tempfile
import sys
import subprocess
import tomllib
from contextlib import ExitStack
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("upgrade_rpgp", HERE / "upgrade_rpgp.py")
upgrade = importlib.util.module_from_spec(spec)
spec.loader.exec_module(upgrade)


def days_ago(days: float) -> str:
    when = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=days)
    return when.isoformat().replace("+00:00", "Z")


def lock(*packages: tuple[str, str]) -> str:
    return "version = 4\n" + "".join(
        f'\n[[package]]\nname = "{name}"\nversion = "{version}"\n' for name, version in packages)


class AdvisoryConfigurationTests(unittest.TestCase):
    def test_avx512_exception_requires_dalek_4_1_3_and_pinned_stable(self):
        crate = HERE.parent / "rust"
        policy = tomllib.loads((crate / "deny.toml").read_text())
        if not any(item["id"] == "RUSTSEC-2026-0620" for item in policy["advisories"]["ignore"]):
            return
        packages = tomllib.loads((crate / "Cargo.lock").read_text())["package"]
        versions = {p["version"] for p in packages if p["name"] == "curve25519-dalek"}
        self.assertEqual(versions, {"4.1.3"}, "Re-evaluate the AVX-512 advisory exception")
        toolchain = tomllib.loads((crate / "rust-toolchain.toml").read_text())["toolchain"]["channel"]
        self.assertRegex(toolchain, r"^\d+\.\d+\.\d+$", "AVX-512 exception requires pinned stable Rust")


class SupplyChainTests(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch.object(upgrade.time, "sleep")
        patcher.start()
        self.addCleanup(patcher.stop)

    def check(self, old, new, ages):
        def crates_io(path):
            name, version = path.strip("/").split("/")
            return {"version": {"created_at": days_ago(ages[(name, version)])}}
        with mock.patch.object(upgrade, "crates_io", side_effect=crates_io):
            return upgrade.young_or_new_crates(old, new)

    def test_settled_change_passes(self):
        old = lock(("pgp", "0.21.1"), ("aes", "0.8.4"))
        new = lock(("pgp", "0.22.0"), ("aes", "0.8.4"))
        self.assertEqual(self.check(old, new, {("pgp", "0.22.0"): 10}), [])

    def test_young_changed_crate_is_flagged(self):
        old = lock(("pgp", "0.21.1"), ("aes", "0.8.4"))
        new = lock(("pgp", "0.22.0"), ("aes", "0.8.5"))
        problems = self.check(old, new, {("pgp", "0.22.0"): 10, ("aes", "0.8.5"): 2})
        self.assertEqual(problems, [f"`aes` 0.8.5 is younger than {upgrade.COOLDOWN_DAYS} days"])

    def test_new_crate_name_is_flagged_and_its_age_checked(self):
        old = lock(("pgp", "0.21.1"))
        new = lock(("pgp", "0.22.0"), ("evil", "1.0.0"))
        self.assertEqual(self.check(old, new, {("pgp", "0.22.0"): 10, ("evil", "1.0.0"): 10}),
                         ["`evil` is a new crate"])
        self.assertEqual(self.check(old, new, {("pgp", "0.22.0"): 10, ("evil", "1.0.0"): 1}),
                         ["`evil` is a new crate",
                          f"`evil` 1.0.0 is younger than {upgrade.COOLDOWN_DAYS} days"])

    def test_a_second_version_of_a_known_crate_is_checked(self):
        old = lock(("pgp", "0.21.1"), ("rand", "0.8.6"))
        new = lock(("pgp", "0.21.1"), ("rand", "0.8.6"), ("rand", "0.9.0"))
        self.assertEqual(len(self.check(old, new, {("rand", "0.9.0"): 1})), 1)

    def test_newest_settled_version(self):
        versions = [
            {"num": "0.23.0", "yanked": False, "created_at": days_ago(1)},
            {"num": "0.22.1", "yanked": True, "created_at": days_ago(20)},
            {"num": "0.22.0", "yanked": False, "created_at": days_ago(10)},
            {"num": "0.23.0-rc.1", "yanked": False, "created_at": days_ago(30)},
            {"num": "0.21.1", "yanked": False, "created_at": days_ago(40)},
        ]
        with mock.patch.object(upgrade, "crates_io", return_value={"versions": versions}):
            self.assertEqual(upgrade.newest_settled_version(), "0.22.0")


class CheckModeTests(unittest.TestCase):
    def test_pin_ahead_of_every_settled_release_is_up_to_date(self):
        manifest = 'pgp = { version = "=0.22.0", default-features = false }\n'
        with mock.patch.object(upgrade, "newest_settled_version", return_value="0.21.1"), \
                mock.patch.object(upgrade.Path, "read_text", return_value=manifest), \
                mock.patch("sys.stdout") as stdout:
            self.assertEqual(upgrade.main(["--check"]), 0)
        self.assertNotIn("0.21.1\n", "".join(c.args[0] for c in stdout.write.call_args_list))


class NoChecksTests(unittest.TestCase):
    def test_privileged_mode_gates_the_actual_lockfile_without_running_crate_code(self):
        old = lock(("pgp", "0.21.1"))
        new = lock(("pgp", "0.22.0")) + 'checksum = "expected"\n'
        for problems in [[], ["young crate"], ["new crate"]]:
            with self.subTest(problems=problems), tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
                root = Path(directory)
                crate = root / "rust"
                crate.mkdir()
                (crate / "deny.toml").write_text("")
                manifest = crate / "Cargo.toml"
                manifest.write_text('pgp = { version = "=0.21.1", default-features = false }\n')
                lockfile = crate / "Cargo.lock"
                lockfile.write_text(old)
                toolchain = crate / "rust-toolchain.toml"
                toolchain.write_text('[toolchain]\nchannel = "1.88.0"\n')
                readme = root / "README.md"
                readme.write_text("test")
                for name, value in {"ROOT": root, "CRATE": crate, "CARGO_TOML": manifest,
                                    "CARGO_LOCK": lockfile, "TOOLCHAIN": toolchain, "README": readme}.items():
                    stack.enter_context(mock.patch.object(upgrade, name, value))
                stack.enter_context(mock.patch.object(upgrade.subprocess, "run", side_effect=AssertionError("unexpected real subprocess")))
                stack.enter_context(mock.patch.object(upgrade.urllib.request, "urlopen", side_effect=AssertionError("unexpected network access")))
                stack.enter_context(mock.patch.object(upgrade.shutil, "which", return_value="fake-tool"))
                stack.enter_context(mock.patch.object(upgrade, "crates_io", return_value={"version": {
                    "yanked": False, "created_at": days_ago(10), "checksum": "expected", "license": "MIT",
                }}))
                stack.enter_context(mock.patch.object(upgrade, "git_tag", return_value=("tag", "commit")))
                stack.enter_context(mock.patch.object(upgrade, "crate_vcs_commit", return_value="commit"))
                stack.enter_context(mock.patch.object(upgrade, "update_readme"))
                gate = stack.enter_context(mock.patch.object(upgrade, "young_or_new_crates", return_value=problems))
                check = stack.enter_context(mock.patch.object(upgrade, "check", side_effect=AssertionError("crate check in privileged mode")))
                commands = []

                def out(command, cwd=root):
                    commands.append(command)
                    if command == ["git", "status", "--porcelain"]:
                        return ""
                    if command == ["git", "branch", "--show-current"]:
                        return "deps/test"
                    if command == ["cargo", "update", "-p", "pgp", "--precise", "0.22.0"]:
                        lockfile.write_text(new)
                        return ""
                    if command == ["cargo", "fetch", "--locked"]:
                        return ""
                    if command == [sys.executable, str(root / "scripts" / "third_party_licenses.py")]:
                        return "1 crates"
                    raise AssertionError(command)

                stack.enter_context(mock.patch.object(upgrade, "out", side_effect=out))
                def run(command, *args, **kwargs):
                    commands.append(command)
                    self.assertEqual(command, ["cargo", "deny", "--version"])
                    return subprocess.CompletedProcess(command, 0, stdout=upgrade.DENY_VERSION)
                stack.enter_context(mock.patch.object(upgrade, "run", side_effect=run))
                stack.enter_context(mock.patch("sys.stdout"))
                stack.enter_context(mock.patch("sys.stderr"))
                self.assertEqual(upgrade.main(["0.22.0", "--no-checks"]), 1 if problems else 0)
                gate.assert_called_once_with(old, new)
                check.assert_not_called()
                self.assertNotIn("build", [part for command in commands for part in command])
                report = (root / "build" / "rpgp-upgrade-0.22.0.md").read_text()
                self.assertIn("--no-checks", report)


if __name__ == "__main__":
    unittest.main()
