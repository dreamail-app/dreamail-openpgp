"""Exercise the promotion helper with a fake gh; never contact GitHub."""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).with_name("merge_when_green.sh")
SHA = "a" * 40
FAKE_GH = r'''
import json, os, re, sys
from pathlib import Path
root = Path(os.environ["FAKE_GH_ROOT"])
config = json.loads((root / "config.json").read_text())
args = sys.argv[1:]
with (root / "calls.jsonl").open("a") as f:
    f.write(json.dumps(args) + "\n")
if args[:2] == ["workflow", "run"]:
    (root / "dispatched").touch()
elif args[:2] == ["run", "list"]:
    query = args[args.index("--jq") + 1] if "--jq" in args else ""
    match = re.search(r'\.headSha == "([a-f0-9]+)"', query)
    runs = config["after" if (root / "dispatched").exists() else "before"]
    for run in runs:
        if match is None or run["headSha"] == match[1]:
            print(run["databaseId"])
elif args[:2] == ["run", "watch"]:
    sys.exit(0 if config["conclusion"] == "success" else 1)
elif args[:2] == ["pr", "ready"]:
    pass
elif args[:2] == ["pr", "merge"]:
    expected = args[args.index("--match-head-commit") + 1] if "--match-head-commit" in args else None
    if expected is not None and expected != config["head"]:
        sys.exit(1)
    (root / "merged").touch()
else:
    raise AssertionError(args)
'''


class MergeWhenGreenTests(unittest.TestCase):
    def test_only_a_new_successful_run_on_the_unchanged_head_can_merge(self):
        old = {"databaseId": 100, "headSha": SHA}
        new = {"databaseId": 101, "headSha": SHA}
        cases = [
            ("new_success", [old, new], "success", SHA, True),
            ("old_success_only", [old], "success", SHA, False),
            ("other_commit", [old, {**new, "headSha": "b" * 40}], "success", SHA, False),
            ("failure", [old, new], "failure", SHA, False),
            ("cancelled", [old, new], "cancelled", SHA, False),
            ("no_run", [], "success", SHA, False),
            ("head_changed", [old, new], "success", "b" * 40, False),
        ]
        for name, after, conclusion, head, succeeds in cases:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                (root / "config.json").write_text(json.dumps({
                    "before": [old], "after": after, "conclusion": conclusion, "head": head,
                }))
                for command, text in [("gh", f"#!{sys.executable}\n" + FAKE_GH), ("sleep", "#!/bin/sh\nexit 0\n")]:
                    path = root / command
                    path.write_text(text)
                    path.chmod(0o755)
                result = subprocess.run(
                    ["/bin/bash", str(SCRIPT), "deps/test", SHA, "123"],
                    env={"PATH": str(root) + os.pathsep + os.defpath, "FAKE_GH_ROOT": str(root)},
                    text=True, capture_output=True, timeout=15,
                )
                self.assertEqual(result.returncode == 0, succeeds, result.stderr)
                self.assertEqual((root / "merged").exists(), succeeds)
                calls = [json.loads(line) for line in (root / "calls.jsonl").read_text().splitlines()]
                watches = [call for call in calls if call[:2] == ["run", "watch"]]
                if watches:
                    self.assertEqual(watches, [["run", "watch", "101", "--exit-status", "--interval", "30"]])
                merges = [call for call in calls if call[:2] == ["pr", "merge"]]
                if succeeds or name == "head_changed":
                    self.assertEqual(merges, [["pr", "merge", "123", "--squash", "--delete-branch", "--match-head-commit", SHA]])
                else:
                    self.assertEqual(merges, [])
                if conclusion != "success":
                    self.assertIn(["pr", "ready", "123", "--undo"], calls)


if __name__ == "__main__":
    unittest.main()
