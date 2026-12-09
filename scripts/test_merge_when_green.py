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
import json, os, re, subprocess, sys
from pathlib import Path
root = Path(os.environ["FAKE_GH_ROOT"])
config = json.loads((root / "config.json").read_text())
args = sys.argv[1:]
with (root / "calls.jsonl").open("a") as f:
    f.write(json.dumps(args) + "\n")
if args[0] == "api":
    url = args[1]
    assert url.startswith("repos/owner/repo/actions/workflows/ci.yml/runs?"), url
    assert "event=pull_request" in url, url
    sha = re.search(r"head_sha=([a-f0-9]+)", url)[1]
    polls = root / "polls"
    polls.write_text(str(int(polls.read_text()) + 1 if polls.exists() else 1))
    runs = [] if int(polls.read_text()) <= config.get("empty_polls", 0) else config["runs"]
    # The script's own jq filter, on what the API would return.
    body = json.dumps({"workflow_runs": [run for run in runs if run["head_sha"] == sha]})
    out = subprocess.run(["jq", "-r", args[args.index("--jq") + 1]], input=body,
                         text=True, capture_output=True, check=True).stdout
    sys.stdout.write(out)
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
    def test_only_a_successful_run_on_the_unchanged_head_can_merge(self):
        own = {"head_repository": {"full_name": "owner/repo"}, "head_branch": "deps/test"}
        old = {**own, "id": 100, "head_sha": SHA}
        new = {**own, "id": 101, "head_sha": SHA}
        fork = {**new, "id": 102, "head_repository": {"full_name": "someone/repo"}}
        cases = [
            ("success", [new], "success", SHA, True, "101", 0),
            ("late_run", [new], "success", SHA, True, "101", 2),
            ("newest_of_two", [old, new], "success", SHA, True, "101", 0),
            ("fork_run_ignored", [new, fork], "success", SHA, True, "101", 0),
            ("fork_run_only", [fork], "success", SHA, False, None, 0),
            ("other_branch", [{**new, "head_branch": "other"}], "success", SHA, False, None, 0),
            ("other_commit", [{**new, "head_sha": "b" * 40}], "success", SHA, False, None, 0),
            ("failure", [new], "failure", SHA, False, "101", 0),
            ("cancelled", [new], "cancelled", SHA, False, "101", 0),
            ("no_run", [], "success", SHA, False, None, 0),
            ("head_changed", [new], "success", "b" * 40, False, "101", 0),
        ]
        for name, runs, conclusion, head, succeeds, watched, empty_polls in cases:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                (root / "config.json").write_text(json.dumps({
                    "runs": runs, "conclusion": conclusion, "head": head, "empty_polls": empty_polls,
                }))
                for command, text in [("gh", f"#!{sys.executable}\n" + FAKE_GH), ("sleep", "#!/bin/sh\nexit 0\n")]:
                    path = root / command
                    path.write_text(text)
                    path.chmod(0o755)
                result = subprocess.run(
                    ["/bin/bash", str(SCRIPT), "deps/test", SHA, "123"],
                    env={"PATH": str(root) + os.pathsep + os.defpath, "FAKE_GH_ROOT": str(root),
                         "GH_REPO": "owner/repo"},
                    text=True, capture_output=True, timeout=15,
                )
                self.assertEqual(result.returncode == 0, succeeds, result.stderr)
                self.assertEqual((root / "merged").exists(), succeeds)
                calls = [json.loads(line) for line in (root / "calls.jsonl").read_text().splitlines()]
                self.assertNotIn(["workflow", "run"], [call[:2] for call in calls])
                watches = [call for call in calls if call[:2] == ["run", "watch"]]
                expected = [] if watched is None else [["run", "watch", watched, "--exit-status", "--interval", "30"]]
                self.assertEqual(watches, expected)
                merges = [call for call in calls if call[:2] == ["pr", "merge"]]
                if succeeds or name == "head_changed":
                    self.assertEqual(merges, [["pr", "merge", "123", "--squash", "--delete-branch", "--match-head-commit", SHA]])
                else:
                    self.assertEqual(merges, [])
                if watched is not None and conclusion != "success":
                    self.assertIn(["pr", "ready", "123", "--undo"], calls)


if __name__ == "__main__":
    unittest.main()
