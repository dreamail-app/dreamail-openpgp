#!/usr/bin/env bash
# Waits for the CI run that the pull request event started on BRANCH at SHA,
# and squash-merges pull request PR (a number or URL, never looked up by
# branch name, which a fork can reuse) only if that run passed, and only at
# SHA (a push to the branch meanwhile makes the merge fail). If CI fails,
# the pull request goes back to draft and the script fails; a re-run marks
# it ready again before merging. Used by the Upgrade rPGP and Release
# workflows (README, "Upgrading rPGP").
#
# The workflows push BRANCH and open PR with the release bot's GitHub App
# token, so the pull_request event starts CI like any other pull request.
# SHA is a commit made by the calling job; a fork can push it to a branch
# with the same name, so only this repository's runs count.
# Needs gh with GH_TOKEN (contents: write, pull-requests: write) and GH_REPO.
#
# Usage: scripts/merge_when_green.sh BRANCH SHA PR
set -euo pipefail

usage="usage: scripts/merge_when_green.sh BRANCH SHA PR"
branch=${1:?$usage}
sha=${2:?$usage}
pr=${3:?$usage}

# The newest pull_request run on SHA from this repository: a newer one
# cancels an older one (concurrency group in ci.yml).
run=""
for _ in $(seq 1 60); do
  run=$(gh api "repos/$GH_REPO/actions/workflows/ci.yml/runs?event=pull_request&head_sha=$sha&per_page=100" \
    --jq "[.workflow_runs[] | select(.head_repository.full_name == \"$GH_REPO\" and .head_branch == \"$branch\") | .id] | max // empty")
  if [ -n "$run" ]; then
    break
  fi
  sleep 5
done
if [ -z "$run" ]; then
  echo "No CI run found on $branch at $sha: not merging." >&2
  exit 1
fi

echo "Waiting for CI run $run on $branch ($sha)."
if ! gh run watch "$run" --exit-status --interval 30 > /dev/null; then
  echo "CI failed on $branch (run $run): not merging; the pull request is a draft again." >&2
  gh pr ready "$pr" --undo || true
  exit 1
fi

gh pr ready "$pr" || true
gh pr merge "$pr" --squash --delete-branch --match-head-commit "$sha"
echo "Merged $branch at $sha."
