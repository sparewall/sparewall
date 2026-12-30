#!/usr/bin/env bash
# Run an image workflow run's macOS job again if GitHub had no runner for it.
#
#   retry-macos.sh RUN ATTEMPT     (GH_TOKEN with actions: write, checks: read)
#
# GitHub gives up on a job when it finds no macOS runner in 15 minutes, and
# marks it cancelled without having run a step. Only that is tried again:
# a job that got a runner and failed, or that someone cancelled, is left
# for someone to look at. Jobs that need it (the release assets, on a tag)
# run again with it.
set -euo pipefail

run=$1 attempt=$2
repo=${GITHUB_REPOSITORY:-sparewall/sparewall}
max=4                        # attempts, the first included
wait=${RETRY_WAIT:-1200}     # seconds before the first retry; then twice, three times that

say() { echo "$*"; [ -z "${GITHUB_STEP_SUMMARY:-}" ] || echo "$*" >> "$GITHUB_STEP_SUMMARY"; }

job=$(gh api "repos/$repo/actions/runs/$run/attempts/$attempt/jobs?per_page=100" \
    --jq '.jobs[] | select(.name == "macOS CLI" and .conclusion == "cancelled" and (.steps | length) == 0) | .id')
[ -n "$job" ] || { say "The macOS job wasn't cancelled before it began: nothing to retry."; exit 0; }

why=$(gh api "repos/$repo/check-runs/$job/annotations" --jq '.[].message')
[[ $why == *"not acquired by Runner"* ]] \
    || { say "The macOS job was cancelled, but not for want of a runner: not retried."; exit 0; }

[ "$attempt" -lt "$max" ] \
    || { say "::warning::No macOS runner in $attempt attempts. Run the job again by hand later."; exit 0; }

sleep $((wait * attempt))

# Meanwhile, someone may have run it again, the branch or tag moved on, or
# a newer run begun on the same commit (a rebuild). A run queued now would
# cancel a newer one that waits, and must not follow one that has ended.
read -r now sha ref < <(gh api "repos/$repo/actions/runs/$run" --jq '"\(.run_attempt) \(.head_sha) \(.head_branch)"')
[ "$now" = "$attempt" ] || { say "Someone ran it again already."; exit 0; }
[ "$(gh api "repos/$repo/commits/$ref" --jq .sha)" = "$sha" ] \
    || { say "$ref has moved on from ${sha:0:12}: not retried."; exit 0; }

newest=$(gh api "repos/$repo/actions/workflows/image.yml/runs?branch=$ref&per_page=20" \
    --jq '[.workflow_runs[] | select(.event != "pull_request") | .id] | max')
[ "$newest" = "$run" ] || { say "$ref has a newer run: not retried."; exit 0; }

gh api -X POST "repos/$repo/actions/jobs/$job/rerun" > /dev/null
say "No macOS runner in attempt $attempt: running the job again."
