#!/usr/bin/env bash
# .github/retry-macos.sh, with a stand-in for gh: only a macOS job that
# never got a runner is run again, and not without end.
set -euo pipefail
cd "$(dirname "$0")/../.."
dir=$(mktemp -d); trap 'rm -rf "$dir"' EXIT

# Answers from files, through the --jq filter the script gives.
cat > "$dir/gh" <<'G'
#!/usr/bin/env bash
if [ "$2" = -X ]; then echo "$4" >> "$FAKE/posted"; exit; fi
case $2 in
    */attempts/*) f=jobs ;; */annotations) f=notes ;; */commits/*) f=commit ;; */workflows/*) f=runs ;; *) f=run ;;
esac
jq -r "$4" "$FAKE/$f.json"
G
chmod +x "$dir/gh"

NO_RUNNER='The job was not acquired by Runner of type hosted even after multiple attempts'
# try NAME WANT(yes|no) ATTEMPT CONCLUSION STEPS ANNOTATION ATTEMPT_NOW HEAD_NOW [NEWER_RUN_EVENT]
try() {
    rm -f "$dir/posted"
    jq -n --arg c "$4" --argjson s "$5" '{jobs: [
        {id: 6, name: "pair faults", conclusion: "cancelled", steps: []},
        {id: 7, name: "macOS CLI", conclusion: $c, steps: $s}]}' > "$dir/jobs.json"
    jq -n --arg m "$6" '[{message: $m}]' > "$dir/notes.json"
    jq -n --argjson a "$7" '{run_attempt: $a, head_sha: "abc", head_branch: "main"}' > "$dir/run.json"
    jq -n --arg s "$8" '{sha: $s}' > "$dir/commit.json"
    jq -n --arg e "${9:-}" '{workflow_runs: ([{id: 1, event: "push"}]
        + if $e == "" then [] else [{id: 2, event: $e}] end)}' > "$dir/runs.json"
    FAKE=$dir PATH="$dir:$PATH" RETRY_WAIT=0 GITHUB_REPOSITORY=o/r GITHUB_STEP_SUMMARY='' \
        .github/retry-macos.sh 1 "$3" > "$dir/out"
    got=no; [ ! -s "$dir/posted" ] || got=yes
    [ "$got" = "$2" ] || { echo "FAIL: $1: retried: $got, wanted $2"; cat "$dir/out"; exit 1; }
    [ "$got" = no ] || grep -qx 'repos/o/r/actions/jobs/7/rerun' "$dir/posted" \
        || { echo "FAIL: $1: ran the wrong job"; cat "$dir/posted"; exit 1; }
    echo "ok: $1"
}
try "no runner" yes 1 cancelled '[]' "$NO_RUNNER" 1 abc
try "no runner, third attempt" yes 3 cancelled '[]' "$NO_RUNNER" 3 abc
try "no runner, last attempt" no 4 cancelled '[]' "$NO_RUNNER" 4 abc
try "it failed" no 1 failure '[{}]' "Process completed with exit code 1." 1 abc
try "it passed" no 1 success '[{}]' "" 1 abc
try "someone cancelled it" no 1 cancelled '[]' "The run was canceled by @someone." 1 abc
try "run again by hand meanwhile" no 1 cancelled '[]' "$NO_RUNNER" 2 abc
try "the branch moved on" no 1 cancelled '[]' "$NO_RUNNER" 1 def
try "a newer rebuild of the same commit" no 1 cancelled '[]' "$NO_RUNNER" 1 abc workflow_dispatch
try "a newer pull request from a branch of that name" yes 1 cancelled '[]' "$NO_RUNNER" 1 abc pull_request
