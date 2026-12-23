#!/bin/bash
# tests/vm/verified-boot.sh: what an upgrade between two images should
# find, for each pair of images CI can meet.
set -euo pipefail
repo=$(cd "$(dirname "$0")/../.." && pwd)
# shellcheck source=../vm/verified-boot.sh
. "$repo/tests/vm/verified-boot.sh"
fail() { echo "FAIL: $*" >&2; exit 1; }
is() { [ "$2" = "$3" ] || fail "$1: $2, not $3"; }

is "0.13 to an image that requires fs-verity, before" "$(vb_before "" required)" ready
is "0.13 to an image that requires fs-verity, after" "$(vb_after required ext4)" verified
is "a rebuild from its own release's media, or a later patch, before" "$(vb_before required required)" verified
is "0.12 to a 0.13 backport, before" "$(vb_before "" "")" any
is "0.12 to a 0.13 backport, after, on XFS" "$(vb_after "" xfs)" rebuild
is "0.13 to a 0.13 backport, after" "$(vb_after "" ext4)" ready
# XFS can't run an image that requires fs-verity.
! vb_matches "$(vb_after required xfs)" "ok: verified: x" || fail "XFS taken as verified"

ready="ok: ready: ext4, with fs-verity on all 9 objects"
verified="ok: verified: each file of the image is checked as it's read (ext4, fs-verity on all 9 objects)"
xfs="degraded: this node's disk can't support verified boot (the root filesystem is xfs); rebuild it from 0.13.0 or later media: URL"
checking="ok: checking: sparewall-verity-ready.service is still running"
vb_matches ready "$ready" || fail "ready"
vb_matches verified "$verified" || fail "verified"
vb_matches rebuild "$xfs" || fail "rebuild"
vb_matches any "" || fail "a release with no check"
for w in ready verified rebuild; do
    for c in "$checking" ""; do ! vb_matches "$w" "$c" || fail "$w matches '$c'"; done
done
! vb_matches ready "$verified" || fail "ready matches verified"
! vb_matches verified "$ready" || fail "verified matches ready"
echo "verified-boot expectations: ok"
