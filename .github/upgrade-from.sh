#!/bin/bash
# The releases a candidate must upgrade from (tests/vm/upgrade-test.sh,
# docs/operations.md "Upgrades"), newest first where it matters: the first
# line is the newest release before it. Then the newest release of the
# minor series before the candidate's, and with OLDEST (the image's
# org.sparewall.upgrade-from label, #619) the two ends of what the image
# says it upgrades from: that release itself, and the first of the
# candidate's own major version. A 1.x is also upgraded to from the newest
# 0.14.x, whose nodes don't read the label and go straight to it. A
# release here is a published, non-prerelease vX.Y.Z tag, read one per
# line from stdin:
#
#   gh release list --exclude-drafts --exclude-pre-releases \
#       --json tagName --jq '.[].tagName' | .github/upgrade-from.sh VERSION [OLDEST]
#
# VERSION is the candidate's (.github/version.sh): only its X.Y.Z counts,
# so 0.3.2, 0.3.2-dev.4+g… and 0.4.0-rc1 each look below themselves.
# Other releases before OLDEST are left out: the candidate doesn't support
# an upgrade from them.
set -euo pipefail
v=${1:?usage: upgrade-from.sh VERSION [OLDEST] < release tags}
oldest=${2:-}
core=${v%%[-+]*}
[[ $core =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "not a version: $v" >&2; exit 1; }
series=${core%.*}
major=${core%%.*}
unlabelled=0.14
below() { [ "$1" != "$2" ] && [ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -1)" = "$1" ]; }
latest='' minor='' named='' first='' unread=''
while read -r tag; do
    r=${tag#v}
    [[ $r =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || continue
    below "$r" "$core" || continue
    if [ "$major" = 1 ] && [ "${r%.*}" = "$unlabelled" ] \
        && { [ -z "$unread" ] || below "$unread" "$r"; }; then unread=$r; fi
    if [ -n "$oldest" ]; then
        if below "$r" "$oldest"; then continue; fi
        if [ "$r" = "$oldest" ]; then named=$r; fi
        if [ "${r%%.*}" = "$major" ] && { [ -z "$first" ] || below "$r" "$first"; }; then first=$r; fi
    fi
    if [ -z "$latest" ] || below "$latest" "$r"; then latest=$r; fi
    if [ "${r%.*}" != "$series" ] && { [ -z "$minor" ] || below "$minor" "$r"; }; then minor=$r; fi
done
# A list cut short, or a wrong label: not a test to leave out unseen.
if [ -n "$oldest" ] && [ -z "$named" ] && below "$oldest" "$core"; then
    echo "$oldest, the oldest release to upgrade from, isn't among the releases" >&2; exit 1
fi
printf '%s\n' "$latest" "$minor" "$first" "$named" "$unread" | awk 'NF && !seen[$0]++'
