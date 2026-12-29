#!/bin/bash
# The release tag rules (docs/releasing.md): .github/check-tag.sh against a
# throwaway repository and keys, served from a directory in place of
# github.com, and .github/version.sh for a tag.
#
#   tests/ci/release-tags.sh
set -euo pipefail
repo=$(cd "$(dirname "$0")/../.." && pwd)
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }
check=$repo/.github/check-tag.sh

# A maintainer, a stranger, and the maintainer's next key; "GitHub" has
# the first two accounts' keys.
for k in maintainer stranger rotated; do
    mkdir -m 700 "$t/$k"
    GNUPGHOME=$t/$k gpg -q --batch --passphrase '' \
        --quick-gen-key "$k <$k@example.com>" ed25519 sign never
done
key() { GNUPGHOME=$t/$1 gpg -q --armor --export; }
mkdir "$t/github"
key maintainer > "$t/github/maintainer.gpg"
key stranger > "$t/github/stranger.gpg"

git init -q --bare -b main "$t/origin.git"
git init -q -b main "$t/work"
cd "$t/work"
git config user.name test
git config user.email test@example.com
git remote add origin "$t/origin.git"
git commit -q --allow-empty -m release
main=$(git rev-parse HEAD)
git switch -q -c elsewhere
git commit -q --allow-empty -m "not on main"
elsewhere=$(git rev-parse HEAD)
git switch -q -c release/1.1 "$main"
git commit -q --allow-empty -m "a backport"
backport=$(git rev-parse HEAD)
git switch -q -c weak "$main"
git commit -q --allow-empty -m "on a branch with weaker rules"
weak=$(git rev-parse HEAD)
git switch -q main
git push -q origin main release/1.1 weak

sign() { # signer tag [commit [tagger]]: tagged as the signer, or as someone else
    GNUPGHOME=$t/$1 git -c "user.signingkey=$1@example.com" -c "user.email=${4:-$1}@example.com" \
        tag -s "$2" -m "$2" "${3:-HEAD}"
}
sign maintainer v1.0.0
sign stranger v1.0.1
git -c user.email=maintainer@example.com tag -a v1.0.2 -m unsigned
sign stranger v1.0.4 HEAD maintainer
git tag v1.0.3
git tag v1.1.0-rc1
sign stranger v1.1.0-rc2
git tag v1.1
sign maintainer v2.0.0 "$elsewhere"
git tag v2.0.1-rc1 "$elsewhere"
sign maintainer v1.1.1 "$backport"
git tag v1.1.2-rc1 "$backport"
sign maintainer v1.1.3 "$weak"
git push -q origin --tags

# GitHub, in place of its API: a fake gh. The GraphQL query answers with
# the tag object and the account of its tagger's email, when that account
# is listed in $t/verified (it has verified the email); the role query
# answers whether the account is listed in $t/roles. $t/offline makes
# every call fail ($t/nographql only the tagger's), $t/stale makes GitHub's tag another object, and with no
# $t/roles the role query fails. A branch's rules: main and release/*
# require pull requests and refuse force pushes, as the repository's
# ruleset does; weak only refuses deletion; any other has none. The
# branch is asked for as one path segment (release%2F1.1): a raw slash
# finds no rules.
mkdir "$t/bin"
cat > "$t/bin/gh" <<EOF
#!/bin/bash
[ ! -e "$t/offline" ] || exit 1
case "\$1 \$2" in
"api graphql")
    [ ! -e "$t/nographql" ] || exit 1
    for a; do case \$a in ref=*) ref=\${a#ref=};; esac; done
    read -r oid email < <(git -C "$t/origin.git" for-each-ref --format='%(objectname) %(taggeremail)' "\$ref")
    [ ! -e "$t/stale" ] || oid=0000000000000000000000000000000000000000
    login=\${email#<}; login=\${login%@example.com>}
    grep -qxF "\$login" "$t/verified" || login=
    echo "\$oid \$login";;
"api repos/sparewall/test/collaborators/"*)
    [ -f "$t/roles" ] || exit 1
    u=\${2#repos/sparewall/test/collaborators/}; u=\${u%/permission}
    if tr ' ' '\\n' < "$t/roles" | grep -qxF "\$u"; then echo true; else echo false; fi;;
"api repos/sparewall/test/rules/branches/"*)
    case \${2#repos/sparewall/test/rules/branches/} in
    main|release%2F*) printf '%s\\n' deletion non_fast_forward pull_request required_status_checks;;
    weak) echo deletion;;
    esac;;
*) echo "unexpected: gh \$*" >&2; exit 2;;
esac
EOF
chmod +x "$t/bin/gh"
printf '%s\n' maintainer stranger nobody > "$t/verified"
signers() { echo "$*" > "$t/roles"; }

# A clone shallow at the tag, as actions/checkout leaves it.
signers maintainer
expect() { # exit-status tag message [commit being built]
    local got=0 sha=${4:-$main}
    rm -rf "$t/ci"
    git clone -q --depth 1 --branch "$2" "file://$t/origin.git" "$t/ci" 2>/dev/null
    (cd "$t/ci" && env -u GNUPGHOME GITHUB_SHA="$sha" GITHUB_REPOSITORY=sparewall/test \
        PATH="$t/bin:$PATH" KEYS_URL="${keys_url:-file://$t/github}" "$check" "$2") >"$t/out" 2>&1 || got=$?
    [ "$got" = "$1" ] || fail "check-tag.sh $2: exit $got, want $1: $(cat "$t/out")"
    grep -q -- "$3" "$t/out" || fail "check-tag.sh $2: no '$3' in: $(cat "$t/out")"
}
expect 0 v1.0.0 'Good signature'                       # signed by a maintainer
# GitHub's first answer cut off partway: the retry's is used alone.
cat > "$t/cut.py" <<'EOF'
import http.server, sys
body = open(sys.argv[1], "rb").read()
class Cut(http.server.BaseHTTPRequestHandler):
    tries = 0
    def do_GET(self):
        Cut.tries += 1
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body if Cut.tries > 1 else body[: len(body) // 2])
    def log_message(self, *args):
        pass
server = http.server.HTTPServer(("127.0.0.1", 0), Cut)
print(server.server_port, flush=True)
server.handle_request()
server.handle_request()
EOF
exec 3< <(timeout 60 python3 "$t/cut.py" "$t/github/maintainer.gpg")
read -r port <&3
keys_url=http://127.0.0.1:$port
expect 0 v1.0.0 'Good signature'
keys_url=
exec 3<&-
expect 1 v1.0.1 'stranger, who is not a maintainer'    # by someone without the role
expect 1 v1.0.2 'not signed by a GPG key of maintainer' # annotated, unsigned
expect 1 v1.0.4 'not signed by a GPG key of maintainer' # another's email, the signer's own key
expect 1 v1.0.3 'not an annotated tag'                 # lightweight
expect 0 v1.1.0-rc1 'no signature required'            # a prerelease need not be signed
expect 0 v1.1.0-rc2 'no signature required'
expect 1 v1.1 'not v<major>'                           # not a version
expect 0 v1.0.0 "is on main"                           # on a branch the ruleset covers
expect 1 v2.0.0 'on no branch whose rules' "$elsewhere" # signed, but on no branch
expect 1 v2.0.1-rc1 'on no branch whose rules' "$elsewhere"
expect 0 v1.1.1 'is on release/1.1' "$backport"       # a backport, on its release branch
expect 0 v1.1.2-rc1 'is on release/1.1' "$backport"
expect 1 v1.1.3 'on no branch whose rules' "$weak"     # a branch that does not require PRs
expect 1 v1.0.0 'not the commit being built' "$elsewhere"

signers maintainer stranger                           # the role given
expect 0 v1.0.1 'Good signature'
signers stranger                                      # and taken away
expect 1 v1.0.0 'maintainer, who is not a maintainer'
signers maintainer
grep -vx maintainer "$t/verified" > "$t/v" && mv "$t/v" "$t/verified"
expect 1 v1.0.0 'is not a verified email of any GitHub account'
echo maintainer >> "$t/verified"
touch "$t/stale"                                      # GitHub has another tag
expect 1 v1.0.0 'GitHub has another tag object'
rm "$t/stale"
touch "$t/offline"                                    # GitHub out of reach
expect 1 v1.0.0 "cannot ask GitHub for main's rules"
expect 1 v1.1.0-rc1 "cannot ask GitHub for main's rules" # a prerelease asks the rules too
rm "$t/offline"
touch "$t/nographql"                                  # only the tagger cannot be asked
expect 1 v1.0.0 'cannot ask GitHub who tagged it'
rm "$t/nographql"
rm "$t/roles"                                         # the role cannot be read
expect 1 v1.0.0 "cannot ask GitHub for maintainer's role"
signers maintainer
mv "$t/github/maintainer.gpg" "$t/github/maintainer.gone"  # the keys cannot be fetched
expect 1 v1.0.0 "cannot fetch maintainer's GPG keys"
mv "$t/github/maintainer.gone" "$t/github/maintainer.gpg"
key rotated > "$t/github/maintainer.gpg"              # the old key revoked on GitHub
expect 1 v1.0.0 'not signed by a GPG key'
printf '%s\n' '-----BEGIN PGP PUBLIC KEY BLOCK-----' \
    "Note: This user hasn't uploaded any GPG keys." '' '=twTO' \
    '-----END PGP PUBLIC KEY BLOCK-----' > "$t/github/maintainer.gpg" # as GitHub has it
expect 1 v1.0.0 'has no GPG keys'
key maintainer > "$t/github/maintainer.gpg"

# A lightweight local copy over a signed tag is replaced by the real one.
rm -rf "$t/ci"
git clone -q "file://$t/origin.git" "$t/ci" 2>/dev/null
(cd "$t/ci" && git tag -f v1.0.0 >/dev/null && env -u GNUPGHOME GITHUB_SHA="$main" \
    GITHUB_REPOSITORY=sparewall/test PATH="$t/bin:$PATH" KEYS_URL="file://$t/github" "$check" v1.0.0 >/dev/null 2>&1) \
    || fail "check-tag.sh v1.0.0: a lightweight local copy was not replaced"

[ "$(GITHUB_REF=refs/tags/v1.2.3-rc1 GITHUB_REF_NAME=v1.2.3-rc1 "$repo/.github/version.sh")" = 1.2.3-rc1 ] \
    || fail "version.sh does not take the version from the tag"
# A rebuild of a release (#187): build metadata, and only for a release.
tagv() { GITHUB_REF=refs/tags/$1 GITHUB_REF_NAME=$1 REBUILD=$2 "$repo/.github/version.sh"; }
[ "$(tagv v1.2.3 2)" = 1.2.3+r2 ] || fail "version.sh does not name a rebuild"
! tagv v1.2.3-rc1 1 >/dev/null 2>&1 || fail "version.sh rebuilt a prerelease"
! tagv v1.2.3 0 >/dev/null 2>&1 || fail "version.sh took rebuild 0"
! tagv v1.2.3 x >/dev/null 2>&1 || fail "version.sh took a rebuild that is not a number"

# Between tags, a prerelease of what comes next, so builds sort by semver
# (#170). version.sh runs in the repository it describes.
versions() { # tag: what a build N commits after it reports
    git -C "$t/v" tag -f "$1" >/dev/null
    git -C "$t/v" commit -q --allow-empty -m next
    git -C "$t/v" commit -q --allow-empty -m next
    (cd "$t/v" && env -u GITHUB_REF "$repo/.github/version.sh")
}
git init -q -b main "$t/v"
git -C "$t/v" -c user.name=t -c user.email=t@example.com commit -q --allow-empty -m first
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.com GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.com
[[ $(versions v1.2.3) =~ ^1\.2\.4-dev\.2\+g[0-9a-f]{12}$ ]] \
    || fail "version.sh after v1.2.3: $(cd "$t/v" && "$repo/.github/version.sh")"
[[ $(versions v1.3.0-rc1) =~ ^1\.3\.0-rc1\.dev\.2\+g[0-9a-f]{12}$ ]] \
    || fail "version.sh after v1.3.0-rc1: $(cd "$t/v" && "$repo/.github/version.sh")"
git -C "$t/v" tag -f v1.3.0 >/dev/null
[ "$(cd "$t/v" && env -u GITHUB_REF "$repo/.github/version.sh")" = 1.3.0 ] \
    || fail "version.sh on an untagged build of a tagged commit"
# A release branch cut for 1.3: main builds 1.4.0's prereleases, and the
# branch (pushed, checked out, or a pull request's base) 1.3.1's.
git -C "$t/v" commit -q --allow-empty -m next
git -C "$t/v" commit -q --allow-empty -m next
dev() { (cd "$t/v" && env -u GITHUB_REF -u GITHUB_BASE_REF -u GITHUB_REF_NAME "$@" "$repo/.github/version.sh"); }
[[ $(dev) =~ ^1\.3\.1-dev\.2\+g ]] || fail "version.sh with no release branch: $(dev)"
git -C "$t/v" update-ref refs/remotes/origin/release/1.3 v1.3.0
[[ $(dev) =~ ^1\.4\.0-dev\.2\+g ]] || fail "version.sh on main past release/1.3: $(dev)"
[[ $(dev GITHUB_REF_NAME=main GITHUB_BASE_REF=) =~ ^1\.4\.0-dev\.2\+g ]] \
    || fail "version.sh for a push to main: $(dev GITHUB_REF_NAME=main GITHUB_BASE_REF=)"
[[ $(dev GITHUB_REF_NAME=release/1.3 GITHUB_BASE_REF=) =~ ^1\.3\.1-dev\.2\+g ]] \
    || fail "version.sh for a push to release/1.3: $(dev GITHUB_REF_NAME=release/1.3 GITHUB_BASE_REF=)"
[[ $(dev GITHUB_REF_NAME=7/merge GITHUB_BASE_REF=release/1.3) =~ ^1\.3\.1-dev\.2\+g ]] \
    || fail "version.sh for a pull request into release/1.3"
git -C "$t/v" switch -q -c release/1.3
[[ $(dev) =~ ^1\.3\.1-dev\.2\+g ]] || fail "version.sh on release/1.3 checked out: $(dev)"
git -C "$t/v" switch -q main

# The releases a candidate is upgrade-tested from (#166): the newest before
# it, and the newest of the previous minor series; never a prerelease, the
# candidate itself or anything after it.
from() { # candidate [oldest]: the releases, one line
    printf '%s\n' v0.1.3 v0.2.0 v0.3.0-rc1 v0.3.0 v0.3.1 v0.10.0 junk \
        | "$repo/.github/upgrade-from.sh" "$@" | paste -sd' '
}
for c in "0.3.2:0.3.1 0.2.0" "0.3.2-dev.4+gabcdef123456:0.3.1 0.2.0" "0.4.0:0.3.1" \
    "0.4.0-rc1.dev.2:0.3.1" "0.3.1:0.3.0 0.2.0" "0.2.1:0.2.0 0.1.3" "0.1.0:" "0.11.0:0.10.0"; do
    [ "$(from "${c%%:*}")" = "${c#*:}" ] || fail "upgrade-from.sh ${c%%:*}: $(from "${c%%:*}"), not ${c#*:}"
done
# None from before the oldest one the candidate supports.
[ "$(from 0.3.2 0.3.0)" = "0.3.1 0.3.0" ] || fail "upgrade-from.sh 0.3.2 0.3.0: $(from 0.3.2 0.3.0), not 0.3.1 0.3.0"
[ "$(from 0.3.2 0.2.0)" = "0.3.1 0.2.0" ] || fail "upgrade-from.sh 0.3.2 0.2.0: $(from 0.3.2 0.2.0)"
[ -z "$(from 0.3.2 0.10.0)" ] || fail "upgrade-from.sh 0.3.2 0.10.0: $(from 0.3.2 0.10.0), not nothing"
if from 0.3.2 0.2.9 2>/dev/null; then fail "upgrade-from.sh took an oldest release that doesn't exist"; fi
# Also the oldest itself, the first of the candidate's major version, and
# for a 1.x the newest 0.14.x, whose nodes don't read the label (#619).
from1() {
    printf '%s\n' v0.13.0 v0.14.0 v0.14.2 v0.15.0 v0.16.0 v0.16.1 v1.0.0 v1.0.1 v1.1.0 v1.2.0 v2.0.0 \
        | "$repo/.github/upgrade-from.sh" "$@" | paste -sd' '
}
for c in "0.15.0 0.13.0:0.14.2 0.13.0" "1.0.0 0.16.1:0.16.1 0.14.2" "1.0.0-rc1 0.16.1:0.16.1 0.14.2" \
    "1.0.1 0.16.1:1.0.0 0.16.1 0.14.2" "1.3.0 0.16.1:1.2.0 1.0.0 0.16.1 0.14.2" \
    "2.0.1 1.2.0:2.0.0 1.2.0"; do
    # shellcheck disable=SC2086
    got=$(from1 ${c%%:*})
    [ "$got" = "${c#*:}" ] || fail "upgrade-from.sh ${c%%:*}: $got, not ${c#*:}"
done
echo "release tag checks: ok"
