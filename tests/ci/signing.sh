#!/bin/bash
# The release signing path, before merge: a disposable registry and key,
# .github/sign-image.sh, and the node's own policy (check-sigpolicy.sh).
# A signature in cosign 3's default format must be refused, as a node
# refuses it, so the check is known to bite.
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
tmp=$(mktemp -d)
port=${SIGNING_REGISTRY_PORT:-5000}
reg=localhost:$port
name=sw-signing-registry
cleanup() {
  podman rm -f "$name" >/dev/null 2>&1 || true
  podman rmi -f "$reg/sparewall/sparewall:sha-commit" >/dev/null 2>&1 || true
  rm -rf "$tmp"
}
trap cleanup EXIT

podman run -d --rm --name "$name" -p "$port:5000" quay.io/libpod/registry:2.8.2 >/dev/null
for _ in $(seq 30); do curl -sf "http://$reg/v2/" >/dev/null && break; sleep 1; done
# The registry is plain HTTP: skopeo is told so, and cosign
# (go-containerregistry) uses HTTP for localhost by itself.

(cd "$tmp" && COSIGN_PASSWORD='' cosign generate-key-pair >/dev/null)
export COSIGN_PRIVATE_KEY COSIGN_PASSWORD=''
COSIGN_PRIVATE_KEY=$(cat "$tmp/cosign.key")
export SIGPOLICY_SCOPE=$reg/sparewall SIGPOLICY_KEYS=$tmp/cosign.pub SIGPOLICY_TLS_VERIFY=false
export SIGN_TLOG_UPLOAD=false
# As on the image job, where `sudo podman login` leaves the default auth
# file root's: the policy check must not depend on reading it.
install -m 000 /dev/null "$tmp/unreadable-auth.json"

push() {
  skopeo copy --quiet --dest-tls-verify=false docker://quay.io/libpod/registry:2.8.2 "docker://$reg/sparewall/$1:t"
  echo "$reg/sparewall/$1@$(skopeo inspect --tls-verify=false --format '{{.Digest}}' "docker://$reg/sparewall/$1:t")"
}

ref=$(push legacy)
"$root/.github/sign-image.sh" "$ref"
# An SBOM attestation as the image job attaches it, unlogged; the
# legacy signature still verifies beside it.
echo '{"spdxVersion":"SPDX-2.3"}' > "$tmp/sbom.json"
cosign attest --yes --key env://COSIGN_PRIVATE_KEY --use-signing-config=false --tlog-upload=false \
  --type spdxjson --predicate "$tmp/sbom.json" "$ref"
cosign verify --key "$tmp/cosign.pub" --new-bundle-format=false --insecure-ignore-tlog=true "$ref" >/dev/null
REGISTRY_AUTH_FILE=$tmp/unreadable-auth.json "$root/.github/check-sigpolicy.sh" "$reg/sparewall/legacy:t"

ref=$(push referrer)
# cosign 3's default: a bundle stored as an OCI referrer (with no
# transparency log, which the default mode only allows by signing config).
cosign signing-config create --out "$tmp/no-tlog.json"
cosign sign --yes --key env://COSIGN_PRIVATE_KEY --signing-config "$tmp/no-tlog.json" "$ref"
if "$root/.github/check-sigpolicy.sh" "$ref" 2>"$tmp/err"; then
  echo "a default cosign 3 signature passed the node policy check" >&2
  exit 1
fi
grep -q 'A signature was required, but no signature exists' "$tmp/err" || { cat "$tmp/err" >&2; exit 1; }
echo "default-format signature refused, as on a node"

# A key rotation (#500, docs/releasing.md): nodes trust the old key and
# the next one for an overlap, and images may carry both signatures.
for k in next stranger; do
  mkdir "$tmp/$k" && (cd "$tmp/$k" && COSIGN_PASSWORD='' cosign generate-key-pair >/dev/null 2>&1)
done
old=$tmp/cosign.pub next=$tmp/next/cosign.pub
sign_with() { # key-dir ref
  COSIGN_PRIVATE_KEY=$(cat "$1/cosign.key") cosign sign --yes --key env://COSIGN_PRIVATE_KEY \
    --new-bundle-format=false --use-signing-config=false --tlog-upload=false "$2" 2>/dev/null
}
accepts() { SIGPOLICY_KEYS=$1 "$root/.github/check-sigpolicy.sh" "$2" >/dev/null 2>"$tmp/err"; }
refuses() {
  if accepts "$1" "$2"; then return 1; fi
  grep -qi 'signature' "$tmp/err" || { cat "$tmp/err" >&2; return 1; }
}
ref=$(push by-next)
sign_with "$tmp/next" "$ref"
accepts "$old $next" "$ref" || { cat "$tmp/err" >&2; echo "the next key's signature was refused during the overlap" >&2; exit 1; }
refuses "$old" "$ref" || { echo "a policy without the next key accepted its signature" >&2; exit 1; }
ref=$(push by-old)
sign_with "$tmp" "$ref"
accepts "$old $next" "$ref" || { cat "$tmp/err" >&2; echo "the old key's signature was refused during the overlap" >&2; exit 1; }
ref=$(push by-both)
sign_with "$tmp" "$ref"
sign_with "$tmp/next" "$ref"
accepts "$old" "$ref" || { cat "$tmp/err" >&2; echo "a doubly signed image was refused by the old key alone" >&2; exit 1; }
accepts "$next" "$ref" || { cat "$tmp/err" >&2; echo "a doubly signed image was refused by the next key alone" >&2; exit 1; }
ref=$(push by-stranger)
sign_with "$tmp/stranger" "$ref"
refuses "$old $next" "$ref" || { echo "a signature by neither key was accepted" >&2; exit 1; }
echo "key overlap: either key accepted, a double signature accepted by each, a stranger's refused"
# Which image a release publishes (#651): the one its draft was made from,
# though another signed build of the commit has taken the build's tag.
release=$root/.github/release-image.sh
build() { # version [unsigned]: an image with that label as sparewall:sha-commit
  printf 'FROM scratch\nLABEL org.sparewall.version=%s\nCOPY cosign.pub /\n' "$1" > "$tmp/Containerfile"
  podman build -q -f "$tmp/Containerfile" -t "$reg/sparewall/sparewall:sha-commit" "$tmp" >/dev/null
  podman push -q --tls-verify=false --digestfile "$tmp/digest" "$reg/sparewall/sparewall:sha-commit" >/dev/null
  [ "${2:-}" = unsigned ] || sign_with "$tmp" "$reg/sparewall/sparewall@$(cat "$tmp/digest")"
  cat "$tmp/digest"
}
draft() { # directory version digest: its files, signed
  mkdir "$1"
  "$release" record "$2" "$3" > "$1/sparewall-image-$2.json"
  (cd "$1" && sha256sum -- *.json > SHA256SUMS && cosign sign-blob --yes --key env://COSIGN_PRIVATE_KEY \
    --signing-config "$tmp/no-tlog.json" --bundle SHA256SUMS.sigstore.json SHA256SUMS 2>/dev/null)
}
resolve() { # directory version
  (cd "$1" && RELEASE_TLS_VERIFY=false RELEASE_IGNORE_TLOG=true \
    "$release" resolve "$2" "$reg/sparewall/sparewall" "$tmp/cosign.pub" 2>"$tmp/err")
}
stops() { # directory version message
  if resolve "$1" "$2" >"$tmp/out"; then echo "resolved $(cat "$tmp/out"): expected '$3'" >&2; exit 1; fi
  [ ! -s "$tmp/out" ] || { echo "a digest beside an error: $(cat "$tmp/out")" >&2; exit 1; }
  grep -qF -- "$3" "$tmp/err" || { echo "expected '$3', got: $(cat "$tmp/err")" >&2; exit 1; }
}
final=$(build 1.2.3)
draft "$tmp/final" 1.2.3 "$final"
candidate=$(build 1.2.3-rc1)
[ "$(skopeo inspect --tls-verify=false --format '{{.Digest}}' "docker://$reg/sparewall/sparewall:sha-commit")" = "$candidate" ] \
  && [ "$candidate" != "$final" ] || { echo "the second build did not take the tag" >&2; exit 1; }
[ "$(resolve "$tmp/final" 1.2.3)" = "$final" ] \
  || { echo "the release does not publish its draft's image: $(cat "$tmp/err")" >&2; exit 1; }
# A draft that recorded the candidate's image.
draft "$tmp/mixed" 1.2.3 "$candidate"
stops "$tmp/mixed" 1.2.3 "is version 1.2.3-rc1, not 1.2.3"
# Another release's file, one changed after it was signed, one missing,
# and checksums signed by somebody else.
draft "$tmp/other" 1.2.4 "$final"
mv "$tmp/other/sparewall-image-1.2.4.json" "$tmp/other/sparewall-image-1.2.3.json"
stops "$tmp/other" 1.2.3 "isn't the one in SHA256SUMS"
cp -R "$tmp/final" "$tmp/changed"
"$release" record 1.2.3 "$candidate" > "$tmp/changed/sparewall-image-1.2.3.json"
stops "$tmp/changed" 1.2.3 "isn't the one in SHA256SUMS"
cp -R "$tmp/final" "$tmp/missing"
rm "$tmp/missing/sparewall-image-1.2.3.json"
stops "$tmp/missing" 1.2.3 "has no sparewall-image-1.2.3.json"
COSIGN_PRIVATE_KEY=$(cat "$tmp/stranger/cosign.key") draft "$tmp/forged" 1.2.3 "$final"
stops "$tmp/forged" 1.2.3 "SHA256SUMS isn't signed with the project's key"
# An image nobody signed.
unsigned=$(build 1.2.5 unsigned)
draft "$tmp/unsigned" 1.2.5 "$unsigned"
stops "$tmp/unsigned" 1.2.5 "isn't signed with the project's key"
echo "a release publishes its draft's image, or stops"
echo "ok: signing path"
