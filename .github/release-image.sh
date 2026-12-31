#!/bin/bash
# Which image a release publishes (#651). Its draft records the digest it
# was made from, in a file that the signed SHA256SUMS covers, and
# publishing goes by that alone: the build's sha-<commit> tag moves when
# another tag's build of the same commit (a release candidate's) runs
# again.
#
#   release-image.sh record VERSION DIGEST > sparewall-image-VERSION.json
#   release-image.sh resolve VERSION IMAGE KEY
#       in a directory with that file, SHA256SUMS and its signature:
#       checks them, the image's signature and its version, and prints
#       the digest. Anything amiss is an error.
#
# tests/ci/signing.sh runs it against a disposable registry and key:
# RELEASE_TLS_VERIFY=false allows its plain HTTP, and
# RELEASE_IGNORE_TLOG=true signatures that aren't in the public log.
set -euo pipefail
die() { echo "::error::$*" >&2; exit 1; }
is_digest() { [[ $1 =~ ^sha256:[0-9a-f]{64}$ ]]; }

case ${1:-} in
record)
  version=$2 digest=$3
  is_digest "$digest" || die "not a digest: $digest"
  jq -n --arg version "$version" --arg digest "$digest" '{$version, $digest}'
  ;;
resolve)
  version=$2 image=$3 key=$4
  file=sparewall-image-$version.json
  tlog=()
  [ "${RELEASE_IGNORE_TLOG:-}" != true ] || tlog=(--insecure-ignore-tlog=true)
  cosign verify-blob --key "$key" "${tlog[@]}" --bundle SHA256SUMS.sigstore.json SHA256SUMS >&2 \
    || die "SHA256SUMS isn't signed with the project's key"
  [ -f "$file" ] || die "the release has no $file, which says which image it was made from"
  want=$(awk -v f="$file" '$2 == f { print $1 }' SHA256SUMS)
  [ -n "$want" ] && [ "$(sha256sum < "$file" | cut -d' ' -f1)" = "$want" ] \
    || die "$file isn't the one in SHA256SUMS"
  [ "$(jq -r .version "$file")" = "$version" ] || die "$file is another version's: $(jq -r .version "$file")"
  digest=$(jq -r .digest "$file")
  is_digest "$digest" || die "$file has no digest"
  cosign verify --key "$key" "${tlog[@]}" --new-bundle-format=false "$image@$digest" > /dev/null \
    || die "$image@$digest isn't signed with the project's key"
  label=$(skopeo inspect --no-tags --tls-verify="${RELEASE_TLS_VERIFY:-true}" "docker://$image@$digest" \
    | jq -r '.Labels["org.sparewall.version"] // ""')
  [ "$label" = "$version" ] || die "$image@$digest is version ${label:-unknown}, not $version"
  echo "$digest"
  ;;
*)
  die "usage: release-image.sh record VERSION DIGEST | resolve VERSION IMAGE KEY"
  ;;
esac
