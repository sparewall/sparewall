# shellcheck shell=bash
# What upgrade-test.sh expects of the verified-boot health check (#526,
# #537), by whether each image requires fs-verity ("required", the value
# of its org.sparewall.verified-boot label, or empty) and by the node's
# root filesystem. Checked by tests/ci/verified-boot.sh.

# Before the upgrade: a release that requires fs-verity has verified each
# file since it booted. 0.13.x refuses an image that requires it until its
# readiness step has finished, some seconds into the first boot. A
# candidate that doesn't require it goes on any node, checked or not.
vb_before() { # from candidate
    case $1/$2 in
    required/*) echo verified ;;
    */required) echo ready ;;
    *) echo any ;;
    esac
}

# On the candidate.
vb_after() { # candidate filesystem
    case $1/$2 in
    required/ext4) echo verified ;;
    /ext4) echo ready ;;
    # Media before 0.13.0 installed on XFS, which can't hold fs-verity.
    /xfs) echo rebuild ;;
    *) echo "unexpected: $1/$2" ;;
    esac
}

# Whether the check, as "level: message", says what is wanted.
vb_matches() { # wanted check
    case $1 in
    any) true ;;
    ready | verified) [[ $2 == "ok: $1: "* ]] ;;
    rebuild) [[ $2 == "degraded: this node's disk can't support verified boot (the root filesystem is xfs"*"rebuild it from"* ]] ;;
    *) false ;;
    esac
}
