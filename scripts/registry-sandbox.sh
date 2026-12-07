#!/bin/sh
set -eu

if [ "$#" -lt 4 ]; then
    echo 'usage: sh registry-sandbox.sh /path/to/registry /path/to/data /path/to/keys command [args...]' >&2
    exit 2
fi

binary=$1
data=$2
keys=$3
shift 3
case "$binary:$data:$keys" in
    /*:/*:/*) ;;
    *)
        echo 'registry binary, data directory and keys directory must be absolute paths' >&2
        exit 2
        ;;
esac

# The fresh mount root is owned by the mapped service account. Host-root
# ancestors are unmapped in a rootless user namespace; exposing those paths
# directly would fail the registry's existing key ownership validation.
exec bwrap --die-with-parent --unshare-pid --unshare-ipc --new-session \
    --cap-add CAP_NET_ADMIN --cap-add CAP_SETPCAP --tmpfs / \
    --proc /proc --dev /dev --tmpfs /tmp \
    --ro-bind /usr /usr --ro-bind /bin /bin --ro-bind /lib /lib \
    --ro-bind-try /lib64 /lib64 --ro-bind-try /sbin /sbin \
    --ro-bind-try /etc/passwd /etc/passwd --ro-bind-try /etc/group /etc/group \
    --ro-bind-try /etc/hosts /etc/hosts --ro-bind-try /etc/nsswitch.conf /etc/nsswitch.conf \
    --ro-bind-try /etc/resolv.conf /etc/resolv.conf --ro-bind-try "$keys/resolv.conf" /etc/resolv.conf \
    --ro-bind-try /etc/ssl /etc/ssl --ro-bind-try /etc/pki /etc/pki \
    --ro-bind-try /etc/ca-certificates /etc/ca-certificates \
    --ro-bind "$binary" /registry \
    --bind "$data" /data --bind "$keys" /keys --chdir /data \
    --setenv PATH /usr/bin:/bin:/usr/sbin:/sbin --setenv TMPDIR /tmp \
    --setenv REGISTRY_DATA_DIR /data --setenv REGISTRY_MASTER_KEY_FILE /keys/master.key \
    -- /registry "$@"
