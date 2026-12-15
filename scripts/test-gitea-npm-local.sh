#!/usr/bin/env bash
# Usage: bash scripts/test-gitea-npm-local.sh /path/to/gitea /path/to/act_runner /path/to/node-prefix
# Tested with Gitea 1.27.3 and act_runner 0.2.13 from dl.gitea.com.
# The Node prefix must contain bin/node and bin/npm; Go dependencies must be cached.
set -euo pipefail

if [[ $# != 3 || $(id -u) == 0 ]]; then
    echo "Usage (unprivileged): bash $0 /path/to/gitea /path/to/act_runner /path/to/node-prefix" >&2
    exit 2
fi

gitea=$(realpath "$1")
runner=$(realpath "$2")
node_prefix=$(realpath "$3")
for binary in "$gitea" "$runner" "$node_prefix/bin/node" "$node_prefix/bin/npm"; do
    if [[ ! -x "$binary" ]]; then
        echo "Missing executable: $binary" >&2
        exit 2
    fi
done

# Build only the integration test binary. Runtime gets a fresh filesystem view
# and an isolated network with no peer other than loopback.
cd "$(dirname "$0")/.."
scratch=$(mktemp -d "${TMPDIR:-/tmp}/gitea-npm.XXXXXX")
trap 'rm -rf -- "$scratch"' EXIT
mkdir -p "$scratch/examples/ci" "$scratch/internal/server"
cp examples/ci/{gitea-npm-token.yml,private-registry-publish.mjs} "$scratch/examples/ci/"
printf 'fixture:x:%s:%s:Synthetic fixture:/tmp:/bin/bash\n' "$(id -u)" "$(id -g)" > "$scratch/passwd"
printf 'fixture:x:%s:\n' "$(id -g)" > "$scratch/group"
GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local GOMAXPROCS=2 \
    go test -p=1 -tags integration -c -o "$scratch/server.test" ./internal/server

system_mounts=(--ro-bind /usr /usr)
for dir in /bin /sbin /lib /lib64; do
    if [[ -L "$dir" ]]; then
        system_mounts+=(--symlink "$(readlink "$dir")" "$dir")
    elif [[ -d "$dir" ]]; then
        system_mounts+=(--ro-bind "$dir" "$dir")
    fi
done

bwrap --unshare-net --unshare-pid --die-with-parent --clearenv \
    "${system_mounts[@]}" --dev /dev --proc /proc --tmpfs /tmp \
    --ro-bind "$scratch/passwd" /etc/passwd --ro-bind "$scratch/group" /etc/group \
    --ro-bind "$scratch" /fixture --ro-bind "$gitea" /tools/gitea \
    --ro-bind "$runner" /tools/act_runner --ro-bind "$node_prefix" /node \
    --setenv PATH /node/bin:/usr/bin:/bin --setenv GOMAXPROCS 2 \
    --setenv TEST_GITEA_BIN /tools/gitea --setenv TEST_ACT_RUNNER_BIN /tools/act_runner \
    --chdir /fixture/internal/server \
    /fixture/server.test -test.v -test.run '^TestGiteaNPMTagPublish$' -test.timeout=2m
