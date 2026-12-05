#!/bin/bash
set -euo pipefail

if [[ ${1:-} != --isolated ]]; then
    if [[ $# != 3 ]]; then
        echo "usage: bash $0 SANDBOX_TEST ALPINE_POSTGRES_ROOTFS PRIVATE_WORK_DIR" >&2
        exit 2
    fi
    exec env -i PATH=/usr/bin:/bin LC_ALL=C GOMAXPROCS=2 \
        timeout -k 5s 60s unshare --user --map-auto --map-root-user --net \
        --ipc --pid --fork --mount-proc --kill-child -- \
        /bin/bash "$(realpath "$0")" --isolated "$(realpath "$1")" "$(realpath "$2")" "$(realpath "$3")"
fi
[[ $$ == 1 && $# == 4 ]]
shift
test_binary=$1
rootfs=$2
work=$3
umask 077

ip link set lo up
ip link add name client0 type veth peer name registry0
ip addr add 198.18.0.1/29 dev client0
ip addr add 198.18.0.3/29 dev client0
ip link set client0 up

# The rootfs is a disposable export of the pinned Alpine PostgreSQL fixture.
# Run postgres as its mapped non-root account; its only listener is on the veth.
mkdir -p "$rootfs/dev" "$rootfs/tmp"
touch "$rootfs/dev/null"
mount --bind /dev/null "$rootfs/dev/null"
chmod 1777 "$rootfs/tmp"
mkdir "$rootfs/egress-pgdata"
chown 70:70 "$rootfs/egress-pgdata"
pg() {
    env -i PATH=/usr/bin:/bin LC_ALL=C HOME=/tmp \
        chroot --userspec=70:70 --groups=70 "$rootfs" "/usr/local/bin/$1" "${@:2}"
}
cleanup() {
    if [[ -f "$rootfs/egress-pgdata/postmaster.pid" ]]; then
        pg pg_ctl -D /egress-pgdata -m immediate -w -t 5 stop >/dev/null
    fi
    rm -f -- "$rootfs/tmp/fixture-password"
    rm -r -- "$rootfs/egress-pgdata"
}
trap cleanup EXIT
printf '%s\n' egress-fixture >"$rootfs/tmp/fixture-password"
chown 70:70 "$rootfs/tmp/fixture-password"
pg initdb -D /egress-pgdata --username=postgres --pwfile=/tmp/fixture-password \
    --auth=scram-sha-256 --encoding=UTF8 --no-sync --no-instructions
rm -- "$rootfs/tmp/fixture-password"
printf 'host all postgres 198.18.0.0/29 scram-sha-256\n' >>"$rootfs/egress-pgdata/pg_hba.conf"
pg pg_ctl -D /egress-pgdata -l /egress-pgdata/server.log -w -t 10 \
    -o "-c listen_addresses=198.18.0.1,198.18.0.3 -c unix_socket_directories='' -c max_connections=10" start

sql() {
    PGCONNECT_TIMEOUT=2 PGPASSWORD=egress-fixture PGSSLMODE=disable PGGSSENCMODE=disable \
        psql -XqAtw -v ON_ERROR_STOP=1 -h "$1" -p 5432 -U postgres -d "$2" -c "$3"
}
for db in source_fixture restore_fixture denied_fixture; do
    sql 198.18.0.1 postgres "CREATE DATABASE $db"
done
sql 198.18.0.1 source_fixture \
    "CREATE TABLE fixture (id integer PRIMARY KEY, payload text NOT NULL);
     INSERT INTO fixture VALUES (1, 'alpha'), (2, 'beta');"
rows="SELECT id || ':' || payload FROM fixture ORDER BY id"
baseline=$(sql 198.18.0.3 source_fixture "$rows")
[[ $baseline == $'1:alpha\n2:beta' ]]

printf 'tcp 198.18.0.1:5432\n' >"$work/egress.allow"
export REGISTRY_EGRESS_ALLOWLIST="$work/egress.allow"
export EGRESS_POSTGRES_ALLOWED=198.18.0.1 EGRESS_POSTGRES_DENIED=198.18.0.3
export TMPDIR="$work"
coproc protected {
    exec unshare --net -- /bin/bash -ec '
        echo ready
        read -r
        ip link set lo up
        ip addr add 198.18.0.2/29 dev registry0
        ip link set registry0 up
        exec "$1" -test.v -test.run="^TestPostgresToolsEgress$" -test.timeout=30s
    ' bash "$test_binary"
}
protected_pid=$protected_PID
read -r ready <&"${protected[0]}"
[[ $ready == ready ]]
# Keep the veth pair alive for the server-side SQL assertions after the
# protected test exits. The test process was started before opening this FD.
exec {network_fd}<"/proc/$protected_pid/ns/net"
ip link set registry0 netns "$protected_pid"
printf '\n' >&"${protected[1]}"
cat <&"${protected[0]}"
wait "$protected_pid"

[[ $(sql 198.18.0.1 restore_fixture "$rows") == "$baseline" ]]
[[ $(sql 198.18.0.3 denied_fixture "SELECT to_regclass('public.fixture') IS NULL") == t ]]
[[ $(sql 198.18.0.1 source_fixture "$rows") == "$baseline" ]]
echo "SQL verified: target rows equal source; denied target has no fixture table; source rows unchanged"
exec {network_fd}<&-
