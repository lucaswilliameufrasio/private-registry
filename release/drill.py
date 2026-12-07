#!/usr/bin/env python3
"""Rehearse upgrading and restoring a disposable SQLite installation."""

import argparse
from contextlib import closing, contextmanager
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import platform
import pty
import secrets
import select
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import termios
import time

from release import verify


HOST = "registry-release.invalid"
LOGIN = "release.drill"
SCHEMA_ERROR = b"database schema verification failed"
SANDBOX_ERROR = b"registry egress sandbox failed"
NAMESPACE_ERROR = b"registry requires a fresh network namespace"
SYSTEM_PATH = "/usr/bin:/bin:/usr/sbin:/sbin"
ISOLATE = ("unshare", "--user", "--map-root-user", "--net", "--",
           "/bin/sh", "-ec", 'ip link set lo up; exec "$@"', "sh")


def bootstrap(command, env, password):
    fields = [
        (b"Login username: ", LOGIN.encode(), False),
        (b"Display name: ", b"Release rehearsal", False),
        (b"Contact email: ", b"release@example.invalid", False),
        (b"Password (input hidden): ", password.encode(), True),
        (b"Confirm password (input hidden): ", password.encode(), True),
        (b"First administrator created.", None, False),
    ]
    master, slave = pty.openpty()
    try:
        with tempfile.TemporaryFile() as log, subprocess.Popen(
            command, env=env, stdin=slave, stdout=slave, stderr=log,
        ) as process:
            try:
                deadline = time.monotonic() + 20
                received = b""
                for prompt, answer, hidden in fields:
                    while prompt not in received:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0 or not select.select([master], [], [], remaining)[0]:
                            log.seek(0)
                            diagnostic = log.read(4096).decode(errors="replace")
                            if diagnostic:
                                raise ValueError(f"bootstrap-admin failed: {diagnostic}")
                            raise ValueError("bootstrap-admin did not reach the expected prompt")
                        received += os.read(master, 4096)
                    received = received.split(prompt, 1)[1]
                    if hidden:
                        while termios.tcgetattr(slave)[3] & termios.ECHO:
                            if time.monotonic() >= deadline:
                                raise ValueError("bootstrap-admin did not disable password echo")
                            time.sleep(0.01)
                    if answer is not None:
                        os.write(master, answer + b"\n")
                if process.wait(timeout=5):
                    raise ValueError("bootstrap-admin failed")
            finally:
                if process.poll() is None:
                    process.kill()
    finally:
        os.close(slave)
        os.close(master)


def installation(data):
    uri = (data / "registry.sqlite").as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True, timeout=5)) as db:
        if db.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
            raise ValueError("SQLite integrity check failed")
        return tuple(db.execute(query).fetchone()[0] for query in (
            "SELECT installation_id FROM registry_installation WHERE singleton_id=1",
            "SELECT MAX(version_id) FROM goose_db_version WHERE is_applied",
            "SELECT COUNT(*) FROM registry_auth_sessions",
        ))


def request(port, method, path, payload=None):
    with closing(HTTPConnection("127.0.0.1", port, timeout=2)) as client:
        client.request(method, path, body=payload, headers={
            "Host": HOST, "Origin": f"https://{HOST}", "X-Forwarded-Proto": "https",
            "Content-Type": "application/json",
        })
        response = client.getresponse()
        return response.status, response.read(65536)


@contextmanager
def serving(command, env, port):
    with tempfile.TemporaryFile() as log, subprocess.Popen(
        command, env=env, stdin=subprocess.DEVNULL, stdout=log, stderr=log,
    ) as process:
        try:
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    log.seek(0)
                    raise ValueError("serve failed: " + log.read(4096).decode(errors="replace"))
                try:
                    if request(port, "GET", "/readyz")[0] == 204:
                        break
                except OSError:
                    pass
                time.sleep(0.1)
            else:
                raise ValueError("serve readiness timed out")
            yield
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=12)
                except subprocess.TimeoutExpired:
                    process.kill()
                    raise ValueError("serve did not stop cleanly") from None
        if process.returncode:
            raise ValueError(f"serve exited with status {process.returncode}")


def check_login(port, password):
    payload = json.dumps({"login_name": LOGIN, "password": password}).encode()
    status, response = request(port, "POST", "/api/v1/auth/login", payload)
    if status != 200 or json.loads(response).get("stage") != "mfa_enrollment":
        raise ValueError(f"fixture login did not reach MFA enrollment (HTTP {status})")


def serve_fixture():
    # The client runs in the same offline namespace as this one serve invocation.
    password = sys.stdin.read()
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    # The nft output hook also applies to this client. Allow just its fixture
    # connection; commands that do not need HTTP keep the default deny-all.
    allowlist = Path("/keys/loopback.allow")
    allowlist.write_text(f"tcp 127.0.0.1:{port}\n")
    env = {
        **os.environ,
        "REGISTRY_DATA_DIR": "/data",
        "REGISTRY_MASTER_KEY_FILE": "/keys/master.key",
        "REGISTRY_LISTEN_ADDRESS": f"127.0.0.1:{port}",
        "REGISTRY_EGRESS_ALLOWLIST": "/keys/loopback.allow",
    }
    try:
        with serving(("/registry", "serve"), env, port):
            if request(port, "GET", "/livez")[0] != 204:
                raise ValueError("serve liveness did not return HTTP 204")
            check_login(port, password)
    finally:
        allowlist.unlink()


def check_serve(binary, data, keys, env, password):
    # Supervise registry inside Bubblewrap so SIGTERM reaches the server,
    # rather than terminating Bubblewrap's PID namespace supervisor.
    subprocess.run(
        (*ISOLATE, "bwrap", "--die-with-parent", "--unshare-pid", "--unshare-ipc", "--new-session",
         "--cap-add", "CAP_NET_ADMIN", "--cap-add", "CAP_SETPCAP", "--tmpfs", "/",
         "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
         "--ro-bind", "/usr", "/usr", "--ro-bind", "/bin", "/bin", "--ro-bind", "/lib", "/lib",
         "--ro-bind-try", "/lib64", "/lib64", "--ro-bind-try", "/sbin", "/sbin",
         "--ro-bind-try", "/etc/passwd", "/etc/passwd",
         "--ro-bind", Path(__file__).resolve().parent, "/release", "--ro-bind", binary, "/registry",
         "--bind", data, "/data", "--bind", keys, "/keys", "--chdir", "/data",
         "--", "/usr/bin/python3", "-IB", "-c",
         "import sys; sys.path.insert(0, '/release'); from drill import serve_fixture; serve_fixture()"),
        env=env, input=password, text=True, check=True, timeout=45,
    )


def check_sandbox_refusals(candidate, root, env):
    data = root / "outside-sandbox"
    data.mkdir(mode=0o700)
    # The release binary is static. Expose no host tools or files besides the
    # executable and the empty fixture; only /data is writable.
    migrate = (
        "bwrap", "--die-with-parent", "--unshare-pid", "--unshare-ipc", "--new-session",
        "--tmpfs", "/", "--proc", "/proc", "--remount-ro", "/proc",
        "--ro-bind", candidate, "/registry", "--bind", data, "/data",
        "--remount-ro", "/", "--chdir", "/data", "--setenv", "PATH", "/no-tools",
        "--", "/registry", "migrate",
    )
    probes = (
        # Exercise a network namespace owned by a different user namespace
        # without giving the candidate a route to the host network.
        ("network namespace owned by another user namespace",
         ("unshare", "--user", "--map-root-user", "--net", "--",
          "unshare", "--user", "--map-root-user", "--", *migrate),
         NAMESPACE_ERROR),
        ("missing nft", (*ISOLATE, *migrate),
         b"install egress firewall"),
    )
    for label, command, diagnostic in probes:
        result = subprocess.run(
            command, env={**env, "REGISTRY_DATA_DIR": "/data"},
            stdin=subprocess.DEVNULL, capture_output=True, timeout=15,
        )
        if (result.returncode != 1 or SANDBOX_ERROR not in result.stderr
                or diagnostic not in result.stderr or any(data.iterdir())):
            raise ValueError(f"candidate did not reject migrate ({label}) before touching data")
        print(f"Fail-closed: migrate refused ({label}) before touching data.", flush=True)


def drill(previous, candidate, launcher, root):
    data, snapshot, rollback = (root / name for name in ("active", "snapshot", "restored"))
    keys = root / "keys"
    data.mkdir(mode=0o700)
    keys.mkdir(mode=0o700)
    env = {
        "PATH": SYSTEM_PATH, "HOME": "/data", "REGISTRY_DATABASE_DRIVER": "sqlite",
        "REGISTRY_CANONICAL_ORIGIN": f"https://{HOST}",
        "REGISTRY_ASSET_ORIGIN": "https://assets-release.invalid",
        "REGISTRY_TRUSTED_PROXIES": "127.0.0.1",
    }

    def launch(binary, command):
        return (*ISOLATE, "/bin/sh", launcher, binary, data, keys, command)

    password = secrets.token_urlsafe(32)
    check_sandbox_refusals(candidate, root, env)
    subprocess.run(launch(previous, "init-master-key"), env=env, check=True, timeout=30)
    subprocess.run(launch(previous, "migrate"), env=env, check=True, timeout=60)
    bootstrap(launch(previous, "bootstrap-admin"), env, password)
    check_serve(previous, data, keys, env, password)
    before = installation(data)
    shutil.copytree(data, snapshot)
    if installation(snapshot) != before:
        raise ValueError("stopped-installation snapshot differs from baseline")

    subprocess.run(launch(candidate, "migrate"), env=env, check=True, timeout=60)
    check_serve(candidate, data, keys, env, password)
    after = installation(data)
    if after[0] != before[0] or after[1] < before[1] or after[2] != before[2] + 1:
        raise ValueError("upgrade did not preserve the installation and add the fixture session")
    print(f"Upgrade: schema {before[1]} -> {after[1]}, readiness and login verified.", flush=True)
    if after[1] > before[1]:
        result = subprocess.run(
            launch(previous, "serve"), env=env, capture_output=True, timeout=15,
        )
        if result.returncode != 1 or SCHEMA_ERROR not in result.stderr:
            raise ValueError("old server did not reject the upgraded schema as expected")
        print("Previous server refused the upgraded schema.", flush=True)

    shutil.copytree(snapshot, rollback)
    if installation(rollback) != before:
        raise ValueError("rollback retained post-snapshot changes or lost baseline state")
    check_serve(previous, rollback, keys, env, password)
    if installation(data) != after:
        raise ValueError("rollback altered the upgraded installation")
    print(f"Rollback: schema {before[1]}, readiness and login verified; upgraded data preserved separately.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--public-key", type=Path, required=True)
    parser.add_argument("previous", type=Path)
    parser.add_argument("candidate", type=Path)
    args = parser.parse_args()
    arch = {"x86_64": "amd64", "aarch64": "arm64"}.get(platform.machine())
    if platform.system() != "Linux" or not arch:
        parser.error("the drill requires Linux amd64 or arm64")
    try:
        previous, candidate = args.previous.resolve(), args.candidate.resolve()
        verify(previous, args.public_key)
        if "registry-sandbox.sh" not in verify(candidate, args.public_key):
            raise ValueError("candidate bundle must include the signed sandbox launcher")
        binary = f"registry-linux-{arch}"
        sources = [json.loads((bundle / "build.json").read_bytes()).get("source_sha256")
                   for bundle in (previous, candidate)]
        if None in sources or sources[0] == sources[1]:
            raise ValueError("provide bundles built from distinct previous and candidate sources")
        with tempfile.TemporaryDirectory(prefix="registry-release-drill-") as root:
            drill(previous / binary, candidate / binary, candidate / "registry-sandbox.sh", Path(root).resolve())
    except (OSError, ValueError, sqlite3.Error, subprocess.SubprocessError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
