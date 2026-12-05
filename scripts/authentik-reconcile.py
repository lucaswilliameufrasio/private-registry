#!/usr/bin/env python3
"""Submit one authoritative Authentik 2026.8 snapshot to private-registry."""

import argparse
import datetime
import http.client
import json
import multiprocessing
import os
import re
import signal
import ssl
import stat
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid


MAX_USERS = 5000
MAX_REPLY = 4 << 20
RECONCILIATION = "/api/v1/scim/reconciliation"
USER_UID = re.compile(r"[0-9a-f]{64}")


class Unavailable(Exception):
    pass


class Incomplete(Exception):
    pass


def stop_reconciliation(_signal, _frame):
    raise SystemExit(1)


def write_worker_result(output, operation, args):
    try:
        result = json.dumps(operation(*args), separators=(",", ":")).encode()
        if len(result) > MAX_REPLY:
            raise Incomplete()
        output.write(result)
        output.flush()
    except Incomplete:
        sys.exit(2)
    except (Unavailable, OSError):
        sys.exit(1)


def run_until(deadline, operation, *args):
    if time.monotonic() >= deadline:
        raise Unavailable()
    # A native resolver call may not return to Python to handle an alarm.
    # A file lets the worker finish without blocking on a full IPC pipe.
    with tempfile.TemporaryFile() as output:
        worker = multiprocessing.get_context("fork").Process(
            target=write_worker_result, args=(output, operation, args),
        )
        try:
            # Publish the worker PID before acting on a shutdown signal.
            mask = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGINT, signal.SIGTERM})
            try:
                worker.start()
            finally:
                signal.pthread_sigmask(signal.SIG_SETMASK, mask)
            worker.join(max(0, deadline - time.monotonic()))
            if time.monotonic() >= deadline:
                raise Unavailable()
            if worker.exitcode == 2:
                raise Incomplete()
            if worker.exitcode != 0:
                raise Unavailable()
            output.seek(0)
            return decode_reply(output.read(MAX_REPLY + 1))
        finally:
            if worker.pid is not None:
                if worker.exitcode is None:
                    worker.kill()
                worker.join()
            worker.close()


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def utc_now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="milliseconds")


def origin(value):
    parsed = urllib.parse.urlsplit(value)
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
            or parsed.path not in ("", "/") or parsed.query or parsed.fragment):
        raise argparse.ArgumentTypeError("expected an HTTPS origin")
    return f"https://{parsed.netloc}"


def read_token(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as source:
        metadata = os.fstat(source.fileno())
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.geteuid() or metadata.st_mode & 0o077:
            raise Incomplete()
        token = source.read(257).strip()
    if not (32 <= len(token) <= 256) or any(not 33 <= byte <= 126 for byte in token):
        raise Incomplete()
    return token.decode("ascii")


class HTTPS:
    def __init__(self, base, token, ca, deadline):
        self.base = base
        self.token = token
        self.deadline = deadline
        self.opener = urllib.request.build_opener(
            NoRedirect(), urllib.request.ProxyHandler({}),
            urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=ca)),
        )

    def request(self, path, method="GET", value=None):
        payload = None if value is None else json.dumps(value, separators=(",", ":")).encode()
        if payload is not None and len(payload) > MAX_REPLY:
            raise Incomplete()
        request = urllib.request.Request(
            self.base + path, method=method, data=payload,
            headers={"Authorization": "Bearer " + self.token, "Content-Type": "application/json"},
        )
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise Unavailable()
        try:
            with self.opener.open(request, timeout=min(10, remaining)) as response:
                if response.status == 204 and method != "GET":
                    return None
                if response.status != 200 or method != "GET":
                    raise Unavailable()
                body = response.read(MAX_REPLY + 1)
        except (urllib.error.URLError, http.client.HTTPException, OSError) as error:
            raise Unavailable() from error
        value = decode_reply(body)
        if not isinstance(value, dict):
            raise Incomplete()
        return value


class RegistryHTTPS(HTTPS):
    def request(self, path, method="GET", value=None):
        return run_until(self.deadline, super().request, path, method, value)


def decode_reply(body):
    if len(body) > MAX_REPLY:
        raise Incomplete()
    try:
        return json.loads(body)
    except (UnicodeError, ValueError, RecursionError) as error:
        raise Incomplete() from error


def collect(source, group_ids):
    groups = []
    user_ids = set()
    for group_id in group_ids:
        group = source.request(f"/api/v3/core/groups/{group_id}/?include_users=false")
        if (group.get("pk") != group_id or group.get("parents") != [] or group.get("children") != []
                or not isinstance(group.get("name"), str) or not group["name"]
                or not isinstance(group.get("users"), list)):
            raise Incomplete()
        members = group["users"]
        if len(members) > MAX_USERS or any(type(user_id) is not int or user_id < 1 for user_id in members):
            raise Incomplete()
        groups.append((group_id, group["name"], sorted(set(members))))
        user_ids.update(members)
        if len(user_ids) > MAX_USERS:
            raise Incomplete()

    users = {}
    subjects = set()
    for user_id in sorted(user_ids):
        user = source.request(f"/api/v3/core/users/{user_id}/?include_groups=false")
        if user.get("pk") != user_id or not isinstance(user.get("type"), str):
            raise Incomplete()
        if user["type"] in {"service_account", "internal_service_account"}:
            continue
        if (not isinstance(user.get("uid"), str) or not USER_UID.fullmatch(user["uid"])
                or user["uid"] in subjects or type(user.get("is_active")) is not bool
                or not isinstance(user.get("username"), str) or not user["username"]
                or not isinstance(user.get("name"), str)):
            raise Incomplete()
        subjects.add(user["uid"])
        users[user_id] = {
            "externalId": user["uid"], "userName": user["username"],
            "displayName": user["name"] or user["username"], "active": user["is_active"],
        }

    return {
        "users": sorted(users.values(), key=lambda user: user["externalId"]),
        "groups": [
            {"externalId": group_id, "displayName": name, "members": [
                {"value": users[user_id]["externalId"]} for user_id in members if user_id in users
            ]}
            for group_id, name, members in groups
        ],
    }


def stable_snapshot(source, groups, revision, observed):
    snapshot = collect(source, groups)
    if snapshot != collect(source, groups):
        raise Incomplete()
    snapshot.update(revision=revision, observed_at=observed)
    return snapshot


def reconcile(source, registry, groups):
    health = registry.request(RECONCILIATION)
    revision = health.get("revision")
    if type(revision) is not int or revision < 0:
        raise Incomplete()
    observed = utc_now()
    try:
        snapshot = run_until(source.deadline, stable_snapshot, source, groups, revision, observed)
    except (Unavailable, Incomplete) as error:
        registry.request(RECONCILIATION, "POST", {
            "revision": revision, "observed_at": observed,
            "code": "source_unavailable" if isinstance(error, Unavailable) else "snapshot_incomplete",
        })
        raise
    registry.request(RECONCILIATION, "PUT", snapshot)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--authentik", required=True, type=origin)
    parser.add_argument("--registry", required=True, type=origin)
    parser.add_argument("--authentik-token-file", required=True)
    parser.add_argument("--snapshot-token-file", required=True)
    parser.add_argument("--authentik-ca-file")
    parser.add_argument("--registry-ca-file")
    parser.add_argument("--group", required=True, action="append", type=uuid.UUID)
    args = parser.parse_args()
    groups = sorted({str(group) for group in args.group})
    if len(groups) != len(args.group) or len(groups) > 100:
        parser.error("expected 1–100 distinct group UUIDs")
    try:
        now = time.monotonic()
        source = HTTPS(args.authentik, read_token(args.authentik_token_file), args.authentik_ca_file, now + 75)
        registry = RegistryHTTPS(args.registry, read_token(args.snapshot_token_file), args.registry_ca_file, now + 90)
        reconcile(source, registry, groups)
    except (Unavailable, Incomplete, OSError, ValueError, AttributeError):
        print("Authentik reconciliation did not complete; inspect registry directory health and retry from a fresh revision.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, stop_reconciliation)
    sys.exit(main())
