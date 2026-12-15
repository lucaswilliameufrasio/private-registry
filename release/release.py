#!/usr/bin/env python3
"""Prepare and verify an offline Private Registry release bundle."""

import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import tarfile
import tempfile
from urllib.parse import quote
import zlib


ROOT = Path(__file__).resolve().parents[1]
SOURCE_PATHS = ("go.mod", "go.sum", "LICENSE", "cmd/registry", "cmd/registryctl", "internal",
                "scripts/registry-sandbox.sh")
ARCHES = ("amd64", "arm64")
ALPINE_ARCH = {"amd64": "x86_64", "arm64": "aarch64"}
ELF_MACHINE = {"amd64": 62, "arm64": 183}
PROGRAMS = ("registry", "registryctl")
BINARIES = tuple(f"{program}-linux-{arch}" for arch in ARCHES for program in PROGRAMS)
LEGACY_FILES = (*BINARIES, "private-registry.oci.tar", "sbom.cdx.json",
                "build.json", "NOTES.md", "UPDATE-POLICY.md", "LICENSE")
FILES = sorted((*LEGACY_FILES, "LOCAL.md", "registry-sandbox.sh"))
OCI = "application/vnd.oci."
VERSION = re.compile(
    r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
)


def run(*args, **kwargs):
    return subprocess.run(args, check=True, **kwargs)


def git(*args):
    return run("git", "-C", ROOT, *args, stdout=subprocess.PIPE).stdout


def json_bytes(data):
    return (json.dumps(data, sort_keys=True, indent=2) + "\n").encode()


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def build_input(name):
    parts = Path(name).parts
    return (
        not any(part.startswith(".") or part == "testdata" for part in parts)
        and not name.endswith("_test.go")
        and not name.startswith("internal/spikes/")
    )


def snapshot(source, revision):
    head = git("rev-parse", "--verify", "--end-of-options", f"{revision or 'HEAD'}^{{commit}}").decode().strip()
    if revision:
        names = git("ls-tree", "--name-only", "-r", "-z", head, "--", *SOURCE_PATHS)
    else:
        names = git("ls-files", "-z", "--cached", "--others", "--exclude-standard", "--", *SOURCE_PATHS)
    paths = {os.fsdecode(name) for name in names.split(b"\0") if name and build_input(os.fsdecode(name))}
    if revision:
        with tempfile.TemporaryFile() as archive:
            run("git", "-C", ROOT, "archive", head, "--", *sorted(paths), stdout=archive)
            archive.seek(0)
            with tarfile.open(fileobj=archive) as files:
                files.extractall(source, filter="data", members=(
                    member for member in files if member.isfile() and member.name in paths
                ))
        if any(not (source / path).is_file() for path in paths):
            raise ValueError("revision contains an unsupported source file")
    else:
        for name in sorted(paths):
            original = ROOT / name
            if original.resolve() != original:
                raise ValueError(f"symlink in build inputs: {name}")
            if not original.exists():  # Tracked file deleted in the worktree.
                continue
            if not original.is_file():
                raise ValueError(f"non-regular build input: {name}")
            target = source / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(original, target)
    inventory = {name: digest(source / name) for name in paths if (source / name).is_file()}
    return head, hashlib.sha256(json_bytes(inventory)).hexdigest()


def builds(source, output, options, home):
    toolchain = re.search(r"^toolchain (go\S+)$", (source / "go.mod").read_text(), re.M)
    if not toolchain:
        raise ValueError("go.mod must pin a toolchain")
    env = {
        "PATH": os.defpath,
        "HOME": str(home),
        "GOTOOLCHAIN": "local", "GOENV": "off", "GOWORK": "off",
        "GOMODCACHE": str(options.module_cache.resolve(strict=True)),
        "GOCACHE": str(options.build_cache.resolve()),
        "GOPROXY": "off", "GOSUMDB": "off", "GOTELEMETRY": "off",
        "CGO_ENABLED": "0", "GOOS": "linux", "GOAMD64": "v1", "GOARM64": "v8.0",
    }
    go = shutil.which("go")
    if not go:
        raise ValueError("Go toolchain not found on PATH")
    go = str(Path(go).resolve())
    version = run(go, "env", "GOVERSION", env=env, cwd=source, stdout=subprocess.PIPE).stdout.decode().strip()
    if version != toolchain[1]:
        raise ValueError(f"expected {toolchain[1]} from go.mod, found {version}")
    info = {}
    for arch in ARCHES:
        for program in PROGRAMS:
            name = f"{program}-linux-{arch}"
            binary = output / name
            run(go, "build", "-p=2", "-mod=readonly", "-trimpath", "-buildvcs=false",
                "-ldflags=-buildid=", "-o", binary, f"./cmd/{program}",
                env={**env, "GOARCH": arch}, cwd=source)
            info[name] = json.loads(run(go, "version", "-m", "-json", binary, env=env, cwd=source,
                                        stdout=subprocess.PIPE).stdout)
    return version, info


def add_file(archive, name, path, mode=0o644):
    entry = tarfile.TarInfo(name)
    entry.size = path.stat().st_size
    entry.mode = mode
    with path.open("rb") as stream:
        archive.addfile(entry, stream)


def descriptor(path, media_type):
    return {"mediaType": media_type, "size": path.stat().st_size, "digest": "sha256:" + digest(path)}


def runtime_packages(path, arch):
    # Treat the rootfs as a trusted, locally supplied build input. Check that
    # each platform actually supplies nft and its Alpine runtime.
    with tarfile.open(path, "r:") as archive:
        members = {member.name.removeprefix("./"): member for member in archive}
        nft = members.get("usr/sbin/nft")
        loader = members.get(f"lib/ld-musl-{ALPINE_ARCH[arch]}.so.1")
        database = members.get("lib/apk/db/installed")
        if not nft or not nft.isfile() or not nft.mode & 0o111 or not loader or not database or not database.isfile():
            raise ValueError(f"{arch} runtime requires Alpine nft, musl loader and apk inventory")
        with archive.extractfile(nft) as stream:
            header = stream.read(20)
        if header[:6] != b"\x7fELF\x02\x01" or int.from_bytes(header[18:20], "little") != ELF_MACHINE[arch]:
            raise ValueError(f"wrong ELF architecture for {arch} nft")
        with archive.extractfile(database) as stream:
            inventory = stream.read().decode()

    packages = {}
    for record in inventory.strip().split("\n\n"):
        fields = dict(line.split(":", 1) for line in record.splitlines() if line[1:2] == ":")
        name, version, package_arch = (fields.get(key) for key in ("P", "V", "A"))
        if not name or not version or package_arch not in (ALPINE_ARCH[arch], "noarch") or name in packages:
            raise ValueError(f"invalid package inventory for {arch} runtime")
        packages[name] = version
    if "nftables" not in packages or "musl" not in packages:
        raise ValueError(f"{arch} runtime inventory must include nftables and musl")
    return packages


def compress_layer(layer, compressed):
    with compressed.open("wb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as stream:
        with layer.open("rb") as source:
            shutil.copyfileobj(source, stream)


def image(output, staging, metadata, runtimes):
    blobs = staging / "blobs" / "sha256"
    blobs.mkdir(parents=True)

    def store(path, media_type):
        entry = descriptor(path, OCI + media_type)
        path.replace(blobs / entry["digest"].removeprefix("sha256:"))
        return entry

    def store_json(data, media_type):
        path = staging / "json"
        path.write_bytes(json_bytes(data))
        return store(path, media_type)

    manifests = []
    for arch in ARCHES:
        layer = staging / "layer.tar"
        with tarfile.open(layer, "w", format=tarfile.USTAR_FORMAT) as archive:
            for name, mode in (("data", 0o700), ("keys", 0o700), ("tmp", 0o1777)):
                entry = tarfile.TarInfo(name)
                entry.type = tarfile.DIRTYPE
                entry.mode = mode
                archive.addfile(entry)
            # The minimal apk rootfs does not include the operator account.
            for name, contents in (
                ("etc/passwd", b"root:x:0:0:Registry:/data:/bin/sh\n"),
                ("etc/group", b"root:x:0:\n"),
            ):
                entry = tarfile.TarInfo(name)
                entry.size = len(contents)
                archive.addfile(entry, io.BytesIO(contents))
            for program in PROGRAMS:
                add_file(archive, f"usr/bin/{program}", output / f"{program}-linux-{arch}", 0o755)
            add_file(archive, "usr/share/licenses/private-registry/LICENSE", output / "LICENSE")
        compressed = staging / "layer.tar.gz"
        compress_layer(layer, compressed)
        runtime = staging / "runtime.tar.gz"
        compress_layer(runtimes[arch], runtime)
        platform = {"os": "linux", "architecture": arch}
        config = store_json({
            **platform,
            "rootfs": {"type": "layers", "diff_ids": [
                "sha256:" + metadata["runtime"][arch]["sha256"], "sha256:" + digest(layer),
            ]},
            "config": {
                "User": "0:0",
                "Entrypoint": ["/usr/bin/registry"],
                "Cmd": ["serve"],
                "Env": ["PATH=/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/data",
                        "REGISTRY_DATA_DIR=/data", "REGISTRY_MASTER_KEY_FILE=/keys/master.key"],
                "Labels": {
                    "org.opencontainers.image.version": metadata["version"],
                    "org.opencontainers.image.revision": metadata["base_commit"],
                    "io.private-registry.source-sha256": metadata["source_sha256"],
                },
            },
        }, "image.config.v1+json")
        manifest = store_json({
            "schemaVersion": 2, "mediaType": OCI + "image.manifest.v1+json",
            "config": config, "layers": [
                store(runtime, "image.layer.v1.tar+gzip"), store(compressed, "image.layer.v1.tar+gzip"),
            ],
        }, "image.manifest.v1+json")
        manifests.append({**manifest, "platform": platform})
        layer.unlink()
    (staging / "oci-layout").write_bytes(json_bytes({"imageLayoutVersion": "1.0.0"}))
    (staging / "index.json").write_bytes(json_bytes({
        "schemaVersion": 2, "mediaType": OCI + "image.index.v1+json", "manifests": manifests,
    }))
    with tarfile.open(output / "private-registry.oci.tar", "w", format=tarfile.USTAR_FORMAT) as archive:
        for path in sorted(staging.rglob("*")):
            if path.is_file():
                add_file(archive, path.relative_to(staging).as_posix(), path)


def sbom(output, version, toolchain, info, runtime):
    product = {"type": "application", "name": "private-registry", "version": version, "bom-ref": "release"}
    modules = {}
    executables = []
    edges = []
    for name, build in sorted(info.items()):
        executables.append({
            "type": "application", "name": name, "version": version, "bom-ref": name,
            "hashes": [{"alg": "SHA-256", "content": digest(output / name)}],
        })
        refs = {"go-stdlib"}
        for module in build.get("Deps") or []:
            dependency = module.get("Replace") or module
            path, module_version = dependency["Path"], dependency["Version"]
            if not module_version or module_version == "(devel)":
                raise ValueError(f"unversioned linked dependency: {path}")
            ref = f"pkg:golang/{quote(path)}@{quote(module_version, safe='')}"
            modules[ref] = {"type": "library", "name": path, "version": module_version,
                            "purl": ref, "bom-ref": ref}
            refs.add(ref)
        edges.append({"ref": name, "dependsOn": sorted(refs)})
    stdlib = {"type": "library", "name": "Go standard library", "version": toolchain, "bom-ref": "go-stdlib"}
    image_components = []
    package_components = []
    release_components = list(info)
    for arch, base in runtime.items():
        name = f"private-registry-image-linux-{arch}"
        image_components.append({"type": "container", "name": name, "version": version, "bom-ref": name})
        release_components.append(name)
        refs = [f"{program}-linux-{arch}" for program in PROGRAMS]
        for package, package_version in sorted(base["packages"].items()):
            ref = f"pkg:apk/alpine/{package}@{quote(package_version, safe='')}?arch={ALPINE_ARCH[arch]}"
            package_components.append({"type": "library", "name": package, "version": package_version,
                                       "purl": ref, "bom-ref": ref})
            refs.append(ref)
        edges.append({"ref": name, "dependsOn": sorted(refs)})
    (output / "sbom.cdx.json").write_bytes(json_bytes({
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "metadata": {"component": product},
        "components": [*executables, stdlib, *(modules[ref] for ref in sorted(modules)),
                       *image_components, *package_components],
        "dependencies": [{"ref": "release", "dependsOn": sorted(release_components)}, *edges],
    }))


def key_operation(key, manifest, signature, verify=False):
    public_der = run("openssl", "pkey", *(["-pubin"] if verify else []),
                     "-in", key, "-pubout", "-outform", "DER", stdout=subprocess.PIPE).stdout
    # Ed25519 SubjectPublicKeyInfo: algorithm OID 1.3.101.112, 32-byte key.
    if len(public_der) != 44 or not public_der.startswith(bytes.fromhex("302a300506032b6570032100")):
        raise ValueError("an Ed25519 key is required")
    mode = ["-verify", "-pubin", "-sigfile", signature] if verify else ["-sign", "-out", signature]
    run("openssl", "pkeyutl", *mode, "-rawin", "-inkey", key, "-in", manifest)


def prepare(options):
    version = VERSION.fullmatch(options.version)
    if not version or any(
        part.isdigit() and len(part) > 1 and part.startswith("0")
        for part in (version[4] or "").split(".")
    ):
        raise ValueError("version must be SemVer without a leading v")
    notes = options.notes.read_bytes()
    if not notes.splitlines() or notes.splitlines()[0] != f"# {options.version}".encode():
        raise ValueError("release notes must start with '# VERSION'")
    output = options.output.absolute()
    output.mkdir()
    complete = False
    try:
        with tempfile.TemporaryDirectory(prefix=".release-", dir=output.parent) as work:
            staging = Path(work)
            source = staging / "source"
            source.mkdir()
            home = staging / "home"
            home.mkdir()
            commit, source_hash = snapshot(source, options.revision)
            runtimes = {}
            runtime = {}
            for arch, path in (("amd64", options.runtime_amd64), ("arm64", options.runtime_arm64)):
                staged = staging / f"{arch}-runtime.tar"
                shutil.copyfile(path, staged)
                runtimes[arch] = staged
                runtime[arch] = {"sha256": digest(staged), "packages": runtime_packages(staged, arch)}
            toolchain, info = builds(source, output, options, home)
            metadata = {"version": options.version, "base_commit": commit, "source_sha256": source_hash,
                        "source_mode": "revision" if options.revision else "worktree", "go": toolchain,
                         "python": platform.python_version(), "zlib": zlib.ZLIB_RUNTIME_VERSION,
                         "runtime": runtime}
            (output / "build.json").write_bytes(json_bytes(metadata))
            (output / "NOTES.md").write_bytes(notes)
            shutil.copyfile(ROOT / "release/UPDATE-POLICY.md", output / "UPDATE-POLICY.md")
            launcher = source / "scripts/registry-sandbox.sh"
            if launcher.is_file():
                shutil.copyfile(ROOT / "release/LOCAL.md", output / "LOCAL.md")
                shutil.copyfile(launcher, output / "registry-sandbox.sh")
                bundle_files = FILES
            elif options.revision:
                # Historical revisions predating the sandbox are usable only
                # as baselines. Never pair their binary with today's launcher.
                bundle_files = sorted(LEGACY_FILES)
            else:
                raise ValueError("worktree release requires the registry sandbox launcher")
            if (source / "LICENSE").is_file():
                shutil.copyfile(source / "LICENSE", output / "LICENSE")
            else:
                (output / "LICENSE").write_text("No LICENSE in source snapshot. Local rehearsal only.\n")
            image(output, staging / "oci", metadata, runtimes)
            sbom(output, options.version, toolchain, info, runtime)
            manifest = output / "SHA256SUMS"
            manifest.write_text("".join(f"{digest(output / name)}  {name}\n" for name in bundle_files), encoding="ascii")
            key_operation(options.signing_key, manifest, output / "SHA256SUMS.sig")
        complete = True
    finally:
        if not complete:
            shutil.rmtree(output)


def verify(bundle, public_key):
    manifest = bundle / "SHA256SUMS"
    key_operation(public_key, manifest, bundle / "SHA256SUMS.sig", verify=True)
    lines = manifest.read_text(encoding="ascii").splitlines()
    files = FILES
    if len(lines) == len(LEGACY_FILES):
        files = sorted(LEGACY_FILES)
    if len(lines) != len(files):
        raise ValueError("unexpected number of entries in SHA256SUMS")
    for line, name in zip(lines, files, strict=True):
        expected = re.fullmatch(r"([a-f0-9]{64})  " + re.escape(name), line)
        if not expected:
            raise ValueError(f"invalid manifest entry for {name}")
        path = bundle / name
        if not path.is_file() or path.is_symlink() or digest(path) != expected[1]:
            raise ValueError(f"missing or modified artifact: {name}")
    print("Bundle signature and SHA-256 hashes verified.", flush=True)
    return files


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    build = commands.add_parser("prepare")
    build.add_argument("--version", required=True)
    build.add_argument("--revision", help="local Git commit; default: current worktree sources")
    build.add_argument("--notes", type=Path, required=True)
    build.add_argument("--module-cache", type=Path, required=True)
    build.add_argument("--build-cache", type=Path, required=True)
    build.add_argument("--runtime-amd64", type=Path, required=True, help="trusted Alpine amd64 runtime tar (uncompressed)")
    build.add_argument("--runtime-arm64", type=Path, required=True, help="trusted Alpine arm64 runtime tar (uncompressed)")
    build.add_argument("--signing-key", type=Path, required=True)
    build.add_argument("output", type=Path, help="new output directory")
    check = commands.add_parser("verify")
    check.add_argument("--public-key", type=Path, required=True)
    check.add_argument("bundle", type=Path)
    options = parser.parse_args()
    try:
        if options.command == "prepare":
            prepare(options)
        else:
            verify(options.bundle, options.public_key)
    except (OSError, ValueError, tarfile.TarError, subprocess.SubprocessError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
