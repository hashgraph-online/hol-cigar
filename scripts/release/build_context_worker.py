#!/usr/bin/env python3
"""Build and execute one source-bound native context worker; never publish.

Run this on the target platform (Linux builds use the corresponding PyPA image).
The output is create-new. A release needs two independent matching builds and
installed SDK qualification in addition to this worker receipt.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import sysconfig
import time
import threading
import math

import context_native_sources
import evidence_workspace
import context_platforms
import context_sdk_inputs
from release_lib import ReleaseError, canonical_json_bytes, reject_evidence_directory

ROOT = Path(__file__).resolve().parents[2]


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def host_matches(identity: str) -> bool:
    system, machine, *libc = identity.split("-")
    actual_system = {"Darwin": "darwin", "Linux": "linux", "Windows": "win32"}.get(
        platform.system()
    )
    actual_machine = {"amd64": "x64", "x86_64": "x64", "aarch64": "arm64"}.get(
        platform.machine().lower(), platform.machine().lower()
    )
    if (system, machine) != (actual_system, actual_machine):
        return False
    if not libc:
        return True
    glibc = platform.libc_ver()[0].lower() == "glibc"
    musl = "musl" in " ".join(
        str(sysconfig.get_config_var(key) or "")
        for key in ("MULTIARCH", "HOST_GNU_TYPE", "SOABI")
    )
    return glibc if libc == ["gnu"] else musl


# Logical per-stream capture limits, not a universal native-output quota.
COMMAND_CAPTURE_LIMIT = 4 * 1024 * 1024
RETAINED_COMMAND_OWNERS = []


def run_bounded_command(
    command,
    *,
    cwd,
    env,
    logs,
    name,
    input_bytes=None,
    timeout=1800,
    cleanup_seconds=5,
    stdout_limit=COMMAND_CAPTURE_LIMIT,
    stderr_limit=COMMAND_CAPTURE_LIMIT,
):
    """Stream bounded captures; inherit the external owner's process group.

    Reader threads own their streams until EOF. Descendant-held pipes may remain
    unresolved after cleanup; retain their real owners rather than block closing
    a stream concurrently with a read. The external group owner disposes them.
    """
    started = time.monotonic()
    end = started + timeout
    failure_end = None
    primary = None
    cleanup_errors = []
    process = None
    lock = threading.Lock()
    changed = threading.Event()
    stop = threading.Event()
    readers = []
    writer = None
    streams = []
    files = []
    sizes = [0, 0]
    hashes = [hashlib.sha256(), hashlib.sha256()]
    returned = bytearray()
    code = None

    def fail(error):
        nonlocal primary, failure_end
        with lock:
            if primary is None:
                primary = error
                failure_end = min(
                    end + cleanup_seconds, time.monotonic() + cleanup_seconds
                )
            stop.set()
        changed.set()

    def check():
        if time.monotonic() >= end:
            raise TimeoutError("CommandTimeout")

    def retain(owner):
        with lock:
            RETAINED_COMMAND_OWNERS.append(owner)

    def release(owner):
        with lock:
            for index, retained in enumerate(RETAINED_COMMAND_OWNERS):
                if retained is owner:
                    del RETAINED_COMMAND_OWNERS[index]
                    break

    def read_stream(index, stream, target, limit):
        try:
            while True:
                chunk = stream.read(65536)
                if not chunk:
                    break
                overflow = False
                with lock:
                    if stop.is_set():
                        continue  # Drain without further publication after failure.
                    admitted = chunk[: max(0, limit - sizes[index])]
                    if admitted:
                        pending = memoryview(admitted)
                        while pending:
                            written = target.write(pending)
                            if written is None or written <= 0:
                                raise OSError("CommandLogWrite")
                            accepted = pending[:written]
                            sizes[index] += written
                            hashes[index].update(accepted)
                            if index == 0:
                                returned.extend(accepted)
                            pending = pending[written:]
                    overflow = len(admitted) != len(chunk)
                if overflow:
                    fail("StdoutOverflow" if index == 0 else "StderrOverflow")
        except BaseException as error:
            fail(type(error).__name__)
        finally:
            for owned in (stream, target):
                try:
                    owned.close()
                except BaseException as error:
                    fail(type(error).__name__)
                if owned.closed:
                    release(owned)
            release(threading.current_thread())
            changed.set()

    def write_input(stream):
        try:
            view = memoryview(input_bytes)
            for offset in range(0, len(view), 65536):
                if stop.is_set():
                    break
                pending = view[offset : offset + 65536]
                while pending and not stop.is_set():
                    written = stream.write(pending)
                    if written is None or written <= 0:
                        raise OSError("CommandInputWrite")
                    pending = pending[written:]
        except BrokenPipeError:
            pass  # communicate() historically ignores a child closing stdin.
        except BaseException as error:
            fail(type(error).__name__)
        finally:
            try:
                stream.close()
            except BaseException as error:
                fail(type(error).__name__)
            if stream.closed:
                release(stream)
            release(threading.current_thread())
            changed.set()

    try:
        if any(
            type(value) is not int or not 1 <= value <= COMMAND_CAPTURE_LIMIT
            for value in (stdout_limit, stderr_limit)
        ):
            raise ValueError("CommandCaptureLimits")
        if (
            type(timeout) not in (int, float)
            or not 0 < timeout <= 1800
            or not math.isfinite(timeout)
        ):
            raise ValueError("CommandTimeoutProfile")
        if (
            type(cleanup_seconds) not in (int, float)
            or not 0 < cleanup_seconds <= 5
            or not math.isfinite(cleanup_seconds)
        ):
            raise ValueError("CommandCleanupProfile")
        if input_bytes is not None and type(input_bytes) is not bytes:
            raise TypeError("CommandInputBytes")
        check()
        for suffix in ("stdout", "stderr"):
            target = (logs / f"{name}.{suffix}").open("xb", buffering=0)
            files.append(target)
            retain(target)
            check()
        process = subprocess.Popen(
            [str(item) for item in command],
            cwd=cwd,
            env=env,
            stdin=subprocess.PIPE if input_bytes is not None else None,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0,
        )  # No private session/group: compatible with the external group owner.
        retain(process)
        streams = [process.stdout, process.stderr]
        for stream in streams:
            retain(stream)
        for index, stream in enumerate(streams):
            thread = threading.Thread(
                target=read_stream,
                args=(index, stream, files[index], (stdout_limit, stderr_limit)[index]),
                daemon=True,
            )
            retain(thread)
            readers.append(thread)
            thread.start()
        if input_bytes is not None:
            retain(process.stdin)
            writer = threading.Thread(
                target=write_input, args=(process.stdin,), daemon=True
            )
            retain(writer)
            writer.start()
        while True:
            check()
            with lock:
                failed = primary is not None
            if failed:
                break
            code = process.poll()
            if (
                code is not None
                and all(not t.is_alive() for t in readers)
                and (writer is None or not writer.is_alive())
            ):
                if code:
                    fail("CommandNonzero")
                break
            changed.wait(min(0.02, max(0, end - time.monotonic())))
            changed.clear()
    except BaseException as error:
        fail(type(error).__name__)
    finally:
        # Latch expiry before cleanup; preserve the first error and original end.
        if primary is None and time.monotonic() >= end:
            fail("TimeoutError")
        limit = failure_end if failure_end is not None else end
        if process is not None:
            try:
                if process.poll() is None:
                    process.kill()  # Leader only; outer owner handles descendants.
                code = process.wait(timeout=max(0.001, limit - time.monotonic()))
                release(process)
            except BaseException as error:
                fail(type(error).__name__)
                cleanup_errors.append(type(error).__name__)
            for thread in [*readers, *([writer] if writer is not None else [])]:
                if thread.ident is None:
                    release(thread)  # Failed startup never adopted pipe ownership.
                    continue
                thread.join(timeout=max(0, limit - time.monotonic()))
                if thread.is_alive():
                    cleanup_errors.append("RetainedPipeOwner")
            for index, stream in enumerate(streams):
                if index >= len(readers) or readers[index].ident is None:
                    try:
                        stream.close()
                        release(stream)
                    except BaseException as error:
                        fail(type(error).__name__)
                        cleanup_errors.append(type(error).__name__)
            if input_bytes is not None and (writer is None or writer.ident is None):
                try:
                    process.stdin.close()
                    release(process.stdin)
                except BaseException as error:
                    fail(type(error).__name__)
                    cleanup_errors.append(type(error).__name__)
        # Only files never adopted by a started reader can be closed here.
        unadopted = [
            target
            for index, target in enumerate(files)
            if index >= len(readers) or readers[index].ident is None
        ]
        for target in unadopted:
            try:
                target.close()
                release(target)
            except BaseException as error:
                fail(type(error).__name__)
                cleanup_errors.append(type(error).__name__)
    with lock:
        stop.set()
        receipt = {
            "name": name,
            "argv": [str(item) for item in command],
            "exit_code": code,
            "elapsed_seconds": time.monotonic() - started,
            "stdout_sha256": hashes[0].hexdigest(),
            "stderr_sha256": hashes[1].hexdigest(),
            "captured_bytes": list(sizes),
            "capture_limits": [stdout_limit, stderr_limit],
            "primary_error": primary,
            "cleanup_errors": list(cleanup_errors),
            "command_timeout_seconds": timeout,
            "cleanup_seconds": cleanup_seconds,
            "work_end_seconds": end,
            "first_failure_end_seconds": failure_end,
            "cleanup_complete": not cleanup_errors
            and all(s.closed for s in streams + files)
            and (process is None or process.stdin is None or process.stdin.closed),
            "inherited_process_group": True,
        }
        result = bytes(returned)
    # A publication failure remains an error; never substitute a success receipt.
    try:
        (logs / f"{name}.receipt.json").write_bytes(canonical_json_bytes(receipt))
    except BaseException as error:
        if primary is None:
            primary = type(error).__name__
        receipt["primary_error"] = primary
        receipt["cleanup_errors"].append("ReceiptPublicationFailed")
        receipt["cleanup_complete"] = False
    return result, receipt


def require_package_vendor_directory(path):
    """Securely open each ancestor and check its actual ownership/mode."""
    import stat

    for ancestor in (path, *path.parents):
        fd = evidence_workspace._open_absolute_directory(
            ancestor, create_final=False, private_final=False
        )
        try:
            info = os.fstat(fd)
            sticky_root_parent = (
                ancestor != path
                and info.st_uid == 0
                and bool(info.st_mode & stat.S_ISVTX)
            )
            if (
                not stat.S_ISDIR(info.st_mode)
                or info.st_uid not in (0, os.geteuid())
                or (info.st_mode & 0o022 and not sticky_root_parent)
            ):
                raise evidence_workspace.EvidenceWorkspaceError(
                    "untrusted offline package vendor directory: " + str(ancestor)
                )
        finally:
            os.close(fd)


def package_native_sources(
    run, cargo, root, target_dir, output, releases, *, vendor=None, allow_dirty=False
):
    """Package an unpublished adapter using its genuine Cargo-produced archive.

    The explicit vendor input is copied into a fresh directory source. No index,
    dependency declaration, source lockfile, or produced archive is rewritten.
    Cargo resolves the adapter with the checksum of its actual packaged bytes.
    """
    dirty = ["--allow-dirty"] if allow_dirty else []
    command = [cargo, "package", "--locked", "--no-verify"]
    if vendor is None:
        run(
            "package",
            command
            + [
                "-p",
                context_native_sources.ADAPTER,
                "-p",
                context_native_sources.CONTEXT,
            ]
            + dirty,
        )
        return
    vendor = Path(vendor).absolute()
    for ancestor in (vendor, *vendor.parents):
        if ancestor.is_symlink():
            raise ReleaseError("offline package vendor ancestry contains a link")
    if not vendor.is_dir():
        raise ReleaseError("offline package vendor is not a directory")
    require_package_vendor_directory(vendor)
    run(
        "package-adapter",
        command + ["--offline", "-p", context_native_sources.ADAPTER] + dirty,
    )
    version = releases[context_native_sources.ADAPTER]
    archive = (
        target_dir / "package" / f"{context_native_sources.ADAPTER}-{version}.crate"
    )
    # The existing archive parser rejects traversal, links, special files,
    # duplicate members, >4096 members and >64MiB compressed/expanded payload.
    members = context_native_sources.read_archive(
        archive, f"{context_native_sources.ADAPTER}-{version}"
    )
    if ".cargo-checksum.json" in members or any(":" in name for name in members):
        raise ReleaseError(
            "packaged adapter contains a reserved or drive-qualified path"
        )
    import tomllib

    manifest = tomllib.loads(members["Cargo.toml"].decode())
    if (
        manifest["package"]["name"] != context_native_sources.ADAPTER
        or manifest["package"]["version"] != version
    ):
        raise ReleaseError("packaged adapter identity mismatch")
    overlay = output / "package-vendor"
    overlay.mkdir(mode=0o700)
    records = {}
    total = 0
    count = 0
    directory_count = 0

    def identity(st):
        return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns

    for directory, dirs, files in os.walk(vendor, followlinks=False):
        source_dir = Path(directory)
        require_package_vendor_directory(source_dir)
        directory_count += 1
        if directory_count > 100000:
            raise ReleaseError("offline package vendor directory count exceeds bounds")
        for name in dirs + files:
            source = source_dir / name
            if source.is_symlink():
                raise ReleaseError("offline package vendor contains a link")
        destination = overlay / source_dir.relative_to(vendor)
        destination.mkdir(mode=0o700, exist_ok=True)
        for name in files:
            source = source_dir / name
            import stat

            file_fd, before = evidence_workspace._open_absolute_regular(
                source, 64 * 1024 * 1024
            )
            if not stat.S_ISREG(before.st_mode):
                raise ReleaseError("offline package vendor contains a special file")
            count += 1
            total += before.st_size
            if (
                count > 100000
                or before.st_size > 64 * 1024 * 1024
                or total > 2 * 1024**3
            ):
                os.close(file_fd)
                raise ReleaseError("offline package vendor exceeds capture bounds")
            target = destination / name
            with os.fdopen(file_fd, "rb") as incoming, target.open("xb") as outgoing:
                opened = os.fstat(incoming.fileno())
                sha = hashlib.sha256()
                copied = 0
                while chunk := incoming.read(65536):
                    copied += len(chunk)
                    if copied > before.st_size:
                        raise ReleaseError("offline package vendor grew during copy")
                    outgoing.write(chunk)
                    sha.update(chunk)
                after = os.fstat(incoming.fileno())
            if (
                copied != before.st_size
                or identity(before) != identity(opened)
                or identity(before) != identity(after)
                or identity(before) != identity(source.stat())
            ):
                raise ReleaseError("offline package vendor changed during copy")
            target.chmod(before.st_mode & 0o755)
            records[target.relative_to(overlay).as_posix()] = {
                "bytes": copied,
                "sha256": sha.hexdigest(),
            }
    adapter = overlay / f"{context_native_sources.ADAPTER}-{version}"
    adapter.mkdir(mode=0o700)  # Existing adapter input is ambiguous and refused.
    for relative, payload in members.items():
        path = adapter / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as stream:
            stream.write(payload)
    checksums = {
        "package": digest(archive),
        "files": {
            name: hashlib.sha256(payload).hexdigest()
            for name, payload in members.items()
        },
    }
    with (adapter / ".cargo-checksum.json").open("xb") as stream:
        stream.write(canonical_json_bytes(checksums))
    receipt = {
        "schema": "cigar.offline-package-source.v1",
        "vendor_input": str(vendor),
        "vendor_files": records,
        "adapter_archive": str(archive),
        "adapter_archive_sha256": checksums["package"],
        "adapter_files": checksums["files"],
        "registry_publication_proven": False,
    }
    with (output / "package-source.json").open("xb") as stream:
        stream.write(canonical_json_bytes(receipt))
    config = output / "package-source.toml"
    config.write_text(
        '[source.crates-io]\nreplace-with = "native-package-source"\n[source.native-package-source]\ndirectory = '
        + json.dumps(str(overlay))
        + "\n"
    )
    run(
        "package",
        command
        + ["--offline", "--config", str(config), "-p", context_native_sources.CONTEXT]
        + dirty,
    )


def main() -> None:
    if sys.flags.optimize:
        raise ReleaseError("native qualification requires assertions enabled")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--platform", choices=context_platforms.platforms(), required=True
    )
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--target-dir", type=Path, required=True)
    parser.add_argument("--cargo", default="cargo")
    parser.add_argument(
        "--offline-package-vendor",
        type=Path,
        help="explicit verified Cargo directory-source input; no registry acquisition",
    )
    parser.add_argument("--evidence-dir", type=Path)
    parser.add_argument(
        "--allow-dirty",
        action="store_true",
        help="local diagnostics only; cannot qualify a release",
    )
    args = parser.parse_args()
    reject_evidence_directory(args.evidence_dir, "native distribution worker build")
    if not host_matches(args.platform):
        raise ReleaseError(
            "native build must execute on the declared OS, architecture and libc"
        )
    metadata = context_platforms.platforms()[args.platform]
    source = context_sdk_inputs.capture(ROOT, allow_dirty=args.allow_dirty)
    identity = json.loads((ROOT / "sdk/local-context-release.v1.json").read_bytes())
    version = identity["core_version"]
    output = args.output.absolute()
    output.mkdir(parents=True, exist_ok=False)
    logs = output / "logs"
    logs.mkdir()
    native = output / "native" / args.platform
    native.mkdir(parents=True)
    sources = output / "source"
    sources.mkdir()
    oracle = output / "oracle"
    oracle.mkdir()
    target_dir = args.target_dir.absolute()
    env = os.environ.copy()
    env["CARGO_TARGET_DIR"] = str(target_dir)
    env["SOURCE_DATE_EPOCH"] = str(source["source_date_epoch"])
    env["MACOSX_DEPLOYMENT_TARGET"] = "11.0"
    cargo = shutil.which(args.cargo)
    if cargo is None:
        raise ReleaseError("the pinned Cargo executable is unavailable")
    env["PATH"] = str(Path(cargo).parent) + os.pathsep + env.get("PATH", "")
    checks = []

    def run(
        name: str, command: list, *, cwd: Path = ROOT, input_bytes: bytes | None = None
    ) -> bytes:
        print(name, flush=True)
        stdout, receipt = run_bounded_command(
            command,
            cwd=cwd,
            env=env,
            logs=logs,
            name=name,
            input_bytes=input_bytes,
        )
        checks.append(receipt)
        try:
            (output / "checks.json").write_bytes(canonical_json_bytes(checks))
        except OSError:
            # Existing command failure remains primary; its per-command receipt
            # already exists even if the aggregate checks publication fails.
            if receipt["primary_error"] is not None:
                raise ReleaseError(f"{name} failed; inspect {logs}") from None
            raise
        if receipt["primary_error"] is not None or not receipt["cleanup_complete"]:
            raise ReleaseError(f"{name} failed; inspect {logs}")
        return stdout

    cargo_version = run("cargo-version", [cargo, "--version"]).decode().strip()
    if not cargo_version.startswith("cargo 1.92.0 "):
        raise ReleaseError("native builds require Cargo/Rust 1.92.0")
    rustc_version = (
        run(
            "rustc-version",
            [
                Path(cargo).with_name("rustc.exe" if os.name == "nt" else "rustc"),
                "--version",
            ],
        )
        .decode()
        .strip()
    )
    if not rustc_version.startswith("rustc 1.92.0 "):
        raise ReleaseError("native builds require Cargo/Rust 1.92.0")
    source_versions = context_native_sources.versions(ROOT)
    package_native_sources(
        run,
        cargo,
        ROOT,
        target_dir,
        output,
        source_versions,
        vendor=args.offline_package_vendor,
        allow_dirty=args.allow_dirty,
    )
    for name in sorted(context_native_sources.archive_names(source_versions)):
        shutil.copyfile(target_dir / "package" / name, sources / name)
    archive = sources / f"{context_native_sources.CONTEXT}-{version}.crate"
    unpacked = output / "unpacked"
    crates, source_closure = context_native_sources.prepare(
        sources, unpacked, source_versions
    )
    crate = crates[context_native_sources.CONTEXT]
    adapter = crates[context_native_sources.ADAPTER]
    (native / "source-closure.json").write_bytes(canonical_json_bytes(source_closure))
    flags = [
        f"--remap-path-prefix={crate}=/cigar/native",
        f"--remap-path-prefix={adapter}=/cigar/windows-ipc",
        f"--remap-path-prefix={ROOT}=/cigar/source",
    ]
    if args.platform.startswith("darwin-"):
        # The Apple linker hashes build-local debug maps into LC_UUID before
        # stripping. Exclude those maps while retaining the signed build UUID.
        flags.extend(["-C", "link-arg=-Wl,-reproducible,-S"])
    windows_flags = []
    linker = None
    if args.platform == "win32-x64":
        # Hosted Windows images can roll between independent jobs. Use the
        # linker shipped by the exact Rust toolchain, not the image's link.exe.
        # https://doc.rust-lang.org/rustc/codegen-options/index.html#linker-flavor
        rustc = Path(cargo).with_name("rustc.exe")
        sysroot = Path(
            subprocess.check_output(
                [rustc, "--print", "sysroot"], text=True, timeout=30
            ).strip()
        )
        pinned_linker = (
            sysroot / "lib/rustlib" / metadata["target"] / "bin/rust-lld.exe"
        )
        if not pinned_linker.is_file():
            raise ReleaseError("the pinned Rust distribution has no Windows linker")
        linker_version = (
            run("linker-version", [pinned_linker, "-flavor", "link", "--version"])
            .decode()
            .strip()
        )
        if not linker_version.startswith("LLD "):
            raise ReleaseError("the pinned Windows linker has an unexpected identity")
        linker = {"version": linker_version, "sha256": digest(pinned_linker)}
        windows_flags = [
            "-C",
            "target-feature=+crt-static",
            "-C",
            "link-arg=/Brepro",
            # PDBs are not distributed. Their identifiers can retain build-local
            # inputs even when the executable code is identical across hosts.
            "-C",
            "link-arg=/DEBUG:NONE",
            "-C",
            f"linker={pinned_linker}",
            "-C",
            "linker-flavor=lld-link",
        ]
        flags += windows_flags
    # Cargo's encoded form preserves paths containing spaces without shell parsing.
    env.pop("RUSTFLAGS", None)
    env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join(flags)
    run(
        "build",
        [
            cargo,
            "build",
            "--locked",
            "--release",
            "--features",
            "bpe,broker-persistence",
            "--bins",
            "--target",
            metadata["target"],
        ],
        cwd=crate,
    )
    run(
        "adapter-tests",
        [
            cargo,
            "test",
            "--locked",
            "--no-default-features",
            "--target",
            metadata["target"],
        ],
        cwd=adapter,
    )
    run(
        "core-tests",
        [
            cargo,
            "test",
            "--locked",
            "--features",
            "bpe,broker-persistence",
            "--target",
            metadata["target"],
            "--",
            "--test-threads=1",
        ],
        cwd=crate,
    )
    executable = target_dir / metadata["target"] / "release" / metadata["executable"]
    worker = native / metadata["executable"]
    shutil.copyfile(executable, worker)
    worker.chmod(0o755)
    cli_name = "cigar-context.exe" if args.platform == "win32-x64" else "cigar-context"
    cli = oracle / cli_name
    shutil.copyfile(executable.parent / cli_name, cli)
    cli.chmod(0o755)
    fixture = oracle / ("stalled-worker.exe" if os.name == "nt" else "stalled-worker")
    run(
        "stalled-worker-build",
        [
            Path(cargo).with_name("rustc.exe" if os.name == "nt" else "rustc"),
            "--edition=2024",
            "--target",
            metadata["target"],
            ROOT / "sdk/fixtures/stalled-worker.rs",
            "-o",
            fixture,
            *windows_flags,
        ],
    )
    binary = context_platforms.inspect_binary(worker, args.platform)
    context_platforms.inspect_binary(cli, args.platform)
    run("worker-version", [worker, "--version"])
    commands = [
        {"op": "init", "domain": "native-build-probe", "limits": {}},
        {
            "op": "upsert",
            "document": {
                "id": "probe",
                "source": "cigar:probe",
                "text": "Local source-bound compilation.",
            },
        },
        {
            "op": "compile",
            "request": {"required": ["probe"], "allowed": ["probe"], "max_tokens": 256},
        },
    ]
    payload = b"".join(
        canonical_json_bytes({"id": index, "command": command})
        for index, command in enumerate(commands, 1)
    )
    responses = [
        json.loads(line)
        for line in run("worker-compile", [worker], input_bytes=payload).splitlines()
    ]
    if len(responses) != 3 or not all(row.get("ok") for row in responses):
        raise ReleaseError("native worker compile probe failed")
    if (
        responses[0]["result"]["core_version"] != version
        or responses[2]["result"]["snapshot"]["stats"]["rendered_tokens"] > 256
    ):
        raise ReleaseError("native worker compile/version mismatch")
    dependencies = json.loads(
        run(
            "dependencies",
            [
                cargo,
                "metadata",
                "--locked",
                "--format-version",
                "1",
                "--features",
                "bpe,broker-persistence",
                "--filter-platform",
                metadata["target"],
            ],
            cwd=crate,
        )
    )
    records = []
    notices = [
        "CIGAR context worker dependency notices. Exact source versions are in the accompanying Rust crate.\n"
    ]
    active = {node["id"] for node in dependencies["resolve"]["nodes"]}
    dependency_purls = {
        package["id"]: f"pkg:cargo/{package['name']}@{package['version']}"
        for package in dependencies["packages"]
    }
    resolved = {node["id"]: node for node in dependencies["resolve"]["nodes"]}
    for package in sorted(
        dependencies["packages"], key=lambda item: (item["name"], item["version"])
    ):
        if package["id"] not in active:
            continue
        records.append(
            {
                **{
                    key: package[key]
                    for key in ("name", "version", "license", "source")
                },
                "dependencies": sorted(
                    dependency_purls[item]
                    for item in resolved[package["id"]]["dependencies"]
                ),
            }
        )
        notices.append(
            f"\n=== {package['name']} {package['version']} ({package['license']}) ===\n"
        )
        for license_file in sorted(Path(package["manifest_path"]).parent.iterdir()):
            if license_file.is_file() and license_file.name.upper().startswith(
                ("LICENSE", "COPYING", "NOTICE")
            ):
                notices.append(
                    f"\n{license_file.name}\n{license_file.read_text(errors='replace')}\n"
                )
    (native / "dependencies.json").write_bytes(canonical_json_bytes(records))
    (native / "THIRD_PARTY_NOTICES.txt").write_text("".join(notices), encoding="utf-8")
    manifest = {
        "protocol": identity["protocol"],
        "core_version": version,
        "sdk_release": identity["versions"]["typescript"],
        "target": metadata["target"],
        "sha256": digest(worker),
        "source_archive_sha256": digest(archive),
        "source_archives_sha256": source_closure["archives"],
    }
    (native / "manifest.json").write_bytes(canonical_json_bytes(manifest))
    files = {}
    for directory in [native, oracle, sources, logs]:
        for path in sorted(directory.iterdir()):
            files[path.relative_to(output).as_posix()] = {
                "sha256": digest(path),
                "bytes": path.stat().st_size,
            }
    if args.offline_package_vendor is not None:
        for name in ("package-source.json", "package-source.toml"):
            path = output / name
            files[name] = {"sha256": digest(path), "bytes": path.stat().st_size}
    context_sdk_inputs.require_unchanged(ROOT, source, allow_dirty=args.allow_dirty)
    report = {
        "schema": "cigar.native-worker-build.v1",
        "status": "native-tested",
        "release_ready": False,
        "platform": args.platform,
        "target": metadata["target"],
        "source_binding": source,
        "worker": manifest,
        "binary": binary,
        "checks": checks,
        "files": files,
        "host": {
            "system": platform.system(),
            "machine": platform.machine(),
            "python": platform.python_version(),
        },
        "limitations": [
            "Requires independent-build byte comparison and installed SDK qualification before release."
        ],
    }
    if linker is not None:
        report["linker"] = linker
    (output / "build.json").write_bytes(canonical_json_bytes(report))
    # Only stable payloads/receipts are uploaded. The source extraction is build scratch.
    print(
        json.dumps(
            {
                "status": report["status"],
                "platform": args.platform,
                "worker_sha256": manifest["sha256"],
            }
        )
    )


if __name__ == "__main__":
    try:
        main()
    except (ReleaseError, OSError, ValueError, subprocess.SubprocessError) as error:
        raise SystemExit(f"native build failed: {error}") from error
