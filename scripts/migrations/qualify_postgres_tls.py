#!/usr/bin/env python3
"""Run the macOS live PostgreSQL migration/recovery qualification.

The harness owns one uniquely labelled Docker container and one private directory
under ``target``. It generates a fresh CA and DNS-only localhost server identity,
starts PostgreSQL with plaintext TCP rejected, runs the Rust qualification, and
removes only those resources in a ``finally`` block.
"""

from __future__ import annotations

import os
import platform
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import quote


DEFAULT_IMAGE = "postgres:18-bookworm@sha256:d010eedf02d9fddccef1645e12d6ea4154b2b412606e130bc2149740613fcbc0"
READY_TIMEOUT_SECONDS = 90
PORT_PATTERN = re.compile(r"^127\.0\.0\.1:(?P<port>[0-9]{1,5})$")


class QualificationError(RuntimeError):
    """A content-free qualification failure."""


def _run(
    command: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    capture: bool = True,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        command,
        cwd=cwd,
        env=env,
        check=check,
        capture_output=capture,
        text=True,
    )


def _require_commands() -> None:
    missing = [name for name in ("cargo", "docker", "openssl") if shutil.which(name) is None]
    if missing:
        raise QualificationError("a required local qualification command is unavailable")
    _run(["docker", "version", "--format", "{{.Server.Version}}"])
    _run(["cargo", "nextest", "--version"])


def _write_private(path: Path, content: str, *, executable: bool = False) -> None:
    mode = stat.S_IRUSR | stat.S_IWUSR | (stat.S_IXUSR if executable else 0)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
        stream.write(content)


def _generate_certificate_authority(directory: Path, stem: str, common_name: str) -> tuple[Path, Path]:
    key = directory / f"{stem}.key"
    certificate = directory / f"{stem}.crt"
    _run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:3072",
            "-sha256",
            "-days",
            "2",
            "-nodes",
            "-subj",
            f"/CN={common_name}",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
            "-keyout",
            str(key),
            "-out",
            str(certificate),
        ]
    )
    key.chmod(stat.S_IRUSR | stat.S_IWUSR)
    certificate.chmod(stat.S_IRUSR | stat.S_IWUSR)
    return key, certificate


def _generate_tls_material(directory: Path) -> tuple[Path, Path, Path]:
    ca_key, ca_certificate = _generate_certificate_authority(
        directory, "ca", "CIGAR PostgreSQL Qualification CA"
    )
    _wrong_key, wrong_certificate = _generate_certificate_authority(
        directory, "wrong-ca", "CIGAR Untrusted Qualification CA"
    )
    server_key = directory / "server.key"
    request = directory / "server.csr"
    server_certificate = directory / "server.crt"
    extensions = directory / "server.ext"
    _write_private(
        extensions,
        "\n".join(
            (
                "basicConstraints=critical,CA:FALSE",
                "keyUsage=critical,digitalSignature,keyEncipherment",
                "extendedKeyUsage=serverAuth",
                "subjectAltName=DNS:localhost",
                "",
            )
        ),
    )
    _run(
        [
            "openssl",
            "req",
            "-newkey",
            "rsa:3072",
            "-sha256",
            "-nodes",
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=DNS:localhost",
            "-keyout",
            str(server_key),
            "-out",
            str(request),
        ]
    )
    _run(
        [
            "openssl",
            "x509",
            "-req",
            "-in",
            str(request),
            "-CA",
            str(ca_certificate),
            "-CAkey",
            str(ca_key),
            "-CAcreateserial",
            "-days",
            "2",
            "-sha256",
            "-extfile",
            str(extensions),
            "-out",
            str(server_certificate),
        ]
    )
    server_key.chmod(stat.S_IRUSR | stat.S_IWUSR)
    server_certificate.chmod(stat.S_IRUSR | stat.S_IWUSR)
    return ca_certificate, wrong_certificate, server_certificate


def _write_postgres_init(directory: Path) -> Path:
    script = directory / "001-cigar-tls.sh"
    _write_private(
        script,
        """#!/bin/sh
set -eu
install -o postgres -g postgres -m 0600 /cigar-tls/server.key "$PGDATA/server.key"
install -o postgres -g postgres -m 0644 /cigar-tls/server.crt "$PGDATA/server.crt"
install -o postgres -g postgres -m 0644 /cigar-tls/ca.crt "$PGDATA/ca.crt"
cat >"$PGDATA/pg_hba.conf" <<'EOF'
local all all trust
hostnossl all all 0.0.0.0/0 reject
hostnossl all all ::/0 reject
hostssl all all 0.0.0.0/0 scram-sha-256
hostssl all all ::/0 scram-sha-256
EOF
cat >>"$PGDATA/postgresql.conf" <<'EOF'
listen_addresses = '*'
ssl = on
ssl_cert_file = 'server.crt'
ssl_key_file = 'server.key'
ssl_ca_file = 'ca.crt'
ssl_min_protocol_version = 'TLSv1.3'
password_encryption = 'scram-sha-256'
EOF
""",
        executable=True,
    )
    return script


def _wait_until_ready(container: str, client: subprocess.Popen[bytes]) -> None:
    deadline = time.monotonic() + READY_TIMEOUT_SECONDS
    while time.monotonic() < deadline:
        if client.poll() is not None:
            raise QualificationError("the disposable PostgreSQL server exited during startup")
        # The image starts a socket-only server before it applies our TLS policy.
        result = _run(
            ["docker", "exec", container, "pg_isready", "-h", "127.0.0.1", "-U", "postgres", "-d", "postgres"],
            check=False,
        )
        if result.returncode == 0:
            return
        time.sleep(0.5)
    raise QualificationError("the disposable PostgreSQL server did not become ready")


def _published_port(container: str) -> int:
    output = _run(["docker", "port", container, "5432/tcp"]).stdout.strip()
    match = PORT_PATTERN.fullmatch(output)
    if match is None:
        raise QualificationError("the disposable PostgreSQL loopback port was not unique")
    port = int(match.group("port"))
    if port <= 0 or port > 65535:
        raise QualificationError("the disposable PostgreSQL loopback port was invalid")
    return port


def _remove_owned_container(container: str, run_identity: str) -> None:
    inspected = _run(
        [
            "docker",
            "inspect",
            "--format",
            '{{ index .Config.Labels "cigar.qualification.run" }}',
            container,
        ],
        check=False,
    )
    if inspected.returncode == 0 and inspected.stdout.strip() == run_identity:
        _run(["docker", "rm", "--force", "--volumes", container], check=False)


# Pass the one-time password on the attached container's stdin, never via a
# bind mount, Docker configuration or a command argument. The image drops
# privileges before invoking init scripts, so stage only its server identity.
_BOOTSTRAP = """\
IFS= read -r POSTGRES_PASSWORD
test -n "$POSTGRES_PASSWORD"
export POSTGRES_PASSWORD
for name in server.key server.crt ca.crt; do
    install -o postgres -g postgres -m 0600 "/cigar-input/$name" "/cigar-tls/$name"
done
install -o postgres -g postgres -m 0700 /cigar-input/001-cigar-tls.sh /docker-entrypoint-initdb.d/001-cigar-tls.sh
exec /usr/local/bin/docker-entrypoint.sh postgres
"""


@contextmanager
def _postgres(
    image: str, container: str, run_identity: str, directory: Path, password: str
) -> Iterator[int]:
    mounts = []
    for name in ("server.key", "server.crt", "ca.crt", "001-cigar-tls.sh"):
        mounts.extend(
            ["--mount", f"type=bind,src={directory / name},dst=/cigar-input/{name},readonly"]
        )
    client = None
    try:
        _run(
            [
                "docker",
                "create",
                "--interactive",
                "--pull=never",
                "--name",
                container,
                "--label",
                "cigar.qualification=postgres-migrations",
                "--label",
                f"cigar.qualification.run={run_identity}",
                "--env",
                "POSTGRES_USER=postgres",
                "--env",
                "POSTGRES_INITDB_ARGS=--auth-host=scram-sha-256 --auth-local=trust",
                "--publish",
                "127.0.0.1::5432",
                "--tmpfs",
                "/cigar-tls:rw,noexec,nosuid,nodev,mode=0755",
                *mounts,
                "--entrypoint",
                "/bin/sh",
                image,
                "-ec",
                _BOOTSTRAP,
            ]
        )
        client = subprocess.Popen(
            ["docker", "start", "--attach", "--interactive", container],
            stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        if client.stdin is None:
            raise QualificationError("the private initialization pipe is unavailable")
        with client.stdin:
            client.stdin.write(password.encode("ascii") + b"\n")
        _wait_until_ready(container, client)
        yield _published_port(container)
    finally:
        try:
            _remove_owned_container(container, run_identity)
        finally:
            if client is not None:
                try:
                    client.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    client.kill()
                    client.wait()


def qualify(repo_root: Path) -> None:
    if platform.system() != "Darwin":
        raise QualificationError("this qualification is currently defined only for macOS")
    _require_commands()
    image = os.environ.get("CIGAR_POSTGRES_MIGRATION_IMAGE", DEFAULT_IMAGE)
    run_identity = f"{os.getpid()}-{secrets.token_hex(8)}"
    container = f"cigar-pg-migration-{run_identity}"
    target_root = repo_root / "target"
    target_root.mkdir(mode=stat.S_IRWXU, exist_ok=True)
    if target_root.is_symlink() or not target_root.is_dir():
        raise QualificationError("the local qualification workspace is unsafe")
    temporary_root = Path(
        tempfile.mkdtemp(prefix="cigar-postgres-migration-", dir=target_root)
    )
    temporary_root.chmod(stat.S_IRWXU)
    try:
        ca_certificate, wrong_certificate, _server_certificate = _generate_tls_material(
            temporary_root
        )
        _write_postgres_init(temporary_root)
        password = secrets.token_urlsafe(36)
        with _postgres(image, container, run_identity, temporary_root, password) as port:
            encoded_password = quote(password, safe="")
            test_environment = os.environ.copy()
            test_environment.update(
                {
                    "CIGAR_TEST_POSTGRES_TLS_ADMIN_URL": (
                        f"postgresql://postgres:{encoded_password}@localhost:{port}/postgres"
                    ),
                    "CIGAR_TEST_POSTGRES_TLS_IP_ADMIN_URL": (
                        f"postgresql://postgres:{encoded_password}@127.0.0.1:{port}/postgres"
                    ),
                    "CIGAR_TEST_POSTGRES_TLS_SERVER_NAME": "localhost",
                    "CIGAR_TEST_POSTGRES_TLS_CA_PATH": str(ca_certificate),
                    "CIGAR_TEST_POSTGRES_TLS_WRONG_CA_PATH": str(wrong_certificate),
                    "CIGAR_REQUIRE_LIVE_POSTGRES_MIGRATIONS": "1",
                }
            )
            _run(
                [
                    "cargo",
                    "nextest",
                    "run",
                    "--locked",
                    "--config-file",
                    ".config/nextest.toml",
                    "--user-config-file",
                    "none",
                    "-P",
                    "macos-qualification",
                    "--no-tests",
                    "fail",
                    "-p",
                    "cigar-store",
                    "--features",
                    "migration-fault-injection",
                    "--test",
                    "postgres_migration_tls",
                ],
                cwd=repo_root,
                env=test_environment,
                capture=False,
            )
    finally:
        shutil.rmtree(temporary_root, ignore_errors=True)


def main() -> int:
    repo_root = Path(__file__).resolve().parents[2]
    try:
        qualify(repo_root)
    except (OSError, subprocess.SubprocessError, QualificationError) as error:
        print(f"PostgreSQL migration qualification failed: {type(error).__name__}", file=sys.stderr)
        return 1
    print("PostgreSQL TLS migration qualification passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
