"""Controls for the disposable PostgreSQL qualification container."""

from __future__ import annotations

import os
from pathlib import Path
import secrets
import stat
import subprocess
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from scripts.migrations import qualify_postgres_tls as pg


class BootstrapTests(unittest.TestCase):
    def test_private_files_are_exclusive(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "fixture"
            pg._write_private(path, "first")
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            with self.assertRaises(FileExistsError):
                pg._write_private(path, "second")
            self.assertEqual(path.read_text(encoding="utf-8"), "first")

    def test_credential_only_reaches_stdin_and_test_process(self):
        client = MagicMock()
        client.poll.return_value = None
        marker = "synthetic-test-input"
        commands = []
        observed = []

        def record(command, **kwargs):
            commands.append(command)
            if command[0] == "cargo":
                observed.append(kwargs["env"]["CIGAR_TEST_POSTGRES_TLS_ADMIN_URL"])
            return subprocess.CompletedProcess(command, 0, "127.0.0.1:54321", "")

        with (
            tempfile.TemporaryDirectory() as root,
            patch.object(pg.platform, "system", return_value="Darwin"),
            patch.object(pg, "_require_commands"),
            patch.object(pg, "_generate_tls_material", return_value=(Path(root),) * 3),
            patch.object(pg.secrets, "token_urlsafe", return_value=marker),
            patch.object(pg, "_run", side_effect=record),
            patch.object(pg.subprocess, "Popen", return_value=client) as popen,
            patch.object(pg, "_write_private", wraps=pg._write_private) as writer,
        ):
            pg.qualify(Path(root))
            self.assertEqual(list((Path(root) / "target").iterdir()), [])
            self.assertNotIn(marker, str(writer.call_args_list))
            self.assertNotIn(marker, str(commands))
            self.assertNotIn(marker, str(popen.call_args))
            self.assertEqual(popen.call_args.kwargs["stdin"], subprocess.PIPE)
            client.stdin.write.assert_called_once_with((marker + "\n").encode())
            client.wait.assert_called_once_with(timeout=10)
            self.assertEqual(
                observed, [f"postgresql://postgres:{marker}@localhost:54321/postgres"]
            )
            create = commands[0]
            self.assertEqual(create[:2], ["docker", "create"])
            self.assertNotIn("--env-file", create)
            self.assertIn("--pull=never", create)
            mounts = [arg for arg in create if arg.startswith("type=bind,")]
            self.assertEqual(len(mounts), 4)
            self.assertTrue(all(arg.endswith(",readonly") for arg in mounts))
            self.assertEqual(
                {Path(arg.split(",src=")[1].split(",dst=")[0]).name for arg in mounts},
                {"server.key", "server.crt", "ca.crt", "001-cigar-tls.sh"},
            )

    def test_failed_bootstrap_still_removes_owned_container_and_reaps_client(self):
        client = MagicMock()
        client.poll.return_value = 1
        with (
            patch.object(pg, "_run"),
            patch.object(pg.subprocess, "Popen", return_value=client),
            patch.object(pg, "_remove_owned_container") as cleanup,
            self.assertRaisesRegex(pg.QualificationError, "exited during startup"),
            pg._postgres(pg.DEFAULT_IMAGE, "test", "run", Path("."), "test-input"),
        ):
            self.fail("exited server was marked ready")
        cleanup.assert_called_once_with("test", "run")
        client.wait.assert_called_once_with(timeout=10)


@unittest.skipUnless(
    os.environ.get("CIGAR_TEST_POSTGRES_BOOTSTRAP") == "1", "requires Docker and psql"
)
class LiveBootstrapTests(unittest.TestCase):
    def test_verified_tls_scram_and_isolation(self):
        identity = secrets.token_hex(12)
        container = f"cigar-pg-bootstrap-{identity}"
        password = secrets.token_urlsafe(36)
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root)
            ca, wrong_ca, _ = pg._generate_tls_material(directory)
            pg._write_postgres_init(directory)
            files = set(directory.iterdir())
            with pg._postgres(
                pg.DEFAULT_IMAGE, container, identity, directory, password
            ) as port:
                self.assertEqual(set(directory.iterdir()), files)
                metadata = pg._run(["docker", "inspect", container]).stdout
                self.assertFalse(
                    password in metadata,
                    "credential present in container configuration",
                )
                self.assertFalse("ca.key" in metadata, "CA signing key mounted")

                def connect(**changes):
                    env = dict(
                        PATH=os.environ["PATH"],
                        PGHOST="localhost",
                        PGHOSTADDR="127.0.0.1",
                        PGPORT=str(port),
                        PGDATABASE="postgres",
                        PGUSER="postgres",
                        PGCONNECT_TIMEOUT="5",
                        PGSSLMODE="verify-full",
                        PGSSLROOTCERT=str(ca),
                        PGPASSWORD=password,
                    )
                    env.update(changes)
                    return pg._run(
                        [
                            "psql",
                            "-X",
                            "-w",
                            "-At",
                            "-c",
                            "SELECT ssl,version FROM pg_stat_ssl WHERE pid=pg_backend_pid()",
                        ],
                        env=env,
                        check=False,
                    )

                valid = connect()
                self.assertEqual(valid.returncode, 0, "valid TLS connection failed")
                self.assertEqual(valid.stdout.strip(), "t|TLSv1.3")
                self.assertNotEqual(connect(PGPASSWORD="incorrect").returncode, 0)
                self.assertNotEqual(connect(PGSSLMODE="disable").returncode, 0)
                self.assertNotEqual(connect(PGSSLROOTCERT=str(wrong_ca)).returncode, 0)
                self.assertNotEqual(connect(PGHOST="127.0.0.1").returncode, 0)
            self.assertNotEqual(
                pg._run(["docker", "inspect", container], check=False).returncode, 0
            )
