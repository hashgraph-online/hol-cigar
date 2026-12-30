"""Portable SDK-free inventory and owned-process contracts; never acceptance."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import select
import subprocess
import tempfile
import time
from types import SimpleNamespace
from typing import Any
import unittest
from unittest.mock import patch

import provider_inventory as inventory
import provider_lineage as lineage
import provider_process as observer


class InventoryTests(unittest.TestCase):
    def setUp(self) -> None:
        retained = os.environ.get("CIGAR_PROVIDER_TEST_RECORDS")
        if retained:
            self.directory = Path(retained) / self._testMethodName
            self.directory.mkdir(mode=0o700)
        else:
            self.temporary = tempfile.TemporaryDirectory(prefix="cigar-provider-inventory-")
            self.addCleanup(self.temporary.cleanup)
            self.directory = Path(self.temporary.name).resolve()
        self.root = self.directory / "root"
        self.root.mkdir(mode=0o700)
        (self.root / "body").write_bytes(b"independent fixture\n")
        (self.root / "body").chmod(0o600)

    def rows(self) -> list[dict[str, Any]]:
        rows = []
        for path in sorted(self.root.rglob("*")):
            row = {"path": str(path.relative_to(self.root)), "mode": path.lstat().st_mode & 0o777}
            if path.is_symlink():
                row.update(kind="symlink", target=os.readlink(path), resolved_target=str(path.resolve().relative_to(self.root)))
            elif path.is_dir():
                row.update(kind="directory")
            else:
                with path.open("rb") as stream:
                    checksum = hashlib.file_digest(stream, "sha256").hexdigest()
                row.update(kind="file", bytes=path.stat().st_size, sha256=checksum)
            rows.append(row)
        return rows

    def manifest(self, rows: list[dict[str, Any]] | None = None, category: str = "runtime") -> dict[str, Any]:
        if rows is None:
            rows = self.rows()
        header = {"schema": "cigar.provider-inventory-profile.v1", "category": category,
                  "root": str(self.root), "members": len(rows),
                  "content_bytes": sum(row.get("bytes", 0) for row in rows),
                  "origin": {"kind": "synthetic-fixture", "evidence_sha256": "a" * 64}}
        path = self.directory / "inventory.ndjson"
        body = inventory.canonical(header) + b"".join(inventory.canonical(row) for row in rows)
        with path.open("xb") as stream:
            stream.write(body)
        return {"path": str(path), "bytes": len(body), "sha256": hashlib.sha256(body).hexdigest(),
                "profile": header["schema"]}

    def test_malformed_pin_refuses_before_subscript_or_io(self) -> None:
        for value in (None, [], True, {}, {"path": "/must-not-open"}):
            with self.subTest(pin=value):
                with self.assertRaisesRegex(ValueError, "ClosedInventorySchema"):
                    inventory.verify_inventory(value)

    def test_complete_inventory_never_grants_authority(self) -> None:
        result = inventory.verify_inventory(self.manifest())
        self.assertEqual(result["members"], 1)
        self.assertEqual(result["hashed_bytes"], len(b"independent fixture\n"))
        self.assertEqual(result["origin"]["kind"], "synthetic-fixture")
        self.assertIs(result["acceptance_enabled"], False)

    def test_original_deadline_expiry_refuses_before_manifest_io(self) -> None:
        pin = self.manifest()
        with patch.object(inventory, "parse_manifest") as parse:
            with self.assertRaises(ValueError):
                inventory.verify_inventory(pin, original_deadline=time.monotonic() - 1)
            parse.assert_not_called()

    def test_original_deadline_aliases_and_extension_refuse(self) -> None:
        pin = self.manifest()
        for value in (True, float("nan"), float("inf"), "1", -1, time.monotonic() + 60):
            with self.subTest(value=value), patch.object(inventory, "parse_manifest") as parse:
                with self.assertRaisesRegex(ValueError, "OriginalInventoryDeadline"):
                    inventory.verify_inventory(pin, timeout_seconds=5, original_deadline=value)
                parse.assert_not_called()
        self.assertFalse(inventory.verify_inventory(
            pin, timeout_seconds=5, original_deadline=time.monotonic() + 1)["acceptance_enabled"])

    def test_large_runtime_and_byte_beyond_ordinary_bound(self) -> None:
        (self.root / "body").unlink()
        for number in range(8193):
            path = self.root / f"member-{number:05d}"
            with path.open("xb") as stream:
                stream.write(b"x")
            path.chmod(0o600)
        library = self.root / "libpython3.14.so.1.0"
        with library.open("xb") as stream:
            stream.truncate(136655376)
        library.chmod(0o600)
        pin = self.manifest()
        result = inventory.verify_inventory(pin, timeout_seconds=120)
        (self.directory / "large-observation.json").write_bytes(inventory.canonical(result))
        (self.directory / "large-pin.json").write_bytes(inventory.canonical(pin))
        self.assertEqual((result["members"], result["files"], result["hashed_bytes"]),
                         (8194, 8194, 136655376 + 8193))
        with library.open("r+b") as stream:
            stream.seek(128 * 1024**2 + 17)
            stream.write(b"z")
        with self.assertRaisesRegex(ValueError, "InventoryContentDrift"):
            inventory.verify_inventory(pin, timeout_seconds=120)

    def test_parser_rejects_unknown_fields_and_traversal(self) -> None:
        rows = self.rows()
        rows[0]["authority"] = True
        with self.assertRaisesRegex(ValueError, "ClosedInventorySchema"):
            inventory.verify_inventory(self.manifest(rows))
        (self.directory / "inventory.ndjson").unlink()
        rows = self.rows()
        rows[0]["path"] = "../outside"
        with self.assertRaisesRegex(ValueError, "InventoryTraversal"):
            inventory.verify_inventory(self.manifest(rows))

    def test_parser_rejects_duplicate_and_noncanonical_rows(self) -> None:
        rows = self.rows()
        with self.assertRaisesRegex(ValueError, "InventoryOrderOrDuplicate"):
            inventory.verify_inventory(self.manifest(rows + rows))
        (self.directory / "inventory.ndjson").unlink()
        pin = self.manifest()
        path = Path(pin["path"])
        body = path.read_bytes().replace(b'"schema":', b'"schema": ', 1)
        path.write_bytes(body)
        pin.update(bytes=len(body), sha256=hashlib.sha256(body).hexdigest())
        with self.assertRaisesRegex(ValueError, "CanonicalInventoryEncoding"):
            inventory.verify_inventory(pin)

    def test_manifest_pin_refuses_drift(self) -> None:
        pin = self.manifest()
        pin["sha256"] = "f" * 64
        with self.assertRaisesRegex(ValueError, "InventoryManifestPin"):
            inventory.verify_inventory(pin)

    def test_membership_content_mode_and_type_drift(self) -> None:
        for fault in ("extra", "missing", "content", "mode", "type"):
            with self.subTest(fault=fault):
                pin = self.manifest()
                body = self.root / "body"
                if fault == "extra":
                    (self.root / "extra").write_bytes(b"x")
                elif fault == "missing":
                    body.unlink()
                elif fault == "content":
                    body.write_bytes(b"changed")
                elif fault == "mode":
                    body.chmod(0o644)
                else:
                    body.unlink()
                    body.mkdir()
                with self.assertRaises(ValueError):
                    inventory.verify_inventory(pin)
                (self.directory / "inventory.ndjson").unlink()
                extra = self.root / "extra"
                if extra.exists():
                    extra.unlink()
                if body.is_dir():
                    body.rmdir()
                body.write_bytes(b"independent fixture\n")
                body.chmod(0o600)

    def test_symlink_full_closure_and_escape_refusal(self) -> None:
        alias = self.root / "alias"
        alias.symlink_to("body")
        pin = self.manifest()
        self.assertEqual(inventory.verify_inventory(pin)["members"], 2)
        (self.directory / "inventory.ndjson").unlink()
        rows = self.rows()
        alias.unlink()
        alias.symlink_to("/private/tmp/not-admitted")
        rows[0]["target"] = "/private/tmp/not-admitted"
        with self.assertRaisesRegex(ValueError, "InventoryLinkEscape"):
            inventory.verify_inventory(self.manifest(rows))

    def test_fifo_refused_without_open(self) -> None:
        pin = self.manifest()
        os.mkfifo(self.root / "fifo")
        with self.assertRaisesRegex(ValueError, "InventorySpecial"):
            inventory.verify_inventory(pin)

    def test_actual_read_mutation_refused(self) -> None:
        pin = self.manifest()
        original = os.read
        inode = (self.root / "body").stat().st_ino
        changed = False
        def read(fd: int, size: int) -> bytes:
            nonlocal changed
            body = original(fd, size)
            if body and not changed and os.fstat(fd).st_ino == inode:
                changed = True
                with (self.root / "body").open("ab") as stream:
                    stream.write(b"actual mutation")
            return body
        with patch.object(os, "read", read):
            with self.assertRaisesRegex(ValueError, "InventoryReadDrift"):
                inventory.verify_inventory(pin)
        self.assertTrue(changed)

    def test_directory_iteration_stops_at_limit(self) -> None:
        consumed = 0
        def entries() -> Any:
            nonlocal consumed
            while True:
                consumed += 1
                yield SimpleNamespace(name=f"member-{consumed:08d}")
        with self.assertRaisesRegex(ValueError, "InventoryMemberBound"):
            inventory.bounded_names(entries(), inventory.MAX_MEMBERS)
        self.assertEqual(consumed, inventory.MAX_MEMBERS + 1)

    def test_deadline_and_ordinary_file_bound(self) -> None:
        with self.assertRaisesRegex(ValueError, "InventoryDeadline"):
            inventory.deadline(0)
        rows = self.rows()
        rows[0]["bytes"] = 128 * 1024**2 + 1
        with self.assertRaisesRegex(ValueError, "InventoryInteger"):
            inventory.verify_inventory(self.manifest(rows, "helpers"))

    def test_windows_fails_before_manifest_io(self) -> None:
        with patch.object(inventory.sys, "platform", "win32"):
            with self.assertRaisesRegex(ValueError, "InventoryPlatformUnsupported"):
                inventory.verify_inventory({"path": "/must-not-be-opened"})


class ExecutableHashTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="cigar-provider-executable-")
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name).resolve()
        self.path = self.directory / "owned-executable"
        self.path.write_bytes(b"small actual executable fixture")
        self.path.chmod(0o700)

    def test_actual_small_streamed_executable(self) -> None:
        result = observer.executable_hash(self.path)
        self.assertEqual(result, {"path": str(self.path), "bytes": self.path.stat().st_size,
                                 "sha256": hashlib.sha256(self.path.read_bytes()).hexdigest()})

    def test_actual_growth_during_stream_is_refused(self) -> None:
        original = os.read
        inode = self.path.stat().st_ino
        changed = False
        def read(fd: int, size: int) -> bytes:
            nonlocal changed
            body = original(fd, size)
            if body and not changed and os.fstat(fd).st_ino == inode:
                changed = True
                with self.path.open("ab") as stream:
                    stream.write(b"actual growth")
            return body
        with patch.object(os, "read", read):
            with self.assertRaisesRegex(ValueError, "InventoryReadDrift"):
                observer.executable_hash(self.path)
        self.assertTrue(changed)

    def test_actual_oversized_sparse_file_refused_before_read(self) -> None:
        with self.path.open("r+b") as stream:
            stream.truncate(inventory.MAX_RUNTIME_FILE + 1)
        with patch.object(os, "read", side_effect=AssertionError("Oversized bytes must not be read")):
            with self.assertRaisesRegex(ValueError, "InventoryFileBound"):
                observer.executable_hash(self.path)

    def test_actual_path_replacement_refused(self) -> None:
        original = os.read
        inode = self.path.stat().st_ino
        changed = False
        def read(fd: int, size: int) -> bytes:
            nonlocal changed
            body = original(fd, size)
            if body and not changed and os.fstat(fd).st_ino == inode:
                changed = True
                self.path.rename(self.directory / "original-displaced")
                self.path.write_bytes(b"substituted path")
                self.path.chmod(0o700)
            return body
        with patch.object(os, "read", read):
            with self.assertRaisesRegex(ValueError, "InventoryReadDrift|ObservedExecutablePathDrift"):
                observer.executable_hash(self.path)
        self.assertTrue(changed)

    def test_symlink_and_nonregular_executable_refused(self) -> None:
        alias = self.directory / "alias"
        alias.symlink_to(self.path.name)
        with self.assertRaisesRegex(ValueError, "CanonicalObservedExecutable"):
            observer.executable_hash(alias)
        with self.assertRaisesRegex(ValueError, "ObservedExecutableRegularRequired"):
            observer.executable_hash(self.directory)

    def test_public_pid_helpers_refuse_before_os_access(self) -> None:
        for pid in (True, 0, -1, 2**31):
            for function in (observer.command, observer.executable):
                with self.subTest(pid=pid, function=function.__name__):
                    with self.assertRaisesRegex(ValueError, "OriginalPidRequired"):
                        function(pid)


class LineageTests(unittest.TestCase):
    def setUp(self) -> None:
        self.children: list[subprocess.Popen[bytes]] = []
        self.identities: list[dict[str, Any]] = []

    def child(self) -> subprocess.Popen[bytes]:
        python = observer.executable(os.getpid())
        child = subprocess.Popen([str(python), "-I", "-B", "-c",
            "import sys; print('owned-ready', flush=True); sys.stdin.buffer.read(1)"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env={"PATH": "/usr/bin:/bin", "LANG": "C"}, start_new_session=True)
        self.children.append(child)
        assert child.stdout is not None
        self.assertTrue(select.select([child.stdout], [], [], 5)[0], "OriginalChildReadyDeadline")
        self.assertEqual(child.stdout.readline(), b"owned-ready\n")
        self.identities.append({"pid": child.pid, "birth": observer.ProcessObserver().birth(child.pid)})
        return child

    def tearDown(self) -> None:
        terminals = []
        errors = []
        for child in self.children:
            try:
                if child.poll() is None:
                    assert child.stdin is not None
                    child.stdin.write(b"x")
                    child.stdin.flush()
                child.wait(timeout=5)
            except BaseException as error:
                errors.append(type(error).__name__)
                try:
                    if child.poll() is None:
                        child.kill()
                    child.wait(timeout=5)
                except BaseException as cleanup:
                    errors.append(type(cleanup).__name__)
            finally:
                for stream in (child.stdin, child.stdout, child.stderr):
                    if stream is not None:
                        try:
                            stream.close()
                        except Exception as error:
                            errors.append(type(error).__name__)
            terminals.append({"pid": child.pid, "returncode": child.returncode,
                              "streams_joined": all(stream is None or stream.closed
                                                    for stream in (child.stdin, child.stdout, child.stderr))})
            if child.returncode != 0:
                errors.append("OriginalOwnedChildNonzero")
        destination = os.environ.get("CIGAR_PROVIDER_TEST_RECORDS")
        if destination:
            record = {"case": self._testMethodName, "identities": self.identities,
                      "terminals": terminals, "acceptance_enabled": False}
            path = Path(destination) / (self._testMethodName + ".json")
            descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(inventory.canonical(record))
        self.assertEqual(errors, [])


    def test_actual_chain_shared_parent_fresh_each_boundary(self) -> None:
        child = self.child()
        original_observe = observer.observe
        with patch.object(observer, "observe", wraps=original_observe) as observed:
            first, ancestor = lineage.observe_chain(child.pid, os.getpid(), os.getppid())
            self.assertEqual([call.args[0] for call in observed.call_args_list],
                             [child.pid, os.getpid(), os.getppid()])
            second, second_ancestor = lineage.observe_chain(child.pid, os.getpid(), os.getppid())
            self.assertEqual([call.args[0] for call in observed.call_args_list],
                             [child.pid, os.getpid(), os.getppid()] * 2)
        self.assertEqual(first["parent"], ancestor["child"])
        self.assertEqual(second["parent"], second_ancestor["child"])
        self.assertEqual(first["child"]["birth"], self.identities[0]["birth"])
        self.assertEqual(first["kernel_parent_pid"], os.getpid())
        self.assertEqual(ancestor["kernel_parent_pid"], os.getppid())
        self.assertIs(first["acceptance_enabled"], False)
        self.identities.append({"chain_boundaries": [first, ancestor, second, second_ancestor],
                                "observed_pids": [child.pid, os.getpid(), os.getppid()] * 2})

    def test_actual_chain_foreign_ancestor_refused_before_hash(self) -> None:
        child, foreign = self.child(), self.child()
        with patch.object(observer, "observe", wraps=observer.observe) as observed:
            with self.assertRaisesRegex(ValueError, "OriginalParentMismatch"):
                lineage.observe_chain(child.pid, os.getpid(), foreign.pid)
            observed.assert_not_called()

    def test_actual_chain_sibling_parent_refused_before_hash(self) -> None:
        child, sibling = self.child(), self.child()
        with patch.object(observer, "observe", wraps=observer.observe) as observed:
            with self.assertRaisesRegex(ValueError, "OriginalParentMismatch"):
                lineage.observe_chain(child.pid, sibling.pid, os.getpid())
            observed.assert_not_called()

    def test_actual_chain_original_deadline_prevents_observation(self) -> None:
        child = self.child()
        with patch.object(observer, "observe", wraps=observer.observe) as observed:
            with self.assertRaises(ValueError):
                lineage.observe_chain(child.pid, os.getpid(), os.getppid(),
                                      original_deadline=time.monotonic() - 1)
            observed.assert_not_called()

    def test_chain_invalid_pids_refuse_before_os_access(self) -> None:
        for pids in ((True, 2, 3), (1, 1, 2), (0, 2, 3), (1, 2, 2**31)):
            with self.subTest(pids=pids), patch.object(lineage, "parent_pid") as parent:
                with self.assertRaisesRegex(ValueError, "LineageOriginalChainPids"):
                    lineage.observe_chain(*pids)
                parent.assert_not_called()

    def test_actual_owned_child_parent_and_full_identity(self) -> None:
        child = self.child()
        result = lineage.observe_lineage(child.pid, os.getpid())
        self.assertEqual(result["kernel_parent_pid"], os.getpid())
        self.assertEqual(result["child"]["birth"], self.identities[0]["birth"])
        self.assertEqual(result["child"]["executable"]["path"], str(observer.executable(child.pid)))
        self.assertEqual(result["child"]["boot"], result["parent"]["boot"])
        self.assertIs(result["acceptance_enabled"], False)

    def test_actual_live_sibling_is_not_parent(self) -> None:
        child, sibling = self.child(), self.child()
        with self.assertRaisesRegex(ValueError, "OriginalParentMismatch"):
            lineage.observe_lineage(child.pid, sibling.pid)

    def test_invalid_pid_refuses_before_os_lookup(self) -> None:
        for pid in (0, -1, True, 2**31):
            with self.subTest(pid=pid):
                with self.assertRaisesRegex(ValueError, "LineageOriginalPid"):
                    lineage.parent_pid(pid)
                with patch.object(lineage.OBSERVER, "ProcessObserver", side_effect=AssertionError("Invalid PID must not observe")):
                    with self.assertRaisesRegex(ValueError, "LineageOriginalPid"):
                        lineage.observe_lineage(pid, os.getpid())

    def test_windows_observer_fail_closed(self) -> None:
        with patch.object(observer.sys, "platform", "win32"):
            with self.assertRaisesRegex(ValueError, "ObserverPlatformUnsupported"):
                observer.executable(os.getpid())


if __name__ == "__main__":
    unittest.main()
