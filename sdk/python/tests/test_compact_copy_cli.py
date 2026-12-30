"""Offline compact contract fixtures only: no worker, SQLite or SDK owner is started."""

from __future__ import annotations

import io
import json
import unittest
from contextlib import redirect_stdout
from copy import deepcopy
from pathlib import Path
from unittest.mock import patch

from cigar_sdk import store_cli

SOURCE = str(Path(__file__).resolve().with_name("closed"))
DESTINATION = str(Path(__file__).resolve().with_name("new"))


def compact_result(mode: str = "sqlite-checkpoint.v1") -> dict:
    return {
        "schema": "cigar.storage-compact-result.v1",
        "capability": "storage.compact-copy.v1",
        "mode": mode,
        "verified": True,
        "source_modified": False,
        "source_database_sha256": "a" * 64,
        "output_database_sha256": "b" * 64,
        "full_cells_sha256": "c" * 64,
        "evidence_sha256": "d" * 64,
        "cell_count": 40,
        "cell_bytes": 1000,
        "page_size": 4096,
        "source_page_count": 12,
        "source_freelist_count": 4,
        "output_page_count": 8,
        "output_freelist_count": 0,
        "source_file_bytes": 12 * 4096,
        "output_file_bytes": 8 * 4096,
        "activation": "explicit",
        "failed_output_policy": "retain and reject until verified",
    }


class CompactCliTests(unittest.TestCase):
    def storage_case(self, operation, mode, extra, *, resolver_error=False):
        calls, output = [], io.StringIO()

        def resolve(_worker):
            calls.append("resolve")
            if resolver_error:
                raise store_cli.LocalContextError("WorkerUnavailable")
            return Path("/never-executed")

        def execute(_binary, frame, _timeout, flag="--broker-maintenance"):
            calls.append((flag, json.loads(frame) if frame else None))
            if flag == "--broker-compact-capabilities":
                return json.dumps(
                    {"schema": "cigar.storage-compact-capabilities.v1",
                     "capability": "storage.compact-copy.v1", "supported": True}
                ).encode()
            if operation == "compact-copy":
                result = compact_result(mode)
            else:
                result = {"schema": "cigar.storage-maintenance.v1", "mode": "sqlite-rows.v1"
                          if operation == "migrate-to-rows" else mode, "verified": True,
                          "source_modified": False, "evidence_sha256": "a" * 64}
                if operation != "verify":
                    result.update(activation="explicit", failed_output_policy="retain and reject until verified")
            return json.dumps({"ok": True, "result": result}).encode()

        arguments = [operation, "--domain", "synthetic", "--source", SOURCE, "--mode", mode]
        if operation != "verify":
            arguments += ["--destination", DESTINATION]
        with (patch.object(store_cli, "resolve_local_worker", side_effect=resolve),
              patch.object(store_cli, "_execute", side_effect=execute), redirect_stdout(output)):
            status = store_cli.main([*arguments, *extra])
        return status, json.loads(output.getvalue()), calls

    def test_effective_storage_bounds_refuse_before_resolution_all_operations(self):
        invalid = [
            ["--max-checkpoint-bytes", "1023"],
            ["--max-checkpoint-bytes", str(512 * 1024**2 + 1)],
            ["--max-database-bytes", str(2 * 1024**3 + 1)],
            ["--max-database-bytes", str(2 * 64 * 1024**2 + 65536 - 1)],
            ["--max-checkpoint-bytes", str(128 * 1024**2)],
            ["--max-checkpoint-bytes", "1024", "--max-database-bytes", "67583"],
        ]
        for operation in ("verify", "backup", "restore", "migrate-to-rows", "compact-copy"):
            for mode in ("sqlite-checkpoint.v1", "sqlite-rows.v1"):
                if operation == "migrate-to-rows" and mode == "sqlite-rows.v1":
                    continue
                for extra in invalid:
                    for resolver_error in (False, True):
                        with self.subTest(operation=operation, mode=mode, extra=extra, resolver_error=resolver_error):
                            status, report, calls = self.storage_case(operation, mode, extra,
                                                                     resolver_error=resolver_error)
                            self.assertEqual(calls, [])
                            self.assertEqual(status, 1)
                            self.assertEqual(report["error_code"], "InvalidInput")
                            self.assertEqual(report["output_state"], "not_started")
                            self.assertIs(report["source_modified"], False)
                            self.assertIs(report["worker_stopped"], True)

    def test_effective_storage_equality_small_and_omitted_wire_fields(self):
        for operation in ("verify", "backup", "restore", "migrate-to-rows", "compact-copy"):
            for mode in ("sqlite-checkpoint.v1", "sqlite-rows.v1"):
                if operation == "migrate-to-rows" and mode == "sqlite-rows.v1":
                    continue
                for extra, expected in (
                    ([], {}),
                    (["--max-checkpoint-bytes", "1024", "--max-database-bytes", "67584"],
                     {"max_checkpoint_bytes": 1024, "max_database_bytes": 67584}),
                    (["--max-checkpoint-bytes", "4096", "--max-database-bytes", "73728"],
                     {"max_checkpoint_bytes": 4096, "max_database_bytes": 73728}),
                    (["--max-checkpoint-bytes", "1024"], {"max_checkpoint_bytes": 1024}),
                    (["--max-database-bytes", "134283264"], {"max_database_bytes": 134283264}),
                    (["--max-checkpoint-bytes", "536870912", "--max-database-bytes", "1073807360"],
                     {"max_checkpoint_bytes": 536870912, "max_database_bytes": 1073807360}),
                ):
                    with self.subTest(operation=operation, mode=mode, extra=extra):
                        status, report, calls = self.storage_case(operation, mode, extra)
                        self.assertEqual(status, 0)
                        self.assertEqual(report["status"], "verified")
                        self.assertEqual(calls[0], "resolve")
                        flags = [item[0] for item in calls[1:]]
                        self.assertEqual(flags, ["--broker-compact-capabilities", "--broker-compact-copy"]
                                         if operation == "compact-copy" else ["--broker-maintenance"])
                        request = calls[-1][1]
                        self.assertEqual(
                            request["source"], {"directory": SOURCE, "create_directory": False, **expected}
                        )
                        if operation != "verify":
                            self.assertEqual(
                                request["destination"], {"directory": DESTINATION, "create_directory": True, **expected}
                            )

    def invoke(self, execute, extra: list[str] | None = None):
        output = io.StringIO()
        with (
            patch.object(store_cli, "resolve_local_worker", return_value=Path("/never-executed")),
            patch.object(store_cli, "_execute", side_effect=execute),
            redirect_stdout(output),
        ):
            code = store_cli.main(
                [
                    "compact-copy",
                    "--domain",
                    "synthetic",
                    "--source",
                    SOURCE,
                    "--destination",
                    DESTINATION,
                    *(extra or []),
                ]
            )
        return code, json.loads(output.getvalue())

    def test_capability_before_copy_and_closed_versioned_request(self):
        calls = []

        def execute(binary, frame, timeout, flag):
            calls.append(flag)
            self.assertGreater(timeout, 0)
            if flag == "--broker-compact-capabilities":
                self.assertEqual(frame, b"")
                return (
                    b'{"schema":"cigar.storage-compact-capabilities.v1",'
                    b'"capability":"storage.compact-copy.v1","supported":true}'
                )
            request = json.loads(frame)
            self.assertEqual(
                set(request),
                {
                    "schema",
                    "required_capability",
                    "domain",
                    "mode",
                    "source",
                    "destination",
                    "timeout_seconds",
                    "max_cells",
                    "max_proof_bytes",
                },
            )
            self.assertEqual(request["source"]["create_directory"], False)
            self.assertEqual(request["destination"]["create_directory"], True)
            self.assertEqual(request["max_cells"], 100)
            return json.dumps({"ok": True, "result": compact_result()}).encode()

        code, report = self.invoke(execute, ["--max-cells", "100"])
        self.assertEqual(code, 0)
        self.assertEqual(calls, ["--broker-compact-capabilities", "--broker-compact-copy"])
        self.assertEqual(report["schema"], "cigar.store-compact-cli.v1")
        self.assertFalse(report["activated"])

    def test_preflight_io_failure_preserves_code_and_cleanup_without_copy(self):
        calls = []

        def execute(*args):
            calls.append(args[3])
            raise store_cli._Failure("Transport", started=True, stopped=False)

        code, report = self.invoke(execute)
        self.assertEqual(code, 1)
        self.assertEqual(calls, ["--broker-compact-capabilities"])
        self.assertEqual(report["error_code"], "Transport")
        self.assertEqual(report["output_state"], "not_started")
        self.assertFalse(report["worker_stopped"])

    def test_capability_closed_types_and_duplicates_refused(self):
        for raw in (
            b'{"schema":"cigar.storage-compact-capabilities.v1","capability":"storage.compact-copy.v1","supported":1}',
            b'{"supported":false}',
            b'{"supported":true,"supported":true}',
        ):
            with self.assertRaises((ValueError, store_cli._Failure)):
                store_cli._compact_capability(raw)

    def test_full_proof_types_statistics_modes_and_old_reply_refused(self):
        for mode in ("sqlite-checkpoint.v1", "sqlite-rows.v1"):
            result = compact_result(mode)
            self.assertEqual(
                store_cli._reply(json.dumps({"ok": True, "result": result}).encode(), "compact-copy", mode), result
            )
            for key, value in (
                ("cell_count", True),
                ("cell_bytes", 1.0),
                ("cell_bytes", 4 * 1024**3 + 1),
                ("output_freelist_count", 1),
                ("source_file_bytes", 1),
                ("source_page_count", 0),
                ("output_page_count", 13),
                ("full_cells_sha256", "A" * 64),
                ("extra", "untrusted"),
            ):
                bad = {**result, key: value}
                with self.assertRaises(ValueError):
                    store_cli._reply(json.dumps({"ok": True, "result": bad}).encode(), "compact-copy", mode)
            with self.assertRaises(ValueError):
                store_cli._reply(json.dumps({"ok": True, "result": result}).encode(), "backup", mode)

    def test_zero_savings_valid_without_reduction_claim(self):
        result = deepcopy(compact_result())
        result.update(source_page_count=8, source_freelist_count=0, source_file_bytes=8 * 4096)
        self.assertEqual(store_cli._compact_result(result, result["mode"]), result)

    def test_known_compact_refusal_retains_uncertain_output_no_retry(self):
        calls = []

        def execute(*args):
            calls.append(args[3])
            if len(calls) == 1:
                return (
                    b'{"schema":"cigar.storage-compact-capabilities.v1",'
                    b'"capability":"storage.compact-copy.v1","supported":true}'
                )
            return (
                b'{"ok":false,"error":"Integrity","source_modified":false,'
                b'"output_state":"unverified_possible","retry":"reconcile_output"}'
            )

        code, report = self.invoke(execute)
        self.assertEqual(code, 1)
        self.assertEqual(len(calls), 2)
        self.assertEqual(report["retry"], "reconcile_output")
        self.assertFalse(report["source_modified"])

    def test_bad_bounds_refused_before_worker_resolution(self):
        with patch.object(store_cli, "resolve_local_worker") as resolve, redirect_stdout(io.StringIO()):
            for extra in (
                ["--max-cells", "0"],
                ["--max-proof-bytes", "65535"],
                ["--max-proof-bytes", str(4 * 1024**3 + 1)],
            ):
                self.assertEqual(
                    store_cli.main(
                        [
                            "compact-copy",
                            "--domain",
                            "synthetic",
                            "--source",
                            SOURCE,
                            "--destination",
                            DESTINATION,
                            *extra,
                        ]
                    ),
                    1,
                )
        resolve.assert_not_called()

    def test_missing_capability_and_submitted_limits_are_not_verified(self):
        for advertised in (False, None):
            calls = []

            def execute(*args, calls=calls, advertised=advertised):
                calls.append(args[3])
                value = {"schema": "cigar.storage-compact-capabilities.v1", "supported": advertised is None}
                if advertised is not None:
                    value["capability"] = "storage.compact-copy.v1"
                return json.dumps(value).encode()

            code, report = self.invoke(execute)
            self.assertEqual(code, 1)
            self.assertEqual(report["error_code"], "UnsupportedCapability")
            self.assertEqual(calls, ["--broker-compact-capabilities"])
        for limits, body in (
            (["--max-cells", "10"], compact_result()),
            (["--max-proof-bytes", "65536"], {**compact_result(), "cell_bytes": 65537}),
            ([], {**compact_result(), "source_page_count": 65792, "source_file_bytes": 65792 * 4096}),
        ):

            def execute(*args, body=body):
                if args[3] == "--broker-compact-capabilities":
                    return (
                        b'{"schema":"cigar.storage-compact-capabilities.v1",'
                        b'"capability":"storage.compact-copy.v1","supported":true}'
                    )
                return json.dumps({"ok": True, "result": body}).encode()

            code, report = self.invoke(execute, limits)
            self.assertEqual(code, 1)
            self.assertEqual(report["error_code"], "Transport")
            self.assertEqual(report["output_state"], "unverified_possible")


if __name__ == "__main__":
    unittest.main()
