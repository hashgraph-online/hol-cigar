from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
import struct
import sys
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock
import zipfile
import xml.etree.ElementTree as ET

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import context_distribution as distribution  # noqa: E402
import context_platforms  # noqa: E402
import context_sdk_inputs  # noqa: E402
import qualify_context_distribution as qualification  # noqa: E402
from context_sdk_cases import build_cases  # noqa: E402
from release_lib import ReleaseError  # noqa: E402


class DistributionBoundaryTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="cigar-distribution-test-")
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name).resolve()

    def test_complete_platform_inventory_requires_eleven_archives(self):
        platforms = context_platforms.platforms()
        self.assertEqual(len(platforms), 7)
        files = distribution.artifact_names(set(platforms))
        self.assertEqual(len(files), 11)
        self.assertIn(
            f"hol-cigar-windows-ipc-{distribution.SOURCE_VERSIONS['hol-cigar-windows-ipc']}.crate",
            files,
        )
        self.assertEqual(sum(name.endswith(".whl") for name in files), 7)
        self.assertIn(
            f"hol_cigar-{distribution.PYTHON_VERSION}-py3-none-win_amd64.whl", files
        )
        self.assertIn(
            f"hol_cigar-{distribution.PYTHON_VERSION}-py3-none-musllinux_1_2_aarch64.whl",
            files,
        )
        with self.assertRaises(ReleaseError):
            distribution.artifact_names({"freebsd-x64"})

    def test_missing_platform_cannot_pass_even_with_updated_archive_hashes(self):
        with self.assertRaisesRegex(ReleaseError, "inventory"):
            distribution.verify_packages(
                self.directory, {key: {} for key in context_platforms.platforms()}
            )

    def test_diagnostic_and_incomplete_candidates_cannot_qualify_a_release(self):
        candidate = {
            "schema": "cigar.context-distribution-candidate.v1",
            "release": distribution.VERSION,
            "source_binding": {"clean": True},
            "diagnostic": True,
            "platforms": ["darwin-arm64"],
        }
        path = self.directory / "candidate.json"
        path.write_text(json.dumps(candidate))
        with self.assertRaisesRegex(ReleaseError, "diagnostic"):
            distribution.verify_candidate(self.directory)
        candidate["diagnostic"] = False
        path.write_text(json.dumps(candidate))
        with self.assertRaisesRegex(ReleaseError, "matrix"):
            distribution.verify_candidate(self.directory)

    def test_archive_traversal_links_and_duplicate_members_are_rejected(self):
        for kind in ("traversal", "link", "duplicate"):
            with self.subTest(kind=kind):
                path = self.directory / f"{kind}.tgz"
                with tarfile.open(path, "w:gz") as archive:
                    member = tarfile.TarInfo(
                        "../escape" if kind == "traversal" else "package/file"
                    )
                    member.size = 1
                    if kind == "link":
                        member.type = tarfile.SYMTYPE
                        member.linkname = "/outside"
                    archive.addfile(member, io.BytesIO(b"x"))
                    if kind == "duplicate":
                        archive.addfile(member, io.BytesIO(b"y"))
                with self.assertRaises(ReleaseError):
                    distribution.archive_files(path)
        self.assertFalse((self.directory.parent / "escape").exists())

    def test_oversized_archive_is_rejected_before_member_is_read(self):
        path = self.directory / "large.whl"
        with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("payload", b"0" * 2048)
        with (
            mock.patch.object(distribution, "MAX_FILE", 1024),
            self.assertRaisesRegex(ReleaseError, "limits"),
        ):
            distribution.archive_files(path)

    def test_windows_source_binding_rejects_links_and_matches_regular_bytes(self):
        path = self.directory / "source.py"
        path.write_bytes(b"source\n")
        self.assertEqual(
            context_sdk_inputs.windows_source_digest(self.directory, path),
            hashlib.sha256(b"source\n").hexdigest(),
        )
        link = self.directory / "alias.py"
        link.symlink_to(path)
        with self.assertRaisesRegex(ReleaseError, "link"):
            context_sdk_inputs.windows_source_digest(self.directory, link)
        with self.assertRaisesRegex(ReleaseError, "outside"):
            context_sdk_inputs.windows_source_digest(self.directory / "child", path)

    def test_native_format_rejects_wrong_architecture_and_deployment_floor(self):
        # Minimal Mach-O executable header with a macOS LC_BUILD_VERSION command.
        data = bytearray(64)
        struct.pack_into(
            "<IIIIIIII", data, 0, 0xFEEDFACF, 0x0100000C, 0, 2, 1, 24, 0, 0
        )
        struct.pack_into("<IIIIII", data, 32, 0x32, 24, 1, 11 << 16, 11 << 16, 0)
        path = self.directory / "worker"
        path.write_bytes(data)
        self.assertEqual(
            context_platforms.inspect_binary(path, "darwin-arm64")["minimum_os"],
            [11, 0, 0],
        )
        with self.assertRaisesRegex(ReleaseError, "architecture"):
            context_platforms.inspect_binary(path, "darwin-x64")
        struct.pack_into("<I", data, 44, 12 << 16)
        path.write_bytes(data)
        with self.assertRaisesRegex(ReleaseError, "floor"):
            context_platforms.inspect_binary(path, "darwin-arm64")
        path.write_bytes(b"not executable" * 5)
        for platform_id in context_platforms.platforms():
            with self.subTest(platform=platform_id), self.assertRaises(ReleaseError):
                context_platforms.inspect_binary(path, platform_id)

    def test_windows_ctime_uses_consistent_apis_and_still_detects_mutation(self):
        path = self.directory / "stable.py"
        path.write_bytes(b"unchanged")
        metadata = path.stat()
        values = {
            key: getattr(metadata, key)
            for key in ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns")
        }
        opened = SimpleNamespace(
            **(values | {"st_ctime_ns": values["st_ctime_ns"] + 100})
        )
        with mock.patch.object(context_sdk_inputs.os, "fstat", return_value=opened):
            self.assertEqual(
                context_sdk_inputs.windows_source_digest(self.directory, path),
                hashlib.sha256(b"unchanged").hexdigest(),
            )
        changed = SimpleNamespace(
            **(values | {"st_ctime_ns": values["st_ctime_ns"] + 101})
        )
        with mock.patch.object(
            context_sdk_inputs.os, "fstat", side_effect=[opened, changed]
        ):
            with self.assertRaisesRegex(ReleaseError, "changed while reading"):
                context_sdk_inputs.windows_source_digest(self.directory, path)

    def test_old_and_new_qualifiers_share_the_full_seeded_case_set(self):
        cases = build_cases(distribution.ROOT)
        self.assertEqual(len(cases), 172)
        self.assertEqual(cases, build_cases(distribution.ROOT))
        self.assertEqual(sum(case["domain"].startswith("seed-") for case in cases), 100)
        self.assertTrue(any(case["request"].get("allowed") for case in cases))
        self.assertTrue(
            any(
                "索引" in document["text"]
                for case in cases
                for document in case["documents"]
            )
        )

    def test_windows_system_rng_is_allowed_but_third_party_runtime_is_rejected(self):
        data = bytearray(1024)
        data[:2] = b"MZ"
        struct.pack_into("<I", data, 0x3C, 0x80)
        data[0x80:0x84] = b"PE\0\0"
        struct.pack_into("<HH", data, 0x84, 0x8664, 1)
        struct.pack_into("<H", data, 0x94, 240)
        struct.pack_into("<H", data, 0x98, 0x20B)
        struct.pack_into("<II", data, 0x98 + 120, 0x1000, 40)
        struct.pack_into("<IIII", data, 0x98 + 240 + 8, 512, 0x1000, 512, 512)
        struct.pack_into("<IIIII", data, 512, 1, 0, 0, 0x1060, 1)
        path = self.directory / "worker.exe"
        for dll, valid in (
            (b"bcryptprimitives.dll", True),
            (b"vendorprimitives.dll", False),
        ):
            data[608:629] = dll + b"\0"
            path.write_bytes(data)
            if valid:
                self.assertEqual(
                    context_platforms.inspect_binary(path, "win32-x64")["needed"],
                    [dll.decode()],
                )
            else:
                with self.assertRaisesRegex(ReleaseError, "non-system DLL"):
                    context_platforms.inspect_binary(path, "win32-x64")


class NativeStreamingReceiptTests(unittest.TestCase):
    """Real validate_native/report/log joins with synthetic artifact bytes.

    Only native binary/source-archive semantic inspection is mocked; no native
    program is executed and these fixtures cannot qualify a release artifact.
    """

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="cigar-native-receipt-test-")
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.platform = "darwin-arm64"
        self.binding = {
            "clean": True,
            "files": {
                "Cargo.toml": "a" * 64,
                "scripts/release/build_context_worker.py": distribution.file_record(
                    distribution.ROOT / "scripts/release/build_context_worker.py"
                )["sha256"],
            },
        }
        metadata = context_platforms.platforms()[self.platform]
        native = self.directory / "native" / self.platform
        native.mkdir(parents=True)
        source = self.directory / "source"
        source.mkdir()
        worker = native / metadata["executable"]
        worker.write_bytes(b"synthetic worker, never executed")
        archive = source / f"hol-cigar-{distribution.VERSION}.crate"
        archive.write_bytes(b"synthetic crate, never imported")
        self.closure = {
            "archives": {"hol-cigar": distribution.file_record(archive)["sha256"]}
        }
        manifest = {
            "core_version": distribution.VERSION,
            "sdk_release": distribution.VERSION,
            "protocol": distribution.PROTOCOL,
            "target": metadata["target"],
            "sha256": distribution.file_record(worker)["sha256"],
            "source_archive_sha256": distribution.file_record(archive)["sha256"],
            "source_archives_sha256": self.closure["archives"],
        }
        (native / "manifest.json").write_text(json.dumps(manifest))
        (native / "source-closure.json").write_text(json.dumps(self.closure))
        logs = self.directory / "logs"
        logs.mkdir()
        names = [
            "cargo-version",
            "rustc-version",
            "package",
            "build",
            "core-tests",
            "adapter-tests",
            "worker-version",
            "worker-compile",
            "dependencies",
            "stalled-worker-build",
        ]
        rows = []
        for name in names:
            stdout = logs / f"{name}.stdout"
            stderr = logs / f"{name}.stderr"
            stdout.write_bytes(b"synthetic output\n")
            stderr.write_bytes(b"")
            rows.append(
                {
                    "name": name,
                    "argv": ["synthetic-only"],
                    "exit_code": 0,
                    "elapsed_seconds": 0.01,
                    "stdout_sha256": distribution.file_record(stdout)["sha256"],
                    "stderr_sha256": distribution.file_record(stderr)["sha256"],
                    "captured_bytes": [stdout.stat().st_size, 0],
                    "capture_limits": [4 * 1024 * 1024, 4 * 1024 * 1024],
                    "primary_error": None,
                    "cleanup_errors": [],
                    "cleanup_complete": True,
                    "command_timeout_seconds": 1800,
                    "cleanup_seconds": 5,
                    "work_end_seconds": 10000.0,
                    "first_failure_end_seconds": None,
                    "inherited_process_group": True,
                }
            )
        for row in rows:
            (logs / f"{row['name']}.receipt.json").write_text(json.dumps(row))
        self.report = {
            "schema": "cigar.native-worker-build.v1",
            "status": "native-tested",
            "platform": self.platform,
            "target": metadata["target"],
            "source_binding": self.binding,
            "checks": rows,
            "files": {
                path.relative_to(self.directory).as_posix(): distribution.file_record(
                    path
                )
                for path in self.directory.rglob("*")
                if path.is_file()
            },
            "worker": manifest,
            "binary": {"synthetic": True},
        }

    def write_report(self):
        path = self.directory / "build.json"
        path.write_text(json.dumps(self.report))
        return path

    def validate(self, *, diagnostic=False):
        self.write_report()
        with (
            mock.patch.object(
                distribution.context_native_sources,
                "inspect",
                return_value=(self.closure, None, None, None),
            ),
            mock.patch.object(
                context_platforms, "inspect_binary", return_value={"synthetic": True}
            ),
        ):
            return distribution.validate_native(
                self.directory, self.platform, self.binding, diagnostic=diagnostic
            )

    def make_legacy(self):
        streaming = {
            "captured_bytes",
            "capture_limits",
            "primary_error",
            "cleanup_errors",
            "command_timeout_seconds",
            "cleanup_seconds",
            "work_end_seconds",
            "first_failure_end_seconds",
            "cleanup_complete",
            "inherited_process_group",
        }
        for row in self.report["checks"]:
            for key in streaming:
                row.pop(key)

    def test_current_complete_streaming_receipts_pass_real_validator(self):
        self.assertEqual(self.validate(), self.report)
        self.assertEqual(self.validate(diagnostic=True), self.report)

    def test_zero_exit_cannot_mask_primary_cleanup_or_incomplete_receipt(self):
        for key, value in [
            ("primary_error", "TimeoutError"),
            ("cleanup_errors", ["RetainedPipeOwner"]),
            ("cleanup_complete", False),
            ("cleanup_complete", 1),
            ("inherited_process_group", False),
            ("first_failure_end_seconds", 10005.0),
            ("cleanup_errors", None),
            ("primary_error", False),
        ]:
            with self.subTest(field=key, value=value):
                saved = json.loads(json.dumps(self.report))
                self.report["checks"][0][key] = value
                with self.assertRaises(ReleaseError):
                    self.validate()
                self.report = saved

    def test_partial_streaming_fields_are_rejected_even_for_legacy_diagnostic(self):
        self.make_legacy()
        self.binding["files"]["scripts/release/build_context_worker.py"] = "b" * 64
        self.report["checks"][0]["cleanup_complete"] = True
        with self.assertRaisesRegex(ReleaseError, "incomplete"):
            self.validate(diagnostic=True)

    def test_legacy_marker_free_diagnostic_remains_supported(self):
        self.make_legacy()
        self.binding["files"]["scripts/release/build_context_worker.py"] = "b" * 64
        self.assertEqual(self.validate(diagnostic=True), self.report)

    def test_current_builder_marker_free_diagnostic_is_rejected(self):
        self.make_legacy()
        with self.assertRaisesRegex(ReleaseError, "missing"):
            self.validate(diagnostic=True)

    def test_legacy_marker_free_final_release_is_rejected(self):
        self.make_legacy()
        self.binding["files"]["scripts/release/build_context_worker.py"] = "b" * 64
        with self.assertRaisesRegex(ReleaseError, "missing"):
            self.validate()

    def test_streaming_capture_or_timing_malformed_records_are_rejected(self):
        for key, value in [
            ("captured_bytes", [True, 0]),
            ("captured_bytes", [-1, 0]),
            ("captured_bytes", [4 * 1024 * 1024 + 1, 0]),
            ("capture_limits", [4 * 1024 * 1024]),
            ("capture_limits", [0, 4 * 1024 * 1024]),
            ("command_timeout_seconds", True),
            ("command_timeout_seconds", 1801),
            ("cleanup_seconds", 6),
            ("work_end_seconds", -1),
            ("elapsed_seconds", 1801),
            ("elapsed_seconds", "0.01"),
            ("exit_code", False),
        ]:
            with self.subTest(field=key, value=value):
                saved = json.loads(json.dumps(self.report))
                self.report["checks"][0][key] = value
                with self.assertRaises(ReleaseError):
                    self.validate()
                self.report = saved

    def test_missing_streaming_field_is_rejected(self):
        del self.report["checks"][0]["primary_error"]
        with self.assertRaisesRegex(ReleaseError, "incomplete"):
            self.validate()

    def test_missing_published_receipt_is_rejected(self):
        relative = "logs/build.receipt.json"
        del self.report["files"][relative]
        (self.directory / relative).unlink()
        with self.assertRaisesRegex(ReleaseError, "receipt differs"):
            self.validate()

    def test_rehashed_foreign_published_receipt_is_rejected(self):
        relative = "logs/build.receipt.json"
        path = self.directory / relative
        foreign = json.loads(path.read_bytes())
        foreign["elapsed_seconds"] = 0.02
        path.write_text(json.dumps(foreign))
        self.report["files"][relative] = distribution.file_record(path)
        with self.assertRaisesRegex(ReleaseError, "receipt differs"):
            self.validate()

    def test_rehashed_capture_length_cannot_override_real_log_size(self):
        row = next(row for row in self.report["checks"] if row["name"] == "build")
        row["captured_bytes"][0] = 1
        relative = "logs/build.receipt.json"
        path = self.directory / relative
        path.write_text(json.dumps(row))
        self.report["files"][relative] = distribution.file_record(path)
        with self.assertRaisesRegex(ReleaseError, "log length"):
            self.validate()

    def test_streaming_validation_preserves_log_hash_join(self):
        (self.directory / "logs/build.stdout").write_bytes(b"foreign output")
        with self.assertRaises(ReleaseError):
            self.validate()


class NativeOfflinePackageReceiptTests(unittest.TestCase):
    """Real receipt validation; synthetic archives do not qualify native builds."""

    setUp = NativeStreamingReceiptTests.setUp
    write_report = NativeStreamingReceiptTests.write_report
    validate = NativeStreamingReceiptTests.validate

    def refresh(self):
        for row in self.report["checks"]:
            (self.directory / f"logs/{row['name']}.receipt.json").write_text(
                json.dumps(row)
            )
        self.report["files"] = {
            p.relative_to(self.directory).as_posix(): distribution.file_record(p)
            for p in self.directory.rglob("*")
            if p.is_file() and p.name != "build.json"
        }

    def offline(self):
        import io
        import tarfile
        import hashlib

        adapter = distribution.context_native_sources.ADAPTER
        version = distribution.SOURCE_VERSIONS[adapter]
        members = {
            "Cargo.toml": f'[package]\nname="{adapter}"\nversion="{version}"\npublish=["crates-io"]\n'.encode(),
            "src/lib.rs": b"pub fn fixture() {}\n",
        }
        archive = self.directory / "source" / f"{adapter}-{version}.crate"
        with tarfile.open(archive, "w:gz") as tar:
            for name, body in members.items():
                info = tarfile.TarInfo(f"{adapter}-{version}/{name}")
                info.size = len(body)
                info.mode = 0o644
                tar.addfile(info, io.BytesIO(body))
        self.meta = {
            "schema": "cigar.offline-package-source.v1",
            "vendor_input": "/inputs/vendor",
            "vendor_files": {
                "fixture-1/src/lib.rs": {
                    "bytes": 3,
                    "sha256": hashlib.sha256(b"abc").hexdigest(),
                }
            },
            "adapter_archive": f"/target/package/{archive.name}",
            "adapter_archive_sha256": distribution.file_record(archive)["sha256"],
            "adapter_files": {
                n: hashlib.sha256(b).hexdigest() for n, b in members.items()
            },
            "registry_publication_proven": False,
        }
        self.config = '[source.crates-io]\nreplace-with="native-package-source"\n[source.native-package-source]\ndirectory="/out/worker/package-vendor"\n'
        row = json.loads(json.dumps(self.report["checks"][0]))
        row["name"] = "package-adapter"
        row["argv"] = [
            "cargo",
            "package",
            "--locked",
            "--no-verify",
            "--offline",
            "-p",
            adapter,
        ]
        self.report["checks"].append(row)
        for suffix in ("stdout", "stderr"):
            (self.directory / f"logs/package-adapter.{suffix}").write_bytes(
                (self.directory / f"logs/cargo-version.{suffix}").read_bytes()
            )
        package = next(r for r in self.report["checks"] if r["name"] == "package")
        package["argv"] = [
            "cargo",
            "package",
            "--locked",
            "--no-verify",
            "--offline",
            "--config",
            "/out/worker/package-source.toml",
            "-p",
            "hol-cigar",
        ]
        self.publish()

    def publish(self):
        (self.directory / "package-source.json").write_text(json.dumps(self.meta))
        (self.directory / "package-source.toml").write_text(self.config)
        self.refresh()

    def test_current_offline_receipts_pass(self):
        self.offline()
        self.assertEqual(self.validate(), self.report)
        self.assertEqual(self.validate(diagnostic=True), self.report)

    def test_adapter_requires_both_registered_metadata_files(self):
        self.offline()
        for name in ("package-source.json", "package-source.toml"):
            saved = self.report["files"].pop(name)
            with self.assertRaises(ReleaseError):
                self.validate()
            self.report["files"][name] = saved

    def test_metadata_body_must_match_registered_hash(self):
        self.offline()
        (self.directory / "package-source.json").write_text("{}")
        with self.assertRaises(ReleaseError):
            self.validate()

    def test_rehashed_schema_authority_and_adapter_inventory_are_checked(self):
        self.offline()
        for key, value in [
            ("schema", "foreign"),
            ("registry_publication_proven", True),
            ("adapter_archive_sha256", "a" * 64),
            ("adapter_files", {}),
            ("adapter_archive", "/wrong.crate"),
            ("vendor_input", "relative"),
        ]:
            with self.subTest(key=key):
                old = self.meta[key]
                self.meta[key] = value
                self.publish()
                with self.assertRaises(ReleaseError):
                    self.validate()
                self.meta[key] = old
        self.publish()

    def test_vendor_rows_are_bounded_and_canonical(self):
        self.offline()
        for rows in [
            {"../escape": {"bytes": 3, "sha256": "a" * 64}},
            {"safe": {"bytes": True, "sha256": "a" * 64}},
            {"safe": {"bytes": 64 * 1024**2 + 1, "sha256": "a" * 64}},
            {"safe": {"bytes": 3, "sha256": "invalid"}},
        ]:
            self.meta["vendor_files"] = rows
            self.publish()
            with self.assertRaises(ReleaseError):
                self.validate()

    def test_source_replacement_and_locked_offline_commands_are_exact(self):
        self.offline()
        self.config = self.config.replace(
            "/out/worker/package-vendor", "/foreign/vendor"
        )
        self.publish()
        with self.assertRaises(ReleaseError):
            self.validate()
        self.config = self.config.replace(
            "/foreign/vendor", "/out/worker/package-vendor"
        )
        self.publish()
        for name in ("package-adapter", "package"):
            row = next(r for r in self.report["checks"] if r["name"] == name)
            old = row["argv"][:]
            row["argv"].remove("--offline")
            self.refresh()
            with self.assertRaises(ReleaseError):
                self.validate()
            row["argv"] = old

    def test_duplicate_unexpected_and_failed_checks_remain_denied(self):
        self.offline()
        row = self.report["checks"][-1]
        self.report["checks"].append(dict(row))
        with self.assertRaises(ReleaseError):
            self.validate()
        self.report["checks"].pop()
        row["name"] = "unexpected"
        self.refresh()
        with self.assertRaises(ReleaseError):
            self.validate()
        row["name"] = "package-adapter"
        row["primary_error"] = "TimeoutError"
        self.refresh()
        with self.assertRaises(ReleaseError):
            self.validate()

    def test_offline_adapter_receipt_and_log_joins_remain_required(self):
        self.offline()
        self.report["files"].pop("logs/package-adapter.receipt.json")
        with self.assertRaises(ReleaseError):
            self.validate()
        self.refresh()
        (self.directory / "logs/package-adapter.stdout").write_bytes(b"foreign")
        self.refresh()
        with self.assertRaises(ReleaseError):
            self.validate()

    def test_metadata_without_adapter_check_is_denied(self):
        self.offline()
        self.report["checks"].pop()
        with self.assertRaises(ReleaseError):
            self.validate()


class InstalledDependencyGroupsTests(unittest.TestCase):
    def test_invalid_python_group_contracts_refuse_before_install(self):
        import qualify_context_distribution as qualification

        for fault in (
            "missing-group",
            "missing-root",
            "wrong-version",
            "duplicate-root",
            "duplicate-lock",
        ):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                base = root / "sdk/python"
                base.mkdir(parents=True)
                project = '[dependency-groups]\nprov-test=["prov==3.2.2","rdflib==7.6.0"]\ntelemetry-test=["opentelemetry-sdk==1.45.2"]\n'
                lock = "".join(
                    "[[package]]\nname="
                    + json.dumps(name)
                    + "\nversion="
                    + json.dumps(version)
                    + "\n"
                    for name, version in {
                        "pytest": "9.1.1",
                        "hypothesis": "6.168.0",
                        "prov": "3.2.2",
                        "rdflib": "7.6.0",
                        "opentelemetry-sdk": "1.45.2",
                    }.items()
                )
                if fault == "missing-group":
                    project = project.split("telemetry-test")[0]
                elif fault == "missing-root":
                    project = project.replace(',"rdflib==7.6.0"', "")
                elif fault == "wrong-version":
                    project = project.replace("prov==3.2.2", "prov==9.9.9")
                elif fault == "duplicate-root":
                    project = project.replace(
                        '"prov==3.2.2"', '"prov==3.2.2","prov==3.2.2"'
                    )
                else:
                    lock += '[[package]]\nname="prov"\nversion="3.2.2"\n'
                (base / "pyproject.toml").write_text(project)
                (base / "uv.lock").write_text(lock)
                with self.assertRaises(ReleaseError):
                    qualification.installed_test_dependencies(root)

    def test_full_mandatory_groups_use_locked_versions(self):
        import qualify_context_distribution as qualification

        requirements = qualification.installed_test_dependencies(qualification.ROOT)
        self.assertIn("prov==3.2.2", requirements)
        self.assertIn("rdflib==7.6.0", requirements)
        self.assertIn("opentelemetry-sdk==1.45.2", requirements)
        self.assertTrue(any(value.startswith("pytest==") for value in requirements))
        self.assertTrue(any(value.startswith("hypothesis==") for value in requirements))


class InstalledNodeDependencyTests(unittest.TestCase):
    def fixture(self):
        import base64
        import hashlib
        import io
        import tarfile
        import shutil
        import tempfile

        root = Path(tempfile.mkdtemp()).resolve()
        self.addCleanup(shutil.rmtree, root)
        (root / "sdk/typescript").mkdir(parents=True)
        names = {
            "@opentelemetry/api": "1.9.1",
            "@opentelemetry/core": "2.11.0",
            "@opentelemetry/resources": "2.11.0",
            "@opentelemetry/sdk-metrics": "2.11.0",
            "@opentelemetry/semantic-conventions": "1.43.0",
            "@bufbuild/protobuf": "2.12.1",
        }
        (root / "sdk/typescript/package.json").write_text(
            json.dumps({"devDependencies": {"@opentelemetry/sdk-metrics": "2.11.0"}})
        )
        rows, lock = [], "packages:\n"
        for index, (name, version) in enumerate(names.items()):
            path = root / f"{index}.tgz"
            body = json.dumps({"name": name, "version": version}).encode()
            with tarfile.open(path, "w:gz") as archive:
                entry = tarfile.TarInfo("package/package.json")
                entry.size = len(body)
                archive.addfile(entry, io.BytesIO(body))
            raw = path.read_bytes()
            integrity = (
                "sha512-" + base64.b64encode(hashlib.sha512(raw).digest()).decode()
            )
            lock += (
                f"  '{name}@{version}':\n    resolution: {{integrity: {integrity}}}\n"
            )
            rows.append(
                dict(
                    name=name,
                    version=version,
                    path=str(path),
                    bytes=len(raw),
                    sha256=hashlib.sha256(raw).hexdigest(),
                    integrity=integrity,
                )
            )
        (root / "pnpm-lock.yaml").write_text(lock)
        manifest = root / "manifest.json"
        data = dict(
            schema="cigar.installed-node-test-dependencies.v1",
            source_lock_sha256=hashlib.sha256(lock.encode()).hexdigest(),
            packages=rows,
        )
        manifest.write_text(json.dumps(data))
        return root, manifest, data

    def test_authentic_local_test_only_closure(self):
        import qualify_context_distribution as qualification

        root, manifest, data = self.fixture()
        self.assertEqual(
            qualification.installed_node_test_dependencies(root, manifest),
            [Path(row["path"]) for row in data["packages"]],
        )

    def test_actual_prepare_refuses_invalid_inputs_before_output_or_runner(self):
        import qualify_context_distribution as qualification

        for fault in ("python-group", "node-manifest"):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                base = root / "sdk/python"
                base.mkdir(parents=True)
                project = '[dependency-groups]\nprov-test=["prov==3.2.2","rdflib==7.6.0"]\ntelemetry-test=["opentelemetry-sdk==1.45.2"]\n'
                if fault == "python-group":
                    project = '[project]\nname="fixture"\n'
                (base / "pyproject.toml").write_text(project)
                (base / "uv.lock").write_text(
                    "".join(
                        "[[package]]\nname="
                        + json.dumps(name)
                        + "\nversion="
                        + json.dumps(version)
                        + "\n"
                        for name, version in {
                            "pytest": "9.1.1",
                            "hypothesis": "6.168.0",
                            "prov": "3.2.2",
                            "rdflib": "7.6.0",
                            "opentelemetry-sdk": "1.45.2",
                        }.items()
                    )
                )
                output = root / "MUST_NOT_EXIST"
                args = SimpleNamespace(
                    platform="linux-x64-gnu",
                    candidate=root / "candidate",
                    output=output,
                    runtime="current",
                    allow_diagnostic=False,
                    node_test_dependency_manifest=None,
                )
                with (
                    mock.patch.object(qualification, "ROOT", root),
                    mock.patch.object(qualification, "host_matches", return_value=True),
                    mock.patch.object(
                        qualification,
                        "runtime_versions",
                        return_value=qualification.RUNTIMES["current"],
                    ),
                    mock.patch.object(
                        distribution,
                        "verify_candidate",
                        return_value={
                            "platforms": ["linux-x64-gnu"],
                            "source_binding": {},
                            "diagnostic": False,
                        },
                    ),
                    mock.patch.object(context_sdk_inputs, "require_unchanged"),
                    mock.patch.object(distribution, "Runner") as runner,
                ):
                    with self.assertRaises(ReleaseError):
                        qualification.prepare(args)
                    runner.assert_not_called()
                self.assertFalse(output.exists())

    def test_registered_archive_oversize_refuses_before_file_read(self):
        import qualify_context_distribution as qualification

        root, manifest, data = self.fixture()
        data["packages"][0]["bytes"] = 16 * 1024 * 1024 + 1
        manifest.write_text(json.dumps(data))
        with mock.patch.object(distribution, "file_record") as read:
            with self.assertRaises(ReleaseError):
                qualification.installed_node_test_dependencies(root, manifest)
            read.assert_not_called()

    def test_reusable_generator_authenticates_and_exclusively_publishes(self):
        import context_node_test_inputs as inputs

        root, _, data = self.fixture()
        for row in data["packages"]:
            source = Path(row["path"])
            source.rename(
                root
                / (
                    row["name"].lstrip("@").replace("/", "-")
                    + "-"
                    + row["version"]
                    + ".tgz"
                )
            )
        output = root / "generated"
        result = inputs.generate(
            root, output, archive_directory=root, acquire=False, npm="MUST_NOT_EXECUTE"
        )
        document = json.loads(result.read_bytes())
        self.assertEqual(len(document["packages"]), 6)
        self.assertEqual(
            document["source_lock_sha256"],
            hashlib.sha256((root / "pnpm-lock.yaml").read_bytes()).hexdigest(),
        )
        with self.assertRaises(FileExistsError):
            inputs.generate(
                root,
                output,
                archive_directory=root,
                acquire=False,
                npm="MUST_NOT_EXECUTE",
            )

    def test_generator_rejects_ambiguous_lock_before_output(self):
        import context_node_test_inputs as inputs

        root, _, _ = self.fixture()
        lock = root / "pnpm-lock.yaml"
        lock.write_bytes(lock.read_bytes() + lock.read_bytes())
        output = root / "MUST_NOT_EXIST"
        with self.assertRaises(ReleaseError):
            inputs.generate(
                root,
                output,
                archive_directory=root,
                acquire=False,
                npm="MUST_NOT_EXECUTE",
            )
        self.assertFalse(output.exists())

    def test_missing_manifest_refuses(self):
        import qualify_context_distribution as qualification

        with self.assertRaises(ReleaseError):
            qualification.installed_node_test_dependencies(Path("."), None)

    def test_missing_duplicate_wrong_version_and_corrupt_archive_refuse(self):
        import qualify_context_distribution as qualification

        for fault in ("missing", "duplicate", "version", "corrupt", "lock"):
            with self.subTest(fault=fault):
                root, manifest, data = self.fixture()
                if fault == "missing":
                    data["packages"].pop()
                elif fault == "duplicate":
                    data["packages"][-1] = data["packages"][0]
                elif fault == "version":
                    data["packages"][3]["version"] = "9.9.9"
                elif fault == "corrupt":
                    Path(data["packages"][0]["path"]).write_bytes(b"invalid")
                elif fault == "lock":
                    (root / "pnpm-lock.yaml").write_text("packages:\n")
                manifest.write_text(json.dumps(data))
                with self.assertRaises(ReleaseError):
                    qualification.installed_node_test_dependencies(root, manifest)


class InstalledPythonWorkerSelectionTests(unittest.TestCase):
    def fixture(self, root, platform_id="darwin-arm64", executable=None):
        import qualify_context_distribution as qualification

        executable = (
            executable or context_platforms.platforms()[platform_id]["executable"]
        )
        worker = (
            root
            / "candidate/workers"
            / platform_id
            / "native"
            / platform_id
            / executable
        )
        worker.parent.mkdir(parents=True)
        worker.write_bytes(b"source-bound-native-fixture")
        manifest = {
            "sha256": distribution.file_record(worker)["sha256"],
            "target": platform_id,
        }
        (worker.parent / "manifest.json").write_text(json.dumps(manifest))
        venv = root / "wheel-venv"
        library = (
            venv / "Lib"
            if platform_id.startswith("win32-")
            else venv
            / "lib"
            / f"python{sys.version_info.major}.{sys.version_info.minor}"
        )
        bundled = library / "site-packages/cigar_sdk/_native" / platform_id / executable
        bundled.parent.mkdir(parents=True)
        bundled.write_bytes(worker.read_bytes())
        (bundled.parent / "manifest.json").write_text(json.dumps(manifest))
        return qualification, worker, venv, bundled

    def test_wheel_uses_installed_payload_and_sdist_uses_exact_candidate(self):
        for platform_id in ("darwin-arm64", "linux-x64-gnu", "win32-x64"):
            with (
                self.subTest(platform=platform_id),
                tempfile.TemporaryDirectory() as tmp,
            ):
                q, worker, venv, bundled = self.fixture(
                    Path(tmp).resolve(), platform_id
                )
                self.assertEqual(
                    q.python_test_worker("wheel", venv, platform_id, worker), bundled
                )
                self.assertNotEqual(bundled, worker)
                self.assertEqual(
                    q.python_test_worker("sdist", venv, platform_id, worker), worker
                )

    def test_missing_wheel_never_falls_back_to_valid_candidate(self):
        with tempfile.TemporaryDirectory() as tmp:
            q, worker, venv, bundled = self.fixture(Path(tmp).resolve())
            bundled.unlink()
            with self.assertRaises(ReleaseError):
                q.python_test_worker("wheel", venv, "darwin-arm64", worker)
            with self.assertRaises(ReleaseError):
                q.python_test_worker("published", venv, "darwin-arm64", worker)
            self.assertTrue(worker.is_file())

    def test_worker_bytes_and_full_manifest_must_match_verified_candidate(self):
        for fault in ("bytes", "manifest"):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as tmp:
                q, worker, venv, bundled = self.fixture(Path(tmp).resolve())
                if fault == "bytes":
                    bundled.write_bytes(b"foreign-worker")
                else:
                    manifest = json.loads(
                        (bundled.parent / "manifest.json").read_bytes()
                    )
                    manifest["target"] = "different-source-target"
                    (bundled.parent / "manifest.json").write_text(json.dumps(manifest))
                with self.assertRaises(ReleaseError):
                    q.python_test_worker("wheel", venv, "darwin-arm64", worker)

    def test_installed_leaf_parent_and_manifest_aliases_refuse(self):
        for fault in ("worker", "directory", "manifest"):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as tmp:
                q, worker, venv, bundled = self.fixture(Path(tmp).resolve())
                try:
                    if fault == "worker":
                        bundled.unlink()
                        bundled.symlink_to(worker)
                    elif fault == "manifest":
                        (bundled.parent / "manifest.json").unlink()
                        (bundled.parent / "manifest.json").symlink_to(
                            worker.parent / "manifest.json"
                        )
                    else:
                        bundled.unlink()
                        (bundled.parent / "manifest.json").unlink()
                        bundled.parent.rmdir()
                        bundled.parent.symlink_to(
                            worker.parent, target_is_directory=True
                        )
                except (OSError, NotImplementedError):
                    if sys.platform == "win32":
                        continue
                    raise
                with self.assertRaises(ReleaseError):
                    q.python_test_worker("wheel", venv, "darwin-arm64", worker)

    def prepare_fixture(self, root, *, skipped=False):
        q, worker, unused, bundled = self.fixture(root)
        output = root / "output"
        fixture = root / "stalled-worker"
        fixture.write_bytes(b"fixture")
        observed = []

        class FinishedSuites(Exception):
            pass

        class Runner:
            def __init__(self, directory, environment):
                self.environment = environment
                self.checks = []
                self.logs = directory / "logs"
                self.logs.mkdir()

            def run(self, name, command, **kwargs):
                if name.endswith("-venv"):
                    Path(command[-1]).mkdir()
                elif name.endswith("-install"):
                    kind = name.removesuffix("-install")
                    if kind == "wheel":
                        destination = (
                            output / "wheel-venv" / bundled.relative_to(unused)
                        )
                        destination.parent.mkdir(parents=True)
                        destination.write_bytes(worker.read_bytes())
                        (destination.parent / "manifest.json").write_bytes(
                            (worker.parent / "manifest.json").read_bytes()
                        )
                elif name.endswith("-tests"):
                    observed.append((name, Path(self.environment["CIGAR_TEST_WORKER"])))
                    marker = (
                        '<skipped message="requires explicit worker"/>'
                        if skipped
                        else ""
                    )
                    Path(command[-1]).write_text(
                        '<testsuites><testsuite><testcase name="test_real_closed_store_backup_restore_and_receipt_reconciliation" classname="test_store_cli">'
                        + marker
                        + "</testcase></testsuite></testsuites>"
                    )
                    return b"1 passed"
                elif name == "sdist-legacy-entrypoint":
                    raise FinishedSuites
                return b"{}"

        args = SimpleNamespace(
            platform="darwin-arm64",
            candidate=root / "candidate",
            output=output,
            runtime="current",
            allow_diagnostic=True,
            node_test_dependency_manifest=None,
            stalled_worker=fixture,
            uv="unused",
        )
        patches = (
            mock.patch.object(q, "host_matches", return_value=True),
            mock.patch.object(
                q, "runtime_versions", return_value=q.RUNTIMES["current"]
            ),
            mock.patch.object(q.context_sdk_inputs, "require_unchanged"),
            mock.patch.object(
                q.distribution,
                "verify_candidate",
                return_value={
                    "platforms": ["darwin-arm64"],
                    "source_binding": {},
                    "diagnostic": True,
                },
            ),
            mock.patch.object(q, "installed_test_dependencies", return_value=[]),
            mock.patch.object(q, "installed_node_test_dependencies", return_value=[]),
            mock.patch.object(
                q,
                "environment",
                return_value={"CIGAR_TEST_WORKER": "/never-use-published-fallback"},
            ),
            mock.patch.object(q.distribution, "Runner", Runner),
            mock.patch.object(q.shutil, "which", return_value="/declared/node"),
        )
        from contextlib import ExitStack

        with ExitStack() as stack:
            for patch in patches:
                stack.enter_context(patch)
            if skipped:
                with self.assertRaisesRegex(ReleaseError, "unexpectedly skipped"):
                    q.prepare(args)
            else:
                with self.assertRaises(FinishedSuites):
                    q.prepare(args)
        return observed, output / "wheel-venv" / bundled.relative_to(unused), worker

    def test_actual_prepare_sets_bundled_wheel_and_explicit_sdist_workers(self):
        with tempfile.TemporaryDirectory() as tmp:
            observed, bundled, worker = self.prepare_fixture(Path(tmp).resolve())
            self.assertEqual(
                observed, [("wheel-tests", bundled), ("sdist-tests", worker)]
            )

    def test_actual_prepare_retains_zero_unexpected_skips_gate(self):
        with tempfile.TemporaryDirectory() as tmp:
            observed, bundled, worker = self.prepare_fixture(
                Path(tmp).resolve(), skipped=True
            )
            self.assertEqual(observed, [("wheel-tests", bundled)])


class InstalledNodeRuntimeDependencyTests(unittest.TestCase):
    fixture = InstalledNodeDependencyTests.fixture

    def runtime_fixture(self):
        root, manifest, data = self.fixture()
        source = root / "sdk/typescript/package.json"
        package = json.loads(source.read_bytes())
        package.update(
            name="@hol-org/cigar",
            version=distribution.VERSION,
            dependencies={"@bufbuild/protobuf": "2.12.1"},
        )
        source.write_text(json.dumps(package))
        candidate = root / "hol-org-cigar-0.15.0.tgz"
        self.archive(candidate, package)
        return root, manifest, data, candidate

    def archive(self, path, package):
        body = json.dumps(package).encode()
        with tarfile.open(path, "w:gz") as archive:
            item = tarfile.TarInfo("package/package.json")
            item.size = len(body)
            archive.addfile(item, io.BytesIO(body))

    def replace_input(self, root, manifest, data, name, **extra):
        import base64

        row = next(row for row in data["packages"] if row["name"] == name)
        previous = row["integrity"]
        self.archive(
            Path(row["path"]), dict(name=name, version=row["version"], **extra)
        )
        raw = Path(row["path"]).read_bytes()
        row.update(
            bytes=len(raw),
            sha256=hashlib.sha256(raw).hexdigest(),
            integrity="sha512-"
            + base64.b64encode(hashlib.sha512(raw).digest()).decode(),
        )
        lock = root / "pnpm-lock.yaml"
        lock.write_text(lock.read_text().replace(previous, row["integrity"]))
        data["source_lock_sha256"] = hashlib.sha256(lock.read_bytes()).hexdigest()
        manifest.write_text(json.dumps(data))

    def test_only_authenticated_runtime_archives_selected(self):
        import qualify_context_distribution as q

        root, manifest, data, candidate = self.runtime_fixture()
        selected = q.installed_node_runtime_dependencies(root, manifest, candidate)
        self.assertEqual(
            selected,
            [
                Path(
                    next(
                        r["path"]
                        for r in data["packages"]
                        if r["name"] == "@bufbuild/protobuf"
                    )
                )
            ],
        )
        self.assertFalse(
            any(
                "opentelemetry"
                in json.loads(distribution.archive_files(p)["package/package.json"])[
                    "name"
                ]
                for p in selected
            )
        )

    def test_missing_duplicate_corrupt_and_wrong_version_refuse(self):
        import qualify_context_distribution as q

        for fault in ("missing", "duplicate", "corrupt", "version"):
            with self.subTest(fault=fault):
                root, manifest, data, candidate = self.runtime_fixture()
                if fault == "missing":
                    data["packages"].pop()
                elif fault == "duplicate":
                    data["packages"][-1] = data["packages"][0]
                elif fault == "corrupt":
                    Path(data["packages"][-1]["path"]).write_bytes(b"not a tar")
                else:
                    package = json.loads(
                        (root / "sdk/typescript/package.json").read_bytes()
                    )
                    package["dependencies"]["@bufbuild/protobuf"] = "2.12.2"
                    (root / "sdk/typescript/package.json").write_text(
                        json.dumps(package)
                    )
                    self.archive(candidate, package)
                manifest.write_text(json.dumps(data))
                with self.assertRaises(ReleaseError):
                    q.installed_node_runtime_dependencies(root, manifest, candidate)

    def test_candidate_identity_requirements_and_alias_refuse(self):
        import qualify_context_distribution as q

        for fault in ("name", "version", "requirements", "alias"):
            with self.subTest(fault=fault):
                root, manifest, _, candidate = self.runtime_fixture()
                package = json.loads(
                    distribution.archive_files(candidate)["package/package.json"]
                )
                if fault == "alias":
                    alias = root / "alias.tgz"
                    alias.symlink_to(candidate)
                    candidate = alias
                else:
                    if fault == "requirements":
                        package["dependencies"] = {}
                    else:
                        package[fault] = "wrong"
                    self.archive(candidate, package)
                with self.assertRaises(ReleaseError):
                    q.installed_node_runtime_dependencies(root, manifest, candidate)

    def test_scoped_transitive_cycle_resolves_each_archive_once(self):
        import qualify_context_distribution as q

        root, manifest, data, candidate = self.runtime_fixture()
        self.replace_input(
            root,
            manifest,
            data,
            "@bufbuild/protobuf",
            dependencies={"@opentelemetry/core": "2.11.0"},
        )
        self.replace_input(
            root,
            manifest,
            data,
            "@opentelemetry/core",
            dependencies={"@bufbuild/protobuf": "2.12.1"},
        )
        selected = q.installed_node_runtime_dependencies(root, manifest, candidate)
        self.assertEqual(
            [
                json.loads(distribution.archive_files(p)["package/package.json"])[
                    "name"
                ]
                for p in selected
            ],
            ["@bufbuild/protobuf", "@opentelemetry/core"],
        )

    def test_conflicting_nonexact_and_unregistered_transitive_dependencies_refuse(self):
        import qualify_context_distribution as q

        for dependency in (
            {"@bufbuild/protobuf": "9.9.9"},
            {"@opentelemetry/core": "^2.11.0"},
            {"@unknown/runtime": "1.0.0"},
        ):
            with self.subTest(dependency=dependency):
                root, manifest, data, candidate = self.runtime_fixture()
                self.replace_input(
                    root, manifest, data, "@bufbuild/protobuf", dependencies=dependency
                )
                with self.assertRaises(ReleaseError):
                    q.installed_node_runtime_dependencies(root, manifest, candidate)

    def test_optional_or_peer_resolution_is_not_invented(self):
        import qualify_context_distribution as q

        for field in ("optionalDependencies", "peerDependencies"):
            root, manifest, data, candidate = self.runtime_fixture()
            self.replace_input(
                root,
                manifest,
                data,
                "@bufbuild/protobuf",
                **{field: {"@unknown/runtime": "1.0.0"}},
            )
            with self.assertRaises(ReleaseError):
                q.installed_node_runtime_dependencies(root, manifest, candidate)

    def test_actual_prepare_install_argv_contains_runtime_archive_and_offline(self):
        import ast
        import qualify_context_distribution as q

        root, manifest, data, candidate = self.runtime_fixture()
        tree = ast.parse(Path(q.__file__).read_bytes())
        prepare = next(
            n
            for n in tree.body
            if isinstance(n, ast.FunctionDef) and n.name == "prepare"
        )
        call = next(
            n
            for n in ast.walk(prepare)
            if isinstance(n, ast.Call)
            and n.args
            and isinstance(n.args[0], ast.Constant)
            and n.args[0].value == "npm-install"
        )
        observed = []
        runner = SimpleNamespace(
            run=lambda *args, **kwargs: observed.append((args, kwargs))
        )
        scope = dict(
            runner=runner,
            command=["/owned/npm"],
            ROOT=root,
            args=SimpleNamespace(node_test_dependency_manifest=manifest),
            archives=root,
            npm=root / "consumer",
            distribution=distribution,
            installed_node_runtime_dependencies=q.installed_node_runtime_dependencies,
        )
        exec(
            compile(
                ast.fix_missing_locations(
                    ast.Module(body=[ast.Expr(call)], type_ignores=[])
                ),
                "actual-prepare-npm-install",
                "exec",
            ),
            scope,
        )
        argv = observed[0][0][1]
        self.assertEqual(
            argv,
            [
                "/owned/npm",
                "install",
                "--offline",
                "--ignore-scripts",
                "--no-audit",
                "--no-fund",
                Path(data["packages"][-1]["path"]),
                candidate,
            ],
        )
        self.assertEqual(observed[0][1], {"cwd": root / "consumer"})


class InstalledNodeWorkerSelectionTests(unittest.TestCase):
    def fixture(self, root, platform_id="darwin-arm64"):
        q, worker, _, _ = InstalledPythonWorkerSelectionTests().fixture(
            root, platform_id
        )
        test_copy = root / "npm-installed-tests"
        selected = test_copy / "native" / platform_id / worker.name
        selected.parent.mkdir(parents=True)
        selected.write_bytes(worker.read_bytes())
        (selected.parent / "manifest.json").write_bytes(
            (worker.parent / "manifest.json").read_bytes()
        )
        return q, worker, test_copy, selected

    def test_node_uses_exact_installed_package_worker_on_each_platform(self):
        for platform_id in ("darwin-arm64", "linux-x64-gnu", "win32-x64"):
            with (
                self.subTest(platform=platform_id),
                tempfile.TemporaryDirectory() as tmp,
            ):
                q, worker, test_copy, selected = self.fixture(
                    Path(tmp).resolve(), platform_id
                )
                self.assertEqual(
                    q.node_test_worker(test_copy, platform_id, worker), selected
                )
                self.assertNotEqual(selected, worker)

    def test_missing_changed_or_aliased_node_payload_never_falls_back(self):
        for fault in ("missing", "bytes", "manifest", "leaf-alias", "parent-alias"):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as tmp:
                q, worker, test_copy, selected = self.fixture(Path(tmp).resolve())
                if fault == "missing":
                    selected.unlink()
                elif fault == "bytes":
                    selected.write_bytes(b"foreign")
                elif fault == "manifest":
                    (selected.parent / "manifest.json").write_text(
                        '{"sha256":"foreign"}'
                    )
                elif fault == "leaf-alias":
                    selected.unlink()
                    selected.symlink_to(worker)
                else:
                    selected.unlink()
                    (selected.parent / "manifest.json").unlink()
                    selected.parent.rmdir()
                    selected.parent.symlink_to(worker.parent, target_is_directory=True)
                with self.assertRaises(ReleaseError):
                    q.node_test_worker(test_copy, "darwin-arm64", worker)
                self.assertTrue(worker.is_file())

    def prepare_fixture(self, root, *, skipped=False):
        import shutil
        from contextlib import ExitStack

        q, worker, venv, bundled = InstalledPythonWorkerSelectionTests().fixture(root)
        output = root / "output"
        observed = []
        calls = []
        fixture = root / "stalled-worker"
        fixture.write_bytes(b"fixture")
        oracle = root / "candidate/workers/darwin-arm64/oracle/cigar-context"
        oracle.parent.mkdir(parents=True)
        oracle.write_bytes(b"fixture")
        (root / "candidate/candidate.json").write_text("{}")
        tests = root / "candidate/typescript-tests"
        tests.mkdir()
        (tests / "store-cli.test.js").write_text("fixture")
        (root / "scripts/release").mkdir(parents=True)
        (root / "scripts/release/context-sdk-consumer.mjs").write_text("fixture")
        (root / "sdk/fixtures").mkdir(parents=True)
        for name in ("workflow-context-session.v1.json", "capabilities-v1.json"):
            (root / "sdk" / name).write_text("{}")

        class Runner:
            def __init__(self, directory, environment):
                self.environment = environment
                self.checks = []
                self.logs = directory / "logs"
                self.logs.mkdir()

            def run(self, name, command, **kwargs):
                calls.append(name)
                if name in ("wheel-install", "sdist-install"):
                    assert "--offline" in command
                if name in ("wheel-venv", "sdist-venv"):
                    Path(command[-1]).mkdir()
                elif name == "wheel-install":
                    destination = output / "wheel-venv" / bundled.relative_to(venv)
                    destination.parent.mkdir(parents=True)
                    destination.write_bytes(worker.read_bytes())
                    (destination.parent / "manifest.json").write_bytes(
                        (worker.parent / "manifest.json").read_bytes()
                    )
                elif name in ("wheel-tests", "sdist-tests"):
                    Path(self.environment["CIGAR_TEST_PROV_OUTPUT"]).write_text("{}")
                    Path(command[-1]).write_text(
                        '<testsuites><testsuite><testcase name="real" classname="test_store_cli"/></testsuite></testsuites>'
                    )
                    return b"1 passed"
                elif name == "npm-install":
                    installed = output / "npm-consumer/node_modules/@hol-org/cigar"
                    shutil.copytree(worker.parent, installed / "native/darwin-arm64")
                    (installed / "dist").mkdir()
                    (installed / "package.json").write_text('{"name":"@hol-org/cigar"}')
                    dependency = output / "npm-consumer/node_modules/@bufbuild/protobuf"
                    dependency.mkdir(parents=True)
                    (dependency / "package.json").write_text("{}")
                elif name == "npm-installed-tests":
                    Path(self.environment["CIGAR_TEST_PROV_OUTPUT"]).write_text("{}")
                    (self.logs / "npm-installed-tests.stdout").write_text("fixture")
                    observed.append(
                        (
                            Path(self.environment["CIGAR_TEST_WORKER"]),
                            list(command),
                            kwargs,
                        )
                    )
                    return (
                        b"# tests 2\n# pass 2\n# fail 0\n# skipped "
                        + (b"2" if skipped else b"0")
                        + b"\n"
                    )
                return b"{}"

        args = SimpleNamespace(
            platform="darwin-arm64",
            candidate=root / "candidate",
            output=output,
            runtime="current",
            allow_diagnostic=True,
            node_test_dependency_manifest=None,
            stalled_worker=fixture,
            uv="unused",
            npm="unused",
        )
        patches = (
            mock.patch.object(q, "ROOT", root),
            mock.patch.object(q, "host_matches", return_value=True),
            mock.patch.object(
                q, "runtime_versions", return_value=q.RUNTIMES["current"]
            ),
            mock.patch.object(q.context_sdk_inputs, "require_unchanged"),
            mock.patch.object(
                q.distribution,
                "verify_candidate",
                return_value={
                    "platforms": ["darwin-arm64"],
                    "source_binding": {},
                    "diagnostic": True,
                    "artifacts": {},
                },
            ),
            mock.patch.object(q, "installed_test_dependencies", return_value=[]),
            mock.patch.object(q, "installed_node_test_dependencies", return_value=[]),
            mock.patch.object(
                q, "installed_node_runtime_dependencies", return_value=[]
            ),
            mock.patch.object(
                q,
                "environment",
                return_value={"CIGAR_TEST_WORKER": "/never-use-published-fallback"},
            ),
            mock.patch.object(q.distribution, "Runner", Runner),
            mock.patch.object(q.distribution, "npm_command", return_value=["npm"]),
            mock.patch.object(q.shutil, "which", return_value="/declared/node"),
            mock.patch.object(q, "build_cases", return_value=[]),
            mock.patch.object(q, "installed_reference_apps", return_value={}),
        )
        with ExitStack() as stack:
            for patch in patches:
                stack.enter_context(patch)
            if skipped:
                with self.assertRaisesRegex(ReleaseError, "failed or were skipped"):
                    q.prepare(args)
            else:
                q.prepare(args)
        return observed, calls, output, worker

    def test_actual_prepare_node_environment_selects_verified_test_copy(self):
        with tempfile.TemporaryDirectory() as tmp:
            observed, calls, output, worker = self.prepare_fixture(Path(tmp).resolve())
            selected = output / "npm-installed-tests/native/darwin-arm64" / worker.name
            self.assertEqual(observed[0][0], selected)
            self.assertNotEqual(selected, worker)
            self.assertEqual(
                distribution.file_record(selected), distribution.file_record(worker)
            )
            self.assertEqual(
                observed[0][1],
                [
                    "node",
                    "--test",
                    "--test-reporter=tap",
                    output / "npm-installed-tests/dist/tests/store-cli.test.js",
                ],
            )
            self.assertEqual(calls[:2], ["python-inputs-venv", "python-inputs-install"])
            self.assertEqual(len(calls), 16)

    def test_actual_prepare_node_zero_skip_gate_is_unchanged(self):
        with tempfile.TemporaryDirectory() as tmp:
            observed, calls, output, worker = self.prepare_fixture(
                Path(tmp).resolve(), skipped=True
            )
            self.assertEqual(
                observed[0][0],
                output / "npm-installed-tests/native/darwin-arm64" / worker.name,
            )
            self.assertFalse((output / "prepare.json").exists())


class InstalledNodeWindowsTests(unittest.TestCase):
    def test_windows_requires_portable_storage_and_only_skips_posix_ownership(self):
        cases = [
            "unsupported profile does not inspect a nonexistent directory",
            "real channel handlers with benign Node responder (signal)",
            "valid closed native result and filtered synthetic environment",
            "known native refusal still requires reconciliation and never retries",
            *(
                f"actual {mode} offline copies preserve evidence and historical receipt"
                for mode in ("sqlite-checkpoint.v1", "sqlite-rows.v1")
            ),
            *(
                f"unknown {fault} stops worker and preserves output uncertainty"
                for fault in (
                    "duplicate keys",
                    "escaped duplicate",
                    "extra output",
                    "oversized stdout",
                    "oversized stderr",
                    "nonzero exit",
                    "fake success",
                    "wrong mode",
                    "timeout",
                )
            ),
            *(
                name + " # SKIP"
                for name in sorted(qualification.WINDOWS_POSIX_NODE_DOCTOR_CASES)
            ),
        ]
        tap = "\r\n".join(
            [
                *(f"ok {n} - {case}" for n, case in enumerate(cases, 1)),
                "# skipped 6",
                "# fail 0",
                "# cancelled 0",
                "# todo 0",
            ]
        )
        qualification.validate_windows_node_tests(tap)
        for before, after in (
            ("unknown timeout stops worker", "another case"),
            (
                "unknown timeout stops worker and preserves output uncertainty",
                "unknown timeout stops worker and preserves output uncertainty # SKIP",
            ),
            (" # SKIP", ""),
            ("# fail 0", "# fail 1"),
            ("# cancelled 0", "# cancelled 1"),
        ):
            with self.subTest(change=(before, after)), self.assertRaises(ReleaseError):
                qualification.validate_windows_node_tests(tap.replace(before, after, 1))


class InstalledPythonPlatformSkipTests(unittest.TestCase):
    def setUp(self):
        self.observed = json.loads(
            (
                Path(__file__).parent / "fixtures/context-windows-test-skips.v2.json"
            ).read_text()
        )
        doctor = json.loads(
            (
                Path(__file__).parent / "fixtures/context-windows-store-doctor.json"
            ).read_text()
        )
        self.native = json.loads(
            (Path(__file__).parent / "fixtures/context-windows-native.json").read_text()
        )
        for group in ("skipped", "portable_passed"):
            self.observed[group].extend(doctor[group])
            self.observed[group].extend(self.native[group])

    def report(self, rows):
        root = ET.Element("testsuite")
        for row in rows:
            case = ET.SubElement(
                root, "testcase", name=row["name"], classname=row["classname"]
            )
            if "reason" in row:
                ET.SubElement(case, "skipped", message=row["reason"])
        return ET.ElementTree(root)

    def test_windows_requires_declared_posix_gaps_and_portable_execution(
        self,
    ):
        rows = self.observed["skipped"] + self.observed["portable_passed"]
        qualification.validate_python_test_skips(self.report(rows), windows=True)
        with self.assertRaisesRegex(ReleaseError, "unexpectedly skipped"):
            qualification.validate_python_test_skips(self.report(rows), windows=False)
        qualification.validate_python_test_skips(
            self.report(self.observed["portable_passed"]), windows=False
        )

    def test_windows_requires_every_native_result_and_exact_skip_reason(self):
        rows = self.observed["skipped"] + self.observed["portable_passed"]
        for group in ("skipped", "portable_passed"):
            for case in self.native[group]:
                others = [item for item in rows if item != case]
                invalid = {**case, "reason": "POSIX poll transport"}
                for bad in (others, others + [invalid], rows + [case]):
                    with (
                        self.subTest(name=case["name"], count=len(bad)),
                        self.assertRaises(ReleaseError),
                    ):
                        qualification.validate_python_test_skips(
                            self.report(bad), windows=True
                        )

    def test_portable_deadline_and_unknown_test_skips_are_rejected(self):
        for extra in (
            {**self.observed["portable_passed"][0], "reason": "POSIX poll transport"},
            {
                "classname": "tests.test_context",
                "name": "unknown",
                "reason": "POSIX fork contract",
            },
        ):
            with (
                self.subTest(case=extra["name"]),
                self.assertRaisesRegex(ReleaseError, "unexpectedly skipped"),
            ):
                qualification.validate_python_test_skips(
                    self.report(self.observed["skipped"] + [extra]), windows=True
                )

    def test_previous_inventory_cannot_hide_the_added_posix_regression_cases(self):
        original = json.loads(
            (
                Path(__file__).parent / "fixtures/context-windows-test-skips.v1.json"
            ).read_text()
        )
        with self.assertRaisesRegex(ReleaseError, "unexpectedly skipped"):
            qualification.validate_python_test_skips(
                self.report(original["skipped"] + original["portable_passed"]),
                windows=True,
            )

    def test_skip_reason_module_inventory_and_duplicate_drift_are_rejected(self):
        original = self.observed["skipped"]
        for rows in (
            [{**original[0], "reason": "fixture missing"}, *original[1:]],
            [
                {**original[0], "classname": "other.test_direct_transport"},
                *original[1:],
            ],
            original[1:],
            [*original, original[0]],
        ):
            with self.subTest(rows=len(rows)), self.assertRaises(ReleaseError):
                qualification.validate_python_test_skips(
                    self.report(rows), windows=True
                )

    def test_windows_requires_the_portable_deadline_tests_to_pass_exactly_once(self):
        skipped = self.observed["skipped"]
        portable = self.observed["portable_passed"]
        for passed in ([], portable[1:], portable + [portable[0]]):
            with (
                self.subTest(passed=len(passed)),
                self.assertRaisesRegex(ReleaseError, "portable transport"),
            ):
                qualification.validate_python_test_skips(
                    self.report(skipped + passed), windows=True
                )
        for outcome in ("failure", "error"):
            report = self.report(skipped + portable)
            ET.SubElement(list(report.iter("testcase"))[-1], outcome)
            with (
                self.subTest(outcome=outcome),
                self.assertRaisesRegex(ReleaseError, "portable transport"),
            ):
                qualification.validate_python_test_skips(report, windows=True)


if __name__ == "__main__":
    unittest.main()
