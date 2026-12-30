"""Fixed-name metadata diagnostics; no worker, database or telemetry provider."""

import hashlib
import json
import os
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from cigar_sdk import operational_doctor as doctor


def store(tmp_path):
    result = tmp_path.resolve()
    result.chmod(0o700)
    return result


def owned_file(directory, name, body=b"private-not-database"):
    result = directory / name
    result.write_bytes(body)
    result.chmod(0o600)
    return result


@pytest.mark.skipif(os.name != "posix", reason="requires POSIX doctor ownership profile")
def test_absent_store_is_unavailable_not_zero(tmp_path):
    report = doctor.inspect_store_size(str(store(tmp_path)))
    assert report["status"] == "unavailable" and report["total_bytes"] is None
    assert all(not item["present"] and item["bytes"] is None for item in report["files"].values())
    assert report["database_opened"] is report["atomic_snapshot"] is report["health_verified"] is False


@pytest.mark.skipif(os.name != "posix", reason="requires POSIX doctor ownership profile")
def test_active_fixed_files_content_free_and_no_body_reads(tmp_path):
    directory = store(tmp_path)
    database = owned_file(directory, "broker.sqlite3", b"private" * 3)
    journal = owned_file(directory, "broker.sqlite3-journal", b"journal")
    owned_file(directory, "unrelated-private-name", b"not included")
    with (
        patch.object(doctor.os, "read", side_effect=AssertionError("body read")),
        patch.object(doctor.os, "listdir", side_effect=AssertionError("enumeration")),
    ):
        report = doctor.inspect_store_size(str(directory))
    assert report["status"] == "observed" and report["total_bytes"] == 28
    assert report["measurement"] == "logical-file-length" and report["allocated_bytes"] is None
    assert report["native_layout_compatible"] is True
    assert "private" not in json.dumps(report) and str(directory) not in json.dumps(report)
    assert database.read_bytes() == b"private" * 3 and journal.read_bytes() == b"journal"
    owned_file(directory, "broker.sqlite3-wal", b"wal")
    assert doctor.inspect_store_size(str(directory))["native_layout_compatible"] is False


def test_unsupported_profile_never_opens_store(tmp_path):
    with patch.object(doctor.os, "open", side_effect=AssertionError("open")):
        report = doctor.inspect_store_size(str(store(tmp_path)), ownership_profile="unsupported")
    assert report["status"] == "unsupported" and report["files"] is None
    if os.name != "posix":
        with patch.object(doctor.os, "open", side_effect=AssertionError("open")):
            default = doctor.inspect_store_size(str(tmp_path.resolve()))
        assert default["status"] == "unsupported"
        assert default["total_bytes"] is None and default["files"] is None


@pytest.mark.skipif(os.name != "posix", reason="requires POSIX doctor ownership profile")
def test_alias_type_hardlink_and_file_permissions_refuse(tmp_path):
    directory = store(tmp_path)
    target = directory / "broker.sqlite3"
    target.symlink_to("missing")
    with pytest.raises(doctor.InspectionError, match=r"^DoctorStoreFileMetadata$"):
        doctor.inspect_store_size(str(directory))
    target.unlink()
    target.mkdir()
    with pytest.raises(doctor.InspectionError):
        doctor.inspect_store_size(str(directory))
    target.rmdir()
    owned_file(directory, "broker.sqlite3").chmod(0o644)
    with pytest.raises(doctor.InspectionError):
        doctor.inspect_store_size(str(directory))
    target.chmod(0o600)
    os.link(target, directory / "retained")
    with pytest.raises(doctor.InspectionError):
        doctor.inspect_store_size(str(directory))


@pytest.mark.skipif(os.name != "posix", reason="requires POSIX doctor ownership profile")
def test_real_same_bytes_replacement_between_sweeps_refuses(tmp_path):
    directory = store(tmp_path)
    target = owned_file(directory, "broker.sqlite3")
    replacement = owned_file(directory, "replacement")
    original = doctor.os.stat
    calls = 0

    def observed(path, *args, **kwargs):
        nonlocal calls
        value = original(path, *args, **kwargs)
        if path == "broker.sqlite3":
            calls += 1
            if calls == 1:
                replacement.replace(target)
        return value

    with (
        patch.object(doctor.os, "stat", side_effect=observed),
        pytest.raises(doctor.InspectionError, match=r"^DoctorStoreChanged$"),
    ):
        doctor.inspect_store_size(str(directory))
    assert calls == 2


@pytest.mark.skipif(os.name != "posix", reason="requires POSIX doctor ownership profile")
def test_structural_safe_integer_and_total_overflow_refuse(tmp_path):
    directory = store(tmp_path)
    owned_file(directory, "broker.sqlite3")
    owned_file(directory, "broker.sqlite3-journal")
    original = doctor.os.stat
    for size in (2**53, 2**52):

        def oversized(path, *args, size=size, **kwargs):
            value = original(path, *args, **kwargs)
            if path in ("broker.sqlite3", "broker.sqlite3-journal"):
                return SimpleNamespace(
                    **{
                        name: getattr(value, name)
                        for name in ("st_dev", "st_ino", "st_mtime_ns", "st_ctime_ns", "st_uid", "st_mode", "st_nlink")
                    },
                    st_size=size,
                )
            return value

        with (
            patch.object(doctor.os, "stat", side_effect=oversized),
            pytest.raises(doctor.InspectionError, match=r"^DoctorStoreFileMetadata$"),
        ):
            doctor.inspect_store_size(str(directory))


@pytest.mark.skipif(os.name != "posix", reason="requires POSIX doctor ownership profile")
def test_opt_in_cli_preserves_defaults_and_rejects_memory(tmp_path, capsys):
    directory = store(tmp_path)
    worker = owned_file(directory, "worker", b"worker")
    manifest = owned_file(
        directory,
        "manifest",
        json.dumps(
            {
                "protocol": "cigar.context-worker.v1",
                "core_version": "0.15.0",
                "sdk_release": "0.15.0",
                "target": "aarch64-apple-darwin",
                "sha256": hashlib.sha256(b"worker").hexdigest(),
            }
        ).encode(),
    )
    options = dict(worker=str(worker), manifest=str(manifest), platform_key="darwin-arm64")
    assert "file_size" not in doctor.inspect_operational(**options)["storage"]
    with pytest.raises(doctor.InspectionError, match=r"^DoctorStorageProfile$"):
        doctor.inspect_operational(**options, include_store_size=True)
    owned_file(directory, "broker.sqlite3", b"db")
    argv = [
        "doctor",
        "--operational",
        "--read-only",
        "--json",
        "--worker",
        str(worker),
        "--manifest",
        str(manifest),
        "--platform",
        "darwin-arm64",
        "--store",
        str(directory),
        "--storage-mode",
        "rows",
        "--store-size",
    ]
    assert doctor.operational_main(argv) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["storage"]["file_size"]["total_bytes"] == 2
    assert report["storage_opened"] is report["storage"]["native_support_verified"] is False
