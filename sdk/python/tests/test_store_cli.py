"""Operator tools preserve uncertainty, protect output and run actual offline maintenance."""

from __future__ import annotations

import hashlib
import json
import os
import sys

import pytest

from cigar_sdk import LocalBrokerError, LocalContextBroker, store_cli


def success(operation="verify", mode="sqlite-checkpoint.v1"):
    result = {
        "schema": "cigar.storage-maintenance.v1",
        "mode": mode,
        "verified": True,
        "source_modified": False,
        "evidence_sha256": "a" * 64,
    }
    if operation != "verify":
        result.update(activation="explicit", failed_output_policy="retain and reject until verified")
    return {"ok": True, "result": result}


@pytest.fixture
def fake_worker(tmp_path, monkeypatch):
    path = tmp_path / "PRIVATE_WORKER.py"
    popen = store_cli.subprocess.Popen

    def launch_fixture(command, **options):
        assert command[0] == str(path)
        return popen([sys.executable, "-I", *command], **options)

    monkeypatch.setattr(store_cli.subprocess, "Popen", launch_fixture)

    def create(body):
        path.write_text(
            f"import json,sys,time,os\nrequest=json.loads(sys.stdin.readline())\n{body}\n"
        )
        return str(path)

    return create


@pytest.mark.parametrize(
    "operation,mode",
    [
        ("verify", "sqlite-checkpoint.v1"),
        ("backup", "sqlite-checkpoint.v1"),
        ("restore", "sqlite-rows.v1"),
        ("migrate-to-rows", "sqlite-rows.v1"),
    ],
)
def test_exact_closed_reply_schema(operation, mode):
    reply = success(operation, mode)
    assert (
        store_cli._reply(
            json.dumps(reply).encode(), operation, "sqlite-checkpoint.v1" if operation == "migrate-to-rows" else mode
        )
        == reply["result"]
    )


@pytest.mark.parametrize(
    "raw",
    [
        b'{"ok":true,"ok":false}',
        b'{"ok":true,"\\u006fk":false}',
        b'{"ok":true,"result":NaN}',
        b'{"ok":true}\n{"ok":true}',
        b"\xff",
    ],
)
def test_hostile_reply_is_never_verified(raw):
    with pytest.raises((ValueError, UnicodeError)):
        store_cli._reply(raw, "verify", "sqlite-checkpoint.v1")


@pytest.mark.parametrize(
    "field,value",
    [
        ("verified", 1),
        ("source_modified", 0),
        ("mode", "wrong"),
        ("evidence_sha256", "A" * 64),
        ("extra", "PRIVATE_DATA"),
    ],
)
def test_substituted_success_is_refused(field, value):
    reply = success()
    reply["result"][field] = value
    with pytest.raises(ValueError):
        store_cli._reply(json.dumps(reply).encode(), "verify", "sqlite-checkpoint.v1")


@pytest.mark.parametrize(
    "arguments",
    [
        ["--source", "relative"],
        ["--destination", "/new"],
        ["--timeout", "nan"],
        ["--timeout", "0"],
        ["--timeout", "301"],
        ["--max-journal-records", "4097"],
        ["--max-database-bytes", "-1"],
    ],
)
def test_invalid_admission_starts_no_worker(arguments, monkeypatch, capsys):
    monkeypatch.setattr(store_cli, "_execute", lambda *args: pytest.fail("Worker must not start"))
    args = ["verify", "--domain", "synthetic", "--source", "/closed", *arguments]
    assert store_cli.main(args) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["error_code"] == "InvalidInput"
    assert report["output_state"] == "not_started" and report["source_modified"] is False


@pytest.mark.parametrize(
    "body,code",
    [
        ("print('PRIVATE_DATA')", "Transport"),
        ("print('x'*65537)", "Transport"),
        ("sys.stderr.write('PRIVATE_DATA'*65537);print('PRIVATE_DATA')", "Transport"),
        ("time.sleep(30)", "Timeout"),
        (f"print({json.dumps(success())!r});sys.exit(2)", "Transport"),
    ],
)
def test_unknown_faults_stop_owned_worker_and_never_echo_data(body, code, fake_worker, tmp_path, capsys):
    marker = tmp_path / "fault-entered"
    worker = fake_worker(f"with open({str(marker)!r},'w') as marker:marker.write('entered')\n{body}")
    assert (
        store_cli.main(
            [
                "verify",
                "--domain",
                "synthetic",
                "--source",
                str(tmp_path / "closed"),
                "--worker",
                worker,
                "--timeout",
                "1" if code == "Timeout" else "5",
            ]
        )
        == 1
    )
    raw = capsys.readouterr().out
    assert "PRIVATE" not in raw and worker not in raw
    report = json.loads(raw)
    assert report["error_code"] == code and report["source_modified"] is None
    assert report["output_state"] == "unverified_possible" and report["retry"] == "reconcile_output"
    assert report["worker_stopped"] is True and report["activated"] is False
    assert marker.read_text() == "entered"


def test_native_error_redaction_and_single_dispatch(fake_worker, tmp_path, capsys):
    marker = tmp_path / "dispatch-count"
    reply = {
        "ok": False,
        "error": "Integrity",
        "source_modified": False,
        "output_state": "unverified_possible",
        "retry": "reconcile_output",
    }
    worker = fake_worker(
        f"with open({str(marker)!r},'a') as marker:marker.write('one\\n')\nprint({json.dumps(reply)!r})"
    )
    assert (
        store_cli.main(
            [
                "restore",
                "--domain",
                "synthetic",
                "--source",
                str(tmp_path / "closed"),
                "--destination",
                str(tmp_path / "new"),
                "--worker",
                worker,
            ]
        )
        == 1
    )
    report = json.loads(capsys.readouterr().out)
    assert report["error_code"] == "Integrity" and report["source_modified"] is False
    assert report["output_state"] == "unverified_possible" and report["retry"] == "reconcile_output"
    assert marker.read_text() == "one\n"


def test_no_inherited_credentials_and_valid_request(fake_worker, tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("CIGAR_SYNTHETIC_SECRET", "PRIVATE_SYNTHETIC_ONLY")
    body = (
        "assert 'CIGAR_SYNTHETIC_SECRET' not in os.environ\n"
        "assert request['source']['create_directory'] is False\n"
        "assert request['destination']['create_directory'] is True\n"
        "assert request['source']['max_journal_records']==3\n"
        f"print({json.dumps(success('backup'))!r})"
    )
    worker = fake_worker(body)
    assert (
        store_cli.main(
            [
                "backup",
                "--domain",
                "synthetic",
                "--source",
                str(tmp_path / "closed"),
                "--destination",
                str(tmp_path / "new"),
                "--max-journal-records",
                "3",
                "--worker",
                worker,
            ]
        )
        == 0
    )
    report = json.loads(capsys.readouterr().out)
    assert report["status"] == "verified" and report["activated"] is False and report["worker_stopped"] is True


@pytest.mark.parametrize("mode", ["sqlite-checkpoint.v1", "sqlite-rows.v1"])
def test_real_closed_store_backup_restore_and_receipt_reconciliation(tmp_path, capsys, mode):
    worker = os.environ.get("CIGAR_TEST_WORKER")
    if not worker:
        pytest.skip("Requires explicit source-bound candidate worker; no implicit published-worker substitution.")
    source = tmp_path / "source"
    provenance = {
        "authority": "synthetic",
        "upstream_revision": "one",
        "observed_at_ms": 1,
        "valid_until_ms": None,
        "origin": "host",
        "derived_from": [],
    }
    doc = {"id": "fact", "source": "docs", "text": "Initial control.", "start_line": 11}
    updated = {**doc, "text": "Updated control.\r\nCafé evidence.\n"}
    with LocalContextBroker(
        "store-cli-fixture",
        worker_path=worker,
        storage_mode=mode,
        storage={"directory": str(source), "create_directory": True, "max_journal_records": 3},
    ) as broker:
        assert "source_delta_receipts.v1" in broker.capabilities()["capabilities"]
        broker.replace_source("docs", broker.source_revision("docs"), [doc], provenance)
        old = broker.source_revision("docs")
        identity = broker.prepare_source_delta("docs", old, [updated], [], provenance)
        broker.patch_source_checked(identity, "docs", old, [updated], [], provenance)
        proof = broker.source_delta_receipt(identity)
        assert proof["status"] == "admitted"
        broker.replace_source("docs", broker.source_revision("docs"), [updated], provenance)
        assert broker.source_revision("docs")["version"] == "2"
        assert broker.source_delta_receipt(identity) == proof
        # Active ownership prevents offline access and creates no destination.
        assert (
            store_cli.main(
                [
                    "backup",
                    "--domain",
                    "store-cli-fixture",
                    "--source",
                    str(source),
                    "--mode",
                    mode,
                    "--destination",
                    str(tmp_path / "active-refused"),
                    "--worker",
                    worker,
                ]
            )
            == 1
        )
        assert json.loads(capsys.readouterr().out)["status"] == "error"
        assert not (tmp_path / "active-refused").exists()
    original = hashlib.sha256((source / "broker.sqlite3").read_bytes()).hexdigest()

    def operate(operation, input_path, output_path=None):
        args = [
            operation,
            "--domain",
            "store-cli-fixture",
            "--source",
            str(input_path),
            "--mode",
            mode,
            "--worker",
            worker,
        ]
        if output_path is not None:
            args.extend(["--destination", str(output_path)])
        assert store_cli.main(args) == 0
        report = json.loads(capsys.readouterr().out)
        assert report["status"] == "verified" and report["activated"] is False
        return report["result"]["evidence_sha256"]

    backup, restored = tmp_path / "backup", tmp_path / "restored"
    digest = operate("verify", source)
    assert operate("backup", source, backup) == digest
    assert operate("restore", backup, restored) == digest
    assert hashlib.sha256((backup / "broker.sqlite3").read_bytes()).hexdigest() == original
    with LocalContextBroker(
        "store-cli-fixture", worker_path=worker, storage_mode=mode, storage={"directory": str(restored)}
    ) as recovered:
        assert recovered.source_delta_receipt(identity) == proof
        assert recovered.source_revision("docs")["epoch"] != old["epoch"]
        assert recovered.source_revision("docs")["version"] == "2"
        assert recovered.provenance("docs") == provenance
        with pytest.raises(LocalBrokerError, match="Conflict"):
            recovered.patch_source_checked(identity, "docs", old, [updated], [], provenance)
    if mode == "sqlite-checkpoint.v1":
        migrated = tmp_path / "migrated"
        assert operate("migrate-to-rows", backup, migrated) == digest
        with LocalContextBroker(
            "store-cli-fixture", worker_path=worker, storage_mode="sqlite-rows.v1", storage={"directory": str(migrated)}
        ) as recovered:
            assert recovered.source_delta_receipt(identity)["status"] == "unknown"
            assert recovered.source_revision("docs")["version"] == "2"
            with pytest.raises(LocalBrokerError, match="Conflict"):
                recovered.patch_source_checked(identity, "docs", old, [updated], [], provenance)
    assert hashlib.sha256((source / "broker.sqlite3").read_bytes()).hexdigest() == original
    assert hashlib.sha256((backup / "broker.sqlite3").read_bytes()).hexdigest() == original
