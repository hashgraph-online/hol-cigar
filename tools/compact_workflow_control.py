"""SDK-free controls for the separately admitted local compaction workflow.

This profile creates no acceptance registration and allocates no pressure. The
caller owns every child and supplies an original observed completion gate.
"""
from __future__ import annotations

from pathlib import Path
import hashlib
import os
import stat
import sys
import time
from typing import Any, cast

HELPERS = Path(__file__).resolve().parent / "harness"
if not HELPERS.is_dir():
    HELPERS = Path(__file__).resolve().parents[1] / "benchmarks"
sys.path.insert(0, str(HELPERS))

# The frozen harness directory must be selected before importing its peers.
from compact_copy_evidence import no_sidecars, read_bound, verify  # noqa: E402
from durable_acceptance import MAX_RUNTIME_FILE, binding, decode, strict_record  # noqa: E402
from durable_acceptance_compaction import (  # noqa: E402
    bound_closed_source, private_bytes, retain_closed_file,
)
from durable_acceptance_controller import finish_protocol_gate, wait_protocol_gate  # noqa: E402
from durable_acceptance_fixture import encoded, expected_state, recipe  # noqa: E402
from durable_acceptance_protocol import mutation  # noqa: E402
from durable_update_snapshot import snapshot  # noqa: E402


def config(path: Path, digest: str) -> dict[str, Any]:
    identity, body = read_bound(path, 4 * 1024**2, time.monotonic() + 5, body=True)
    if identity["sha256"] != digest:
        raise ValueError("RegisteredDevelopmentConfigChanged")
    value = decode(body, maximum=4 * 1024**2)
    strict_record(value, {"schema", "runtime_name", "runtime", "snapshot_python", "snapshot_runtime", "worker",
        "compactor", "recipe", "domain", "mode", "output", "sdk", "sdk_package", "sdk_entry", "sdk_cli",
        "storage_bounds", "graph", "retention", "control", "sources", "sdk_inventory", "artifact"},
        "ClosedDevelopmentConfigurationRequired")
    if value.get("schema") != "cigar.compact-workflow-development-case.v1":
        raise ValueError("DevelopmentWorkflowProfileRequired")
    if value["recipe"] != recipe(100, "small-source"):
        raise ValueError("FixedDevelopmentRecipeRequired")
    if value["runtime_name"] not in ("python", "node") or value["mode"] not in ("sqlite-checkpoint.v1", "sqlite-rows.v1"):
        raise ValueError("PairedDevelopmentRuntimeCodecRequired")
    if value["storage_bounds"] != {"max_checkpoint_bytes": 1024**2, "max_database_bytes": 8 * 1024**2, "max_journal_records": 3}:
        raise ValueError("FixedDevelopmentStorageBoundsRequired")
    if value["graph"] != {"max_documents": 101} or value["retention"] != {}:
        raise ValueError("FixedDevelopmentGraphRetentionRequired")
    output = Path(value["output"])
    if not output.is_absolute() or output.parent.resolve(strict=True) != output.parent or output.is_symlink():
        raise ValueError("CanonicalDevelopmentOutputRequired")
    for name in ("runtime", "snapshot_runtime", "worker"):
        actual = binding(Path(value[name]["path"]), maximum=MAX_RUNTIME_FILE)
        if encoded(actual) != encoded(value[name]):
            raise ValueError("DevelopmentExecutableChanged")
    if value["snapshot_runtime"]["path"] != value["snapshot_python"] or value["compactor"]["worker"] != value["worker"]:
        raise ValueError("MatchedDevelopmentCompactorRequired")
    from durable_acceptance_compaction import admit_compactor
    admit_compactor(value["compactor"], value["storage_bounds"]["max_database_bytes"])
    for name in ("sources", "sdk_inventory"):
        records = value[name]
        if type(records) is not list or not 1 <= len(records) <= 4096:
            raise ValueError("BoundedDevelopmentInventoryRequired")
        paths = set()
        for record in records:
            strict_record(record, {"path", "sha256", "bytes"}, "ClosedDevelopmentBindingRequired")
            if record["path"] in paths or encoded(binding(Path(record["path"]))) != encoded(record):
                raise ValueError("DevelopmentInputChanged")
            paths.add(record["path"])
        if name == "sources" and str(Path(__file__).resolve()) not in paths:
            raise ValueError("ExecutingControlSourceRequired")
        if name == "sdk_inventory":
            package = Path(value["sdk_package"])
            actual_paths = set()
            for current in package.rglob("*"):
                if current.is_symlink():
                    raise ValueError("InstalledPackageSymlinkRefused")
                if current.is_file():
                    actual_paths.add(str(current))
                    if len(actual_paths) > 4096:
                        raise ValueError("InstalledPackageInventoryBound")
            if actual_paths != paths:
                raise ValueError("InstalledPackageMembershipChanged")
    if encoded(binding(Path(value["artifact"]["path"]))) != encoded(value["artifact"]):
        raise ValueError("DevelopmentArchiveChanged")
    return cast(dict[str, Any], value)


def path_for(value: dict[str, Any], name: str) -> Path:
    root = Path(value["output"])
    paths = {"source": root / "source", "output": root / "compacted", "backup": root / "backup",
             "restored": root / "restored"}
    if name not in paths:
        raise ValueError("FixedDevelopmentStoreRoleRequired")
    return paths[name]


def seal(value: dict[str, Any], arguments: dict[str, Any]) -> dict[str, Any]:
    """Owned development fixture preparation after an acknowledged owner exit.

    This is not SQLite recovery or a public graceful-close implementation. Only
    a zero-byte DELETE journal can be removed; every other sidecar refuses.
    """
    strict_record(arguments, {"role", "pid", "birth_id", "returncode", "terminal_serial"},
                  "ClosedDevelopmentSealRequired")
    stages = {"native-initial": ("source", 14, 20), "native-maintenance": ("output", 38, 45),
              "native-final": ("restored", 38, 46)}
    role = arguments["role"]
    if role not in stages or any(type(arguments[key]) is not int for key in ("pid", "returncode", "terminal_serial")):
        raise ValueError("OriginalDevelopmentTerminalRequired")
    if arguments["pid"] <= 0 or not 0 <= arguments["terminal_serial"] < 10000 or arguments["returncode"] not in (0, -9):
        raise ValueError("OriginalDevelopmentTerminalRequired")
    if type(arguments["birth_id"]) is not str or not arguments["birth_id"]:
        raise ValueError("OriginalDevelopmentTerminalRequired")
    until = time.monotonic() + 30
    root = Path(value["output"])
    serial = arguments["terminal_serial"]
    request_path, response_path = (root / "resources" / f"{name}-{serial:04d}.json" for name in ("request", "response"))
    terminal_identity, terminal_body = read_bound(request_path, 16384, until, body=True)
    response_identity, response_body = read_bound(response_path, 16384, until, body=True)
    expected_terminal = {"operation": "terminal", **{key: arguments[key] for key in ("role", "pid", "birth_id", "returncode")}}
    if encoded(decode(terminal_body, maximum=16384)) != encoded(expected_terminal) or decode(response_body, maximum=16384) != {"status": "ok"}:
        raise ValueError("OriginalTerminalAcknowledgementRequired")
    store, applied, sequence = stages[role]
    database = path_for(value, store) / "broker.sqlite3"
    maximum = value["storage_bounds"]["max_database_bytes"]
    before, _ = read_bound(database, maximum, until)
    journal = Path(str(database) + "-journal")
    for suffix in ("-wal", "-shm"):
        if os.path.lexists(str(database) + suffix):
            raise ValueError("ClosedSealUnsupportedSidecar")
    retained = root / "sealing" / role
    retained.parent.mkdir(mode=0o700, exist_ok=True)
    retained.mkdir(mode=0o700)
    descriptor = None
    journal_identity = None
    fields = ("st_dev", "st_ino", "st_mode", "st_size", "st_mtime_ns", "st_ctime_ns", "st_uid", "st_nlink")
    try:
        if os.path.lexists(journal):
            visible = journal.lstat()
            if (journal.resolve(strict=True) != journal or not stat.S_ISREG(visible.st_mode)
                    or visible.st_size != 0 or visible.st_nlink != 1 or stat.S_IMODE(visible.st_mode) != 0o600
                    or visible.st_uid != os.getuid() or (visible.st_dev, visible.st_ino) == (int(before["device"]), int(before["inode"]))):
                raise ValueError("OwnedEmptyRollbackJournalRequired")
            descriptor = os.open(journal, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            opened = os.fstat(descriptor)
            if any(getattr(opened, key) != getattr(visible, key) for key in fields) or os.read(descriptor, 1) != b"":
                raise ValueError("EmptyJournalIdentityChanged")
            journal_identity = {key: str(getattr(opened, key)) for key in fields}
            private_bytes(retained / "empty-journal.raw", b"", 1)
        private_bytes(retained / "before.json", encoded({"terminal": expected_terminal,
            "terminal_request": terminal_identity, "terminal_response": response_identity,
            "database": before, "journal_path": str(journal), "journal_identity": journal_identity,
            "journal_sha256": hashlib.sha256(b"").hexdigest() if descriptor is not None else None,
            "status": "admitted-not-sealed"}), 16384)
        copied = snapshot({"database": str(database), "output": str(retained / "closed-copy"),
            "label": "seal-" + role, "expected": expected_state(value["recipe"], value["domain"], applied),
            "private_copy_profile": "compact-copy-maintenance-resume.v4",
            "quiescence": {"primary_status": "ok", "reads_drained": True, "proofs_drained": True, "next_mutation_blocked": True}})
        if copied["status"] != "verified-development-evidence" or copied["decoder"]["sequence"] != sequence:
            raise ValueError("IndependentClosedSealStateMismatch")
        current, _ = read_bound(database, maximum, until)
        if current != before:
            raise ValueError("SealDatabaseChanged")
        for suffix in ("-wal", "-shm"):
            if os.path.lexists(str(database) + suffix):
                raise ValueError("ClosedSealUnsupportedSidecar")
        if descriptor is not None:
            if journal_identity is None:
                raise ValueError("EmptyJournalIdentityRequired")
            current_journal = journal.lstat()
            current_fd = os.fstat(descriptor)
            if any(str(getattr(current_journal, key)) != journal_identity[key]
                   or str(getattr(current_fd, key)) != journal_identity[key] for key in fields):
                raise ValueError("EmptyJournalIdentityChanged")
            if time.monotonic() > until:
                raise ValueError("SealDeadline")
            journal.unlink()
        no_sidecars(database)
        after, _ = read_bound(database, maximum, until)
        if after != before:
            raise ValueError("SealDatabaseChanged")
        no_sidecars(database)
        result = {"schema": "cigar.development-closed-store-seal.v1", "status": "verified-owned-closed-fixture",
            "role": role, "store": store, "terminal": expected_terminal,
            "terminal_request": terminal_identity, "terminal_response": response_identity,
            "database_before": before, "database_after": after, "journal_path": str(journal),
            "journal_identity": journal_identity, "journal_sha256": hashlib.sha256(b"").hexdigest() if descriptor is not None else None,
            "journal_removed": descriptor is not None, "database_modified": False, "copy": copied,
            "finished_ns": str(time.monotonic_ns()), "production_close_qualified": False}
        private_bytes(retained / "result.json", encoded(result), 4 * 1024**2)
        return result
    finally:
        if descriptor is not None:
            os.close(descriptor)


def prepare(value: dict[str, Any]) -> dict[str, Any]:
    source = path_for(value, "source") / "broker.sqlite3"
    no_sidecars(source)
    storage = value["storage_bounds"]
    native_request = {
        "schema": "cigar.storage-compact-request.v1", "required_capability": "storage.compact-copy.v1",
        "domain": value["domain"], "mode": value["mode"],
        "source": {"directory": str(source.parent), "create_directory": False, **storage},
        "destination": {"directory": str(path_for(value, "output")), "create_directory": True, **storage},
        "graph": value["graph"], "retention": value["retention"],
        "timeout_seconds": 60, "max_cells": 4_000_000, "max_proof_bytes": 4 * 1024**3,
    }
    return {"schema": "cigar.compact-workflow-prepare.v1", "observed_ns": str(time.monotonic_ns()),
            "source_pre_operation": bound_closed_source(source, storage["max_database_bytes"], time.monotonic() + 30),
            "request": native_request}


def finalize(value: dict[str, Any], prepared: dict[str, Any]) -> dict[str, Any]:
    root = Path(value["output"])
    at = time.monotonic() + 60
    source = path_for(value, "source") / "broker.sqlite3"
    target = path_for(value, "output") / "broker.sqlite3"
    no_sidecars(source)
    no_sidecars(target)
    maximum = value["storage_bounds"]["max_database_bytes"]
    current = bound_closed_source(source, maximum, at)
    if current["identity"] != prepared["source_pre_operation"]["identity"]:
        raise ValueError("OriginalSourceChangedDuringNativeCopy")
    comparison = root / "compaction/comparison"
    comparison.mkdir(mode=0o700)
    (comparison / "source").mkdir(mode=0o700)
    (comparison / "output").mkdir(mode=0o700)
    originals = {"source": source, "output": target,
                 "manifest": target.parent / "manifest.json", "native_report": root / "compaction/copy/stdout"}
    copies = {name: retain_closed_file(path, comparison / ("source/broker.sqlite3" if name == "source" else
                "output/broker.sqlite3" if name == "output" else "output/manifest.json" if name == "manifest" else
                "compact-native.json"), maximum if name in ("source", "output") else 65536, at)
              for name, path in originals.items()}
    private_bytes(comparison / "expected.json", encoded(expected_state(value["recipe"], value["domain"], 14)), 4 * 1024**2)
    inputs = {name: row["retained"] for name, row in copies.items()}
    inputs["expected"] = {"path": str(comparison / "expected.json"),
                          "identity": read_bound(comparison / "expected.json", 4 * 1024**2, at)[0]}
    request = {"schema": "cigar.compact-copy-native-evidence-request.v2",
        "input_profile": "owned-closed-native-copies.v2", "mode": value["mode"], "domain": value["domain"],
        "inputs": inputs, "limits": {"max_database_bytes": maximum, "max_cells": 4_000_000,
                                      "max_proof_bytes": 4 * 1024**3, "timeout_seconds": 60}}
    private_bytes(comparison / "compact-request.json", encoded(request), 65536)
    proof = verify(request)
    private_bytes(comparison / "independent-proof.json", encoded(proof), 4 * 1024**2)
    result = {"schema": "cigar.acceptance-compaction-action.v1", "profile": "compact-copy-maintenance-resume.v4",
        "status": "verified-closed-before-activation", "activated": False,
        "source_pre_operation": prepared["source_pre_operation"], "source_post_operation": current,
        "retained_files": copies, "comparison": proof, "verification_finished_ns": str(time.monotonic_ns()),
        "performance_qualified": False, "release_qualified": False}
    result["originals_before_activation"] = recheck_originals(result, maximum, at)
    result["native_attempts"] = [decode((root / "compaction" / role / "terminal.json").read_bytes(), maximum=65536)
                                 for role in ("preflight", "copy")]
    private_bytes(root / "compaction/action.json", encoded(result), 4 * 1024**2)
    return result


def recheck_originals(action: dict[str, Any], maximum: int, until: float) -> dict[str, Any]:
    result = {}
    for name in ("source", "output", "manifest"):
        original = action["retained_files"][name]["original"]
        path = Path(original["path"])
        if name in ("source", "output"):
            no_sidecars(path)
        actual = bound_closed_source(path, maximum if name != "manifest" else 65536, until)
        if actual["identity"] != original["identity"]:
            raise ValueError("OriginalCompactionInputDriftBeforeActivation")
        result[name] = actual
    for name in ("source", "output"):
        no_sidecars(Path(result[name]["path"]))
    return result


def control(request: dict[str, Any]) -> dict[str, Any]:
    strict_record(request, {"config", "config_sha256", "operation", "arguments"}, "ClosedDevelopmentControlRequired")
    value = config(Path(request["config"]), request["config_sha256"])
    operation, arguments = request["operation"], request["arguments"]
    if operation == "seal":
        return seal(value, arguments)
    if operation == "mutation":
        strict_record(arguments, {"index"}, "ClosedDevelopmentMutationRequired")
        return cast(dict[str, Any], mutation(value["recipe"], value["domain"], arguments["index"]))
    if operation == "state":
        strict_record(arguments, {"applied"}, "ClosedDevelopmentStateRequired")
        return cast(dict[str, Any], expected_state(value["recipe"], value["domain"], arguments["applied"]))
    if operation == "prepare":
        strict_record(arguments, set(), "ClosedDevelopmentPrepareRequired")
        return prepare(value)
    if operation == "finalize":
        strict_record(arguments, {"prepared"}, "ClosedDevelopmentFinalizeRequired")
        return finalize(value, arguments["prepared"])
    if operation == "verify":
        strict_record(arguments, {"request"}, "ClosedDevelopmentVerificationRequired")
        return cast(dict[str, Any], verify(arguments["request"]))
    if operation == "activation":
        strict_record(arguments, {"action"}, "ClosedDevelopmentActivationRequired")
        originals = recheck_originals(arguments["action"], value["storage_bounds"]["max_database_bytes"], time.monotonic() + 30)
        return {"status": "verified-originals-before-activation", "originals": originals,
                "checked_ns": str(time.monotonic_ns()), "activated": False}
    if operation == "restore-activation":
        strict_record(arguments, {"identity"}, "ClosedRestoreActivationRequired")
        database = path_for(value, "restored") / "broker.sqlite3"
        no_sidecars(database)
        observed = bound_closed_source(database, value["storage_bounds"]["max_database_bytes"], time.monotonic() + 30)
        if encoded(observed["identity"]) != encoded(arguments["identity"]):
            raise ValueError("RestoredOriginalDriftBeforeActivation")
        no_sidecars(database)
        return {"status": "verified-original-before-restore-activation", "original": observed,
                "activated": False, "checked_ns": str(time.monotonic_ns())}
    if operation == "capture":
        strict_record(arguments, {"store", "label", "applied", "sequence"}, "ClosedDevelopmentCaptureRequired")
        label = arguments["label"]
        if type(label) is not str or not label.replace("-", "").isalnum() or len(label) > 64:
            raise ValueError("DevelopmentSnapshotLabelRequired")
        database = path_for(value, arguments["store"]) / "broker.sqlite3"
        closed = label in {"source-closed", "compacted-closed", "final-closed", "restored-before-activation"}
        if closed:
            no_sidecars(database)
        result = snapshot({"database": str(database), "output": str(Path(value["output"]) / "snapshots" / label),
            "label": label, "expected": expected_state(value["recipe"], value["domain"], arguments["applied"]),
            "private_copy_profile": "compact-copy-maintenance-resume.v4",
            "quiescence": {"primary_status": "ok", "reads_drained": True, "proofs_drained": True,
                           "next_mutation_blocked": True}})
        if result["status"] != "verified-development-evidence" or result["decoder"]["sequence"] != arguments["sequence"]:
            raise ValueError("IndependentDevelopmentSnapshotMismatch")
        if closed:
            no_sidecars(database)
        return cast(dict[str, Any], result)
    raise ValueError("DevelopmentControlOperationRequired")


def main() -> None:
    if len(sys.argv) != 3 or sys.argv[1] != "--protocol-gated":
        raise ValueError("OriginalObservedDevelopmentGateRequired")
    gate = wait_protocol_gate(Path(sys.argv[2]))
    try:
        raw = sys.stdin.buffer.readline(4 * 1024**2 + 1)
        if len(raw) > 4 * 1024**2 or not raw.endswith(b"\n"):
            raise ValueError("BoundedDevelopmentControlInputRequired")
        result = control(decode(raw, maximum=4 * 1024**2))
        body = encoded(result)
        if len(body) > 4 * 1024**2:
            raise ValueError("DevelopmentControlOutputBound")
        sys.stdout.buffer.write(body)
        sys.stdout.buffer.flush()
    finally:
        finish_protocol_gate(gate)


if __name__ == "__main__":
    main()
