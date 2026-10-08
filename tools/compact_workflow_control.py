"""SDK-free controls for the separately admitted local compaction workflow.

This profile creates no acceptance registration and allocates no pressure. The
caller owns every child and supplies an original observed completion gate.
"""
from __future__ import annotations

from pathlib import Path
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
        "storage_bounds", "graph", "retention", "control", "sources", "sdk_inventory", "artifact"} | ({"observer_profile"} if "observer_profile" in value else set()),
        "ClosedDevelopmentConfigurationRequired")
    if "observer_profile" in value and value["observer_profile"] != "cigar.development-independent-observer.v1":
        raise ValueError("DevelopmentObserverProfileRequired")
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
    paths = {"source": root / "source", "output": root / "compacted", "backup": root / "backup", "restored-final": root / "restored",
             "restored": root / "restored"}
    if name not in paths:
        raise ValueError("FixedDevelopmentStoreRoleRequired")
    return paths[name]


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


def control(request: dict[str, Any], *, observer: bool = False) -> dict[str, Any]:
    strict_record(request, {"config", "config_sha256", "operation", "arguments"}, "ClosedDevelopmentControlRequired")
    value = config(Path(request["config"]), request["config_sha256"])
    if observer and value.get("observer_profile") != "cigar.development-independent-observer.v1":
        raise ValueError("ExplicitDevelopmentObserverProfileRequired")
    operation, arguments = request["operation"], request["arguments"]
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
        closed = label in {"source-closed", "compacted-closed", "final-closed", "restored-before-activation", "restored-final-closed"}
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


def observer_main(gate_path: Path) -> None:
    from compact_workflow_observer import Frames, PROFILE, serve
    gate = wait_protocol_gate(gate_path, development_observer=True)
    if gate.get("transport_profile") != PROFILE or gate["role"] != "protocol-512":
        raise ValueError("ExplicitDevelopmentObserverGateRequired")
    identity = {"pid": gate["pid"], "parent_pid": gate["parent_pid"], "birth_id": gate["identity"]["birth_id"]}
    def fresh(request: dict[str, Any]) -> None:
        value = config(Path(request["config"]), request["config_sha256"])
        if value.get("observer_profile") != PROFILE:
            raise ValueError("ExplicitDevelopmentObserverProfileRequired")
    def dispatch(request: dict[str, Any]) -> Any:
        return control(request, observer=True)
    frames = Frames(sys.stdin.fileno(), sys.stdout.fileno())
    try:
        serve(frames, identity, dispatch, fresh, lambda: finish_protocol_gate(gate),
              {"config": gate["config"], "config_sha256": gate["config_sha256"]})
    finally:
        frames.close()


def main() -> None:
    if len(sys.argv) == 3 and sys.argv[1] == "--development-observer-gated":
        observer_main(Path(sys.argv[2]))
        return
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
