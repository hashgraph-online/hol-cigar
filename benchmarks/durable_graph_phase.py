"""Private selectable nonempty graph phase correctness coordinator."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Callable

from durable_graph_phase_fixture import PHASES, SEQUENCES, expectations, fixture
from durable_update_ownership import run_actor

SOURCES = (
    "durable_graph_phase.py",
    "durable_graph_phase_fixture.py",
    "durable_graph_phase_actor.py",
    "durable_graph_phase_actor.mjs",
    "durable_update_ownership.py",
    "durable_update_snapshot.py",
    "store_state_evidence.py",
)


def identities(paths: list[Path]) -> list[dict[str, Any]]:
    result = []
    for path in sorted(set(paths)):
        if path.is_symlink() or not path.is_file():
            raise ValueError("CanonicalInputFileRequired")
        with path.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        result.append(
            {"path": str(path), "bytes": path.stat().st_size, "sha256": digest}
        )
    return result


def context_witness(observed: dict[str, Any], state: dict[str, Any]) -> None:
    docs = {document["id"]: document for document in state["documents"]}
    if set(observed) != set(docs):
        raise ValueError("GraphContextClosure")
    for identity, document in docs.items():
        block = observed[identity]
        citation = block["citation"]
        end = document["start_line"] + len(document["text"].splitlines()) - 1
        if (
            block["text"] != document["text"]
            or citation["node_id"] != identity
            or citation["source"] != document["source"]
        ):
            raise ValueError("GraphContextBytesOrSource")
        if (
            type(citation["start_line"]) is not int
            or type(citation["end_line"]) is not int
            or (citation["start_line"], citation["end_line"])
            != (document["start_line"], end)
        ):
            raise ValueError("GraphCitationBounds")


def verify(raw: dict[str, Any], expected: dict[str, Any]) -> None:
    if raw.get("status") != "ok" or raw.get("owner_closed") is not True:
        raise ValueError("GraphActorIncomplete")
    if len(raw["operations"]) != 12 or [
        value["index"] for value in raw["operations"]
    ] != list(range(12)):
        raise ValueError("GraphOperationCount")
    if any(type(value["index"]) is not int for value in raw["operations"]):
        raise ValueError("GraphOperationIndexType")
    for operation, observed in zip(
        fixture()["operations"], raw["operations"], strict=True
    ):
        if {
            name: revision["version"]
            for name, revision in observed["revisions"].items()
        } != {name: str(version) for name, version in operation["after"].items()}:
            raise ValueError("GraphOperationRevisionMismatch")
    labels = [
        "scope-withdrawn",
        "withdrawn-required",
        "hijack",
        "last-reference-hijack",
        "scope-reassigned",
        "scope-updated",
        "scope-restored-closed",
        "old-cas",
        "old-grant",
        "old-ticket",
    ]
    refusals = raw["refusals"]
    if [record["label"] for record in refusals] != labels:
        raise ValueError("GraphRefusalCoverage")
    for record in refusals:
        code = (
            "Conflict"
            if record["label"] == "old-cas"
            else "Transport"
            if record["label"] == "old-grant"
            else "AccessDenied"
            if record["label"] in ("hijack", "last-reference-hijack", "old-ticket")
            else "RequiredUnavailable"
        )
        if record["code"] != code or record["dispatched"] is not (
            False if code == "Transport" else True
        ):
            raise ValueError("GraphRefusalDisposition")
    first = raw["hijack_revisions"]
    if first["before"] != first["after"] or {
        name: rev["version"] for name, rev in first["before"].items()
    } != {"independent": "2", "left": "4", "replacement": "0", "right": "2"}:
        raise ValueError("FirstHijackRollbackWitness")
    if {
        name: rev["version"] for name, rev in raw["last_reference_revisions"].items()
    } != {"independent": "2", "left": "5", "replacement": "0", "right": "2"}:
        raise ValueError("LastReferenceRollbackWitness")
    for label in ("reassigned", "updated"):
        context_witness(raw[label + "_context"], expected[label]["state"])
    context_witness(raw["restore"]["context"], expected["updated"]["state"])
    if len(raw["snapshots"]) != 4:
        raise ValueError("GraphSnapshotCount")
    for label, sequence, record in zip(
        PHASES, SEQUENCES, raw["snapshots"], strict=True
    ):
        detail = record["decoder"]
        if (
            record["label"] != label
            or record["identity_integer_encoding"] != "decimal-string.v1"
            or record["status"] != "verified-development-evidence"
        ):
            raise ValueError("GraphSnapshotProfile")
        if any(
            type(detail[key]) is not int
            for key in ("sequence", "anchor_sequence", "journal_records")
        ):
            raise ValueError("GraphRetentionCounterType")
        if (
            detail["sequence"],
            detail["anchor_sequence"],
            detail["journal_records"],
        ) != (sequence, sequence - 3, 3):
            raise ValueError("GraphRetentionSchedule")
        if (
            detail["expected_state_matches"] is not True
            or detail["input_stable"] is not True
        ):
            raise ValueError("GraphStateNotVerified")
        if not expected[label]["state"]["edges"]:
            raise ValueError("NonemptyGraphRequired")
    before = raw["restore"]["old_revision"]
    after = raw["restore"]["current_revision"]
    if (
        before["version"] != "8"
        or after["version"] != "8"
        or before["epoch"] == after["epoch"]
    ):
        raise ValueError("FreshEqualVersionAuthorityRequired")


def input_identity(
    bindings_path: Path, bindings: dict[str, Any], source: Path, frozen: Path
) -> dict[str, Any]:
    input_paths = [
        bindings_path,
        *[source / name for name in SOURCES],
        *[frozen / name for name in SOURCES],
    ]
    for runtime in ("python", "node"):
        input_paths.append(Path(bindings[runtime]).resolve(strict=True))
    for selected in bindings["variants"].values():
        input_paths.append(Path(selected["worker"]))
        for runtime in ("python", "node"):
            sdk = Path(selected[runtime + "_sdk"])
            input_paths.extend(path for path in sdk.rglob("*") if path.is_file())
    return {
        "files": identities(input_paths),
        "runtime_selectors": {
            runtime: {
                "selector": bindings[runtime],
                "resolved": str(Path(bindings[runtime]).resolve(strict=True)),
            }
            for runtime in ("python", "node")
        },
    }


def admit_output(output: Path, bindings: dict[str, Any], checkout: Path) -> None:
    if not output.is_absolute() or output.parent.resolve(strict=True) != output.parent:
        raise ValueError("CanonicalFreshOutputParentRequired")
    if output.exists() or output.is_symlink():
        raise ValueError("FreshOutputRequired")
    if output.is_relative_to(checkout.resolve(strict=True)):
        raise ValueError("OutputInsideSourceCheckout")
    for selected in bindings["variants"].values():
        for runtime in ("python", "node"):
            sdk = Path(selected[runtime + "_sdk"]).resolve(strict=True)
            if output.is_relative_to(sdk):
                raise ValueError("OutputInsideSelectedSdk")


def finalize(output: Path, result: dict[str, Any], stable: Callable[[], bool]) -> None:
    try:
        result["inputs_stable"] = stable()
    except Exception as error:
        result["inputs_stable"] = False
        result["stability_error_class"] = type(error).__name__
    if result["inputs_stable"] is not True:
        result["passed"] = False
    (output / "result.json").open("x").write(json.dumps(result, indent=2) + "\n")


def run(bindings_path: Path, output: Path) -> None:
    bindings = json.loads(bindings_path.read_text())
    admit_output(output, bindings, Path(__file__).resolve().parents[1])
    output.mkdir(exist_ok=False)
    frozen = output / "harness"
    frozen.mkdir()
    source = Path(__file__).resolve().parent
    for name in SOURCES:
        (frozen / name).open("xb").write((source / name).read_bytes())
    before_inputs = input_identity(bindings_path, bindings, source, frozen)
    (output / "input-bindings.json").open("x").write(
        json.dumps(before_inputs, indent=2) + "\n"
    )
    registered = fixture()
    expected = expectations(registered)
    result: dict[str, Any] = {
        "passed": False,
        "cases": [],
        "release_qualified": False,
        "performance_qualified": False,
        "scope": "nonempty permanent graph correctness only",
    }
    try:
        for runtime in ("python", "node"):
            for variant in ("reference", "candidate"):
                if (
                    input_identity(bindings_path, bindings, source, frozen)
                    != before_inputs
                ):
                    raise ValueError("InputDriftStopsFutureCases")
                case = output / (runtime + "-" + variant)
                case.mkdir()
                chosen = bindings["variants"][variant]
                config = {
                    "fixture": registered,
                    "expectations": expected,
                    "sdk": chosen[runtime + "_sdk"],
                    "worker": chosen["worker"],
                    "variant": variant,
                    "directory": str(case / "store"),
                    "output": str(case),
                    "snapshot_python": bindings["python"],
                    "snapshot_helper": str(frozen / "durable_update_snapshot.py"),
                }
                payload = (json.dumps(config, separators=(",", ":")) + "\n").encode()
                (case / "actor-config.json").open("xb").write(payload)
                actor = frozen / (
                    "durable_graph_phase_actor.py"
                    if runtime == "python"
                    else "durable_graph_phase_actor.mjs"
                )
                ownership = run_actor(
                    [bindings[runtime], str(actor)], payload, case, timeout=300
                )
                result["cases"].append(
                    {"runtime": runtime, "variant": variant, "ownership": ownership}
                )
                if ownership["cleanup_complete"] is not True:
                    raise ValueError("UnverifiedOwnershipStopsFutureCases")
                if ownership["complete"] is not True:
                    raise ValueError("GraphActorFailure")
                raw = json.loads((case / "raw.json").read_text())
                verify(raw, expected)
        result["passed"] = True
    except Exception as error:
        result["error"] = type(error).__name__ + ":" + str(error)
        raise
    finally:
        finalize(
            output,
            result,
            lambda: (
                input_identity(bindings_path, bindings, source, frozen) == before_inputs
            ),
        )
