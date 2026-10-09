"""Private acceptance actor primitives; full execution remains gated on collectors."""
from __future__ import annotations

import concurrent.futures
import json
import subprocess
from pathlib import Path
import sys
import time
from typing import Any, Callable

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from durable_acceptance_fixture import corpus, encoded, expected_state
from durable_acceptance_protocol import admit, compact_context, mutation
from durable_acceptance import decode


def error_witness(error: Exception) -> dict[str, Any]:
    code, dispatched = getattr(error, "code", None), getattr(error, "dispatched", None)
    known_code = code if type(code) is str else None
    disposition = dispatched if type(dispatched) is bool else None
    outcome = "unknown" if known_code in ("Transport", "Timeout") and disposition is not False else "error"
    return {"outcome": outcome, "error_class": type(error).__name__, "code": known_code, "dispatched": disposition}


def maintenance_readers(owner: Any, sdk: Any, documents: list[dict[str, Any]]) -> list[Any]:
    return [sdk.LocalContextClient(owner.grant({"id": f"maintenance-reader-{index}", "allowed_sources": [document["source"]], "policy_revision": "acceptance-v1"}, limits={"max_proposal_documents": 8}), timeout=120) for index, document in enumerate(documents)]


class Capture:
    """Trusted bound protocol child, with a case-terminal observation failure latch.

    No SQLite connection is opened in this host actor. Raw output uses exclusive
    files; the trusted child's output is checked after completion, not hard capped
    while writing. Its 120-second deadline covers copy/hash/decoder/accounting.
    The registered outer guardian controls actor/helper/native group cleanup.
    """
    def __init__(self, admitted: dict[str, Any]) -> None:
        self.admitted = admitted
        self.next_applied = 0
        self.failure: str | None = None
        self.maintenance_stage = 0

    def run_protocol(self, body: bytes, stdout: Any, stderr: Any, prefix: Path, *, deadline: float | None = None) -> Any:
        timeout = 120 if deadline is None else deadline - time.monotonic()
        if timeout <= 0:
            raise ValueError("SeparateObservationDeadline")
        return subprocess.run([self.admitted["snapshot_python"], "-I", "-B", str(Path(__file__).with_name("durable_acceptance_protocol.py")), "--observe"], input=body, stdout=stdout, stderr=stderr, timeout=timeout, check=False)

    def __call__(self, owner: Any, label: str, applied: int, counter: int | None) -> dict[str, Any]:
        if self.failure is not None:
            raise ValueError("ObservationCaseTerminal")
        try:
            restored = label == "restored-closed"
            compact = self.admitted.get("schedule_profile") == "compact-copy-maintenance-resume.v4"
            labels = ("source-closed", "compacted-closed", "maintenance-after") if compact else ("maintenance-before", "maintenance-after")
            controlled = self.admitted.get("schedule_profile") in ("checkpoint-maintenance-resume.v2", "compact-copy-maintenance-resume.v4")
            maintenance = controlled and label in labels
            if maintenance:
                if applied != 14 or self.next_applied != 15 or self.maintenance_stage != labels.index(label):
                    raise ValueError("ObservationMaintenanceContinuity")
            elif type(applied) is not int or not 0 <= applied <= 38 or label != ("restored-closed" if restored else "seeded" if applied == 0 else f"ack-{applied:02d}") or applied != (38 if restored else self.next_applied) or (restored and self.next_applied != 39):
                raise ValueError("ObservationCaseContinuity")
            if controlled and applied > 14 and not restored and self.maintenance_stage != len(labels):
                raise ValueError("ObservationMaintenanceBridgeMissing")
            request = {"registered_case": self.admitted["registered_case"], "registered_case_binding": self.admitted["registered_case_binding"], "output": self.admitted["output"], "database": str(Path(self.admitted.get("store_directory", str(Path(self.admitted["output"]) / "store"))) / "broker.sqlite3"), "label": label, "applied": applied, "outcome": "ok", "reads_drained": True, "native_application_bytes": counter}
            if compact and (label in ("compacted-closed", "maintenance-after", "restored-closed") or applied > 14):
                request["database"] = str(Path(self.admitted["execution"]["compacted_store_directory"]) / "broker.sqlite3")
            if "execution" in self.admitted:
                request["execution_registration"] = self.admitted["execution"]["execution_registration"]
            body = encoded(request)
            if len(body) > 16 * 1024:
                raise ValueError("CompactObservationRequestRequired")
            prefix = Path(self.admitted["output"]) / ("protocol-" + label)
            with prefix.with_suffix(".request.json").open("xb") as stream:
                stream.write(body)
            started = time.monotonic_ns()
            with prefix.with_suffix(".stdout").open("xb") as stdout, prefix.with_suffix(".stderr").open("xb") as stderr:
                result = self.run_protocol(body, stdout, stderr, prefix)
            if result.returncode != 0:
                raise ValueError("SeparateObservationProcessFailed")
            if prefix.with_suffix(".stdout").stat().st_size > 4 * 1024 * 1024 or prefix.with_suffix(".stderr").stat().st_size > 128 * 1024:
                raise ValueError("TrustedProtocolOutputBound")
            observed: dict[str, Any] = decode(prefix.with_suffix(".stdout").read_bytes(), maximum=4 * 1024 * 1024)
            saved = json.loads((Path(self.admitted["output"]) / ("snapshot-" + label) / "result.json").read_bytes())
            if observed["snapshot"] != saved or observed["label"] != label:
                raise ValueError("SeparateObservationRecordFidelity")
            observed["observer_elapsed_ns"] = str(time.monotonic_ns() - started)
            if maintenance:
                self.maintenance_stage += 1
            elif not restored:
                self.next_applied += 1
            return observed
        except Exception as error:
            self.failure = type(error).__name__
            raise


def seed(owner: Any, value: dict[str, Any], domain: str) -> None:
    state = expected_state(value, domain, 0)["state"]
    for source in ("small", "corpus"):
        revision = owner.source_revision(source)
        if revision["version"] != "0":
            raise ValueError("FreshSeedRevisionRequired")
        provenance = next(item["provenance"] for item in state["sources"] if item["source"] == source)
        owner.replace_source(source, revision, [doc for doc in state["documents"] if doc["source"] == source], provenance)
    for node, target, kind in (("doc-00000", "doc-00020", "requires"), ("doc-00001", "doc-00020", "supports"), ("doc-00000", "doc-00021", "contradicts")):
        sources = ("small", "corpus") if kind == "contradicts" else ("small",)
        owner.set_edge(node, target, kind, True, {source: owner.source_revision(source) for source in sources})
    if {source: owner.source_revision(source)["version"] for source in ("small", "corpus")} != {source: str(version) for source, version in value["seed_versions"].items()}:
        raise ValueError("SeedVersionMismatch")


def mutate(owner: Any, variant: str, planned: dict[str, Any], raw: dict[str, Any], clock: Callable[[], int] = time.monotonic_ns, *, revision: Any | None = None) -> dict[str, Any]:
    if variant not in ("reference", "candidate"):
        raise ValueError("ExplicitActorVariantRequired")
    intent = planned["intent"]
    revision = owner.source_revision(intent["source"]) if revision is None else revision
    if revision["version"] != str(intent["before"]):
        raise ValueError("MutationPreconditionMismatch")
    witness = {"index": intent["index"], "phase": intent["phase"], "source": intent["source"], "outcome": "pending", "started_ns": str(clock()), "finished_ns": None, "accounting_eligible": False}
    raw["updates"].append(witness)
    try:
        if variant == "candidate":
            result = owner.patch_source(intent["source"], revision, planned["upserts"], intent["removed"], planned["provenance"])
        elif variant == "reference":
            result = owner.replace_source(intent["source"], revision, planned["replacement"], planned["provenance"])
        else:
            raise ValueError("ExplicitActorVariantRequired")
    except Exception as error:
        witness.update(**error_witness(error), finished_ns=str(clock()))
        raise
    # Keep the known ACK before any observer, revision, counter or reader failure.
    witness.update(outcome="ok", finished_ns=str(clock()), result_kind=type(result).__name__)
    after = owner.source_revision(intent["source"])
    if after["version"] != str(intent["after"]) or after["epoch"] != revision["epoch"]:
        raise ValueError("MutationResultMismatch")
    witness["revision"] = after
    return witness


def read(client: Any, document: dict[str, Any], clock: Callable[[], int] = time.monotonic_ns, *, reader_index: int | None = None) -> dict[str, Any]:
    if reader_index is not None and (type(reader_index) is not int or not 0 <= reader_index < 4):
        raise ValueError("RegisteredPublicReaderIndexRequired")
    started = clock()
    context = client.compile({"query": "", "required": [document["id"]], "max_tokens": 512, "max_blocks": 1})
    finished = clock()
    primary: BaseException | None = None
    try:
        witness = compact_context(context, [document])
    except BaseException as error:
        primary = error
        raise
    finally:
        try:
            client.forget_ticket(context["ticket"])
        except Exception:
            if primary is None:
                raise
    return {"status": "ok", "started_ns": str(started), "finished_ns": str(finished), "cleanup_finished_ns": str(clock()), "witness": witness, **({"reader_index": reader_index} if reader_index is not None else {})}


def reopen(sdk: Any, domain: str, options: dict[str, Any], raw: dict[str, Any], clock: Callable[[], int] = time.monotonic_ns) -> Any:
    started = clock()
    owner = sdk.LocalContextBroker(domain, **options)
    raw["restore"] = {"outcome": "ok", "started_ns": str(started), "finished_ns": str(clock())}
    return owner


def run_case(admitted: dict[str, Any], sdk: Any, capture: Callable[..., dict[str, Any]], hooks: dict[str, Callable[..., dict[str, Any]]]) -> dict[str, Any]:
    if set(hooks) != {"phase", "process_observation"} or not all(callable(value) for value in hooks.values()):
        raise ValueError("FunctionalAcceptanceHooksRequired")
    case, value = admitted["config"], admitted["recipe"]
    domain = case["domain"]
    options = {"worker_path": case["worker"]["path"], "timeout": 120, "graph": {"max_documents": case["documents"] + 1}, "storage": {"directory": admitted.get("store_directory", str(Path(admitted["output"]) / "store")), "create_directory": True, "max_journal_records": 3}}
    if "execution" in admitted:
        from durable_acceptance_checkpoint_contract import storage_options
        options["storage"].update(storage_options(admitted["execution"]))
    if case["variant"] == "candidate":
        options["storage_mode"] = "sqlite-rows.v1"
    raw: dict[str, Any] = {"status": "error", "updates": [], "reads": [], "snapshots": [], "phase_actions": [], "restore": None, "primary_mutation_retry": False, "release_qualified": False, "performance_qualified": False}
    owner = None
    stage = "initialize"
    try:
        owner = sdk.LocalContextBroker(domain, **options)
        raw["process_observation"] = hooks["process_observation"](owner)
        seed(owner, value, domain)
        documents = corpus(value)
        selected = [documents[19], documents[-1], documents[19], documents[-1]]
        clients = []
        for index, document in enumerate(selected):
            connection = owner.grant({"id": f"acceptance-reader-{index}", "allowed_sources": [document["source"]], "policy_revision": "acceptance-v1"}, limits={"max_proposal_documents": 8})
            clients.append(sdk.LocalContextClient(connection, timeout=120))
        raw["snapshots"].append(capture(owner, "seeded", 0, None))
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            for index in range(38):
                planned = mutation(value, domain, index)
                phase = planned["intent"]["phase"]
                if index in (2, 14, 26):
                    stage = "phase-" + phase
                    if "execution" in admitted and phase == "maintenance":
                        from durable_acceptance_controller import python_maintenance
                        action_record: dict[str, Any] = {}
                        raw["phase_actions"].append(action_record)
                        handoff = python_maintenance(owner, sdk, domain, options, value, capture, action_record)
                        owner = handoff.owner
                        for client in clients:
                            client.close()
                        clients = maintenance_readers(owner, sdk, selected)
                        action = handoff.action
                    else:
                        action = hooks["phase"](phase, owner)
                    if action.get("status") != "verified" or action.get("phase") != phase:
                        raise ValueError("ActualPhaseActionRequired")
                    if not ("execution" in admitted and phase == "maintenance"):
                        raw["phase_actions"].append(action)
                stage = f"mutation-{index}"
                revision = owner.source_revision(planned["intent"]["source"])
                if revision["version"] != str(planned["intent"]["before"]):
                    raise ValueError("MutationPreconditionMismatch")
                if "execution" in admitted and phase == "pressure":
                    hooks["phase"]("pressure-check", owner)
                futures = [] if index < 2 else [pool.submit(read, client, document, reader_index=reader_index) for reader_index, (client, document) in enumerate(zip(clients, selected, strict=True))]
                mutation_failure = None
                witness = None
                try:
                    witness = mutate(owner, case["variant"], planned, raw, revision=revision)
                except Exception as error:
                    mutation_failure = error
                # Drain every started reader even when transfer/revision observation fails.
                mutation_stage = stage
                stage = f"read-drain-{index}"
                drained = []
                read_failure = None
                for reader_index, future in enumerate(futures):
                    try:
                        record = future.result()
                        drained.append(record)
                        raw["reads"].append({"update_index": index, **record})
                    except Exception as error:
                        raw["reads"].append({"update_index": index, "reader_index": reader_index, "status": "error", **error_witness(error)})
                        if read_failure is None:
                            read_failure = error
                if mutation_failure is not None:
                    stage = mutation_stage
                    raise mutation_failure
                if read_failure is not None:
                    raise read_failure
                if witness is None:
                    raise ValueError("MutationWitnessMissing")
                overlap = sum(int(record["started_ns"]) < int(witness["finished_ns"]) and int(record["finished_ns"]) > int(witness["started_ns"]) for record in drained)
                witness["read_overlap_count"] = overlap
                for record in raw["reads"]:
                    if record["update_index"] == index and record["status"] == "ok":
                        record["overlaps_primary"] = int(record["started_ns"]) < int(witness["finished_ns"]) and int(record["finished_ns"]) > int(witness["started_ns"])
                        record["sampling_class"] = "measured-overlap" if record["overlaps_primary"] else "nonoverlap-supplemental"
                if index >= 2 and overlap == 0:
                    raise ValueError("ActualReadOverlapNotObserved")
                stage = f"counter-{index}"
                counter = None
                if case["variant"] == "candidate":
                    counter = owner.storage_diagnostics()["last_commit"]["application_bytes"]
                    if type(counter) is not int or counter < 0:
                        raise ValueError("ActualNativeCounterRequired")
                stage = f"snapshot-{index}"
                raw["snapshots"].append(capture(owner, f"ack-{index + 1:02d}", index + 1, counter))
                witness["accounting_eligible"] = True
                if "execution" in admitted and phase == "pressure":
                    witness["pressure_after"] = hooks["phase"]("pressure-check", owner)
        stage = "restore"
        old_revision = owner.source_revision(value["target_source"])
        old = owner.grant({"id": "old-reader", "allowed_sources": ["small", "corpus"], "policy_revision": "acceptance-v1"}, limits={"max_proposal_documents": 8})
        old_client = sdk.LocalContextClient(old, timeout=120)
        old_context = old_client.compile({"query": "", "required": [documents[-1]["id"]], "max_tokens": 512, "max_blocks": 1})
        old_config = old.export()
        owner.close()
        owner = reopen(sdk, domain, options, raw)
        fresh = sdk.LocalContextClient(owner.grant({"id": "fresh-reader", "allowed_sources": ["small", "corpus"], "policy_revision": "acceptance-v1"}, limits={"max_proposal_documents": 8}), timeout=120)
        current = owner.source_revision(value["target_source"])
        if current["version"] != old_revision["version"] or current["epoch"] == old_revision["epoch"]:
            raise ValueError("FreshEqualVersionEpochRequired")
        def refuse(code: str, dispatched: bool, callback: Callable[[], Any]) -> dict[str, Any]:
            try:
                callback()
            except sdk.LocalBrokerError as error:
                if error.code != code or error.dispatched is not dispatched:
                    raise ValueError("RetiredAuthorityDisposition") from error
                return {"code": error.code, "dispatched": error.dispatched}
            raise ValueError("RetiredAuthorityAccepted")
        recovered_owner: Any = owner
        last = mutation(value, domain, 37)
        stale = sdk.LocalContextClient(sdk.LocalBrokerConnection.from_config({**old_config, "port": owner.capabilities()["port"]}), timeout=5)
        raw["restore"].update({"old_revision": old_revision, "revision": current, "context": read(fresh, documents[-1]), "old_cas": refuse("Conflict", True, lambda: recovered_owner.replace_source(value["target_source"], old_revision, last["replacement"], last["provenance"])), "old_grant": refuse("Transport", False, lambda: stale.compile({"query": "", "max_tokens": 512})), "old_ticket": refuse("AccessDenied", True, lambda: fresh.explain(old_context["ticket"]))})
        counter = owner.storage_diagnostics()["last_commit"]["application_bytes"] if case["variant"] == "candidate" else None
        owner.close()
        owner = None
        raw["snapshots"].append(capture(None, "restored-closed", 38, counter))
        raw["status"] = "ok"
    except Exception as error:
        raw.update(failed_stage=stage, **error_witness(error))
    finally:
        if owner is not None:
            try:
                owner.close()
            except Exception as error:
                raw["cleanup_error_class"] = type(error).__name__
    return raw


def main() -> None:
    payload = sys.stdin.buffer.read(16 * 1024 + 1)
    if len(payload) > 16 * 1024:
        raise ValueError("ActorInputBound")
    envelope = decode(payload, maximum=16 * 1024)
    admitted = admit(envelope)
    if "execution" not in admitted:
        raise ValueError("FunctionalAcceptanceHooksUnavailable")
    from durable_acceptance_controller import run_python_actor
    sys.stdout.buffer.write(encoded(run_python_actor(admitted)))


if __name__ == "__main__":
    main()
