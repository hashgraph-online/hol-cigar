"""Restore authority experiment; synthetic credentials/handles stay in memory."""

from __future__ import annotations

import importlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from typing import Any, Callable


def maintenance(worker: str, directory: Path, request: Any) -> None:
    directory.mkdir(mode=0o700)
    body = json.dumps(request, separators=(",", ":"), allow_nan=False).encode()
    if len(body) > 65536:
        raise ValueError("MaintenanceInputBound")
    with (directory / "request.json").open("xb") as handle:
        handle.write(body)
    stdout, stderr = directory / "stdout.json", directory / "stderr.log"
    with stdout.open("xb") as output, stderr.open("xb") as errors:
        # Inherit the actor's owned process group so its watchdog can close all
        # descendants; offline maintenance itself starts no listener/child.
        process = subprocess.Popen(
            [worker, "--broker-maintenance"],
            stdin=subprocess.PIPE,
            stdout=output,
            stderr=errors,
        )
        if process.stdin is None:
            process.kill()
            process.wait(timeout=2)
            raise ValueError("MaintenanceStdin")
        try:
            process.stdin.write(body)
            process.stdin.close()
            deadline = time.monotonic() + 10
            while process.poll() is None:
                if (
                    time.monotonic() > deadline
                    or max(stdout.stat().st_size, stderr.stat().st_size) > 65536
                ):
                    raise ValueError("MaintenanceDeadlineOrOutputBound")
                time.sleep(0.02)
            if process.returncode != 0:
                raise ValueError("MaintenanceExit")
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=1)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=1)
    reply = json.loads(stdout.read_bytes())
    if (
        reply.get("ok") is not True
        or reply["result"].get("verified") is not True
        or reply["result"].get("source_modified") is not False
    ):
        raise ValueError("MaintenanceRejected")


def main() -> int:
    raw = sys.stdin.buffer.readline(1048577)
    if len(raw) > 1048576 or not raw.endswith(b"\n"):
        raise ValueError("BoundedConfigurationRequired")
    config: dict[str, Any] = json.loads(raw)
    handoff: Any = None
    if "signed_copy_handoff" in config:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        handoff = importlib.import_module("store_restore_authority_handoff")
        handoff.configuration(config["signed_copy_handoff"], Path(config["directory"]))
    upgrade: Any = None
    sdk_switch: Any = None
    source_version = "0.15.0"
    if "upgrade_profile" in config:
        if handoff is not None:
            raise ValueError("AuthorityUpgradeModeConflict")
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        upgrade = importlib.import_module("store_restore_authority_upgrade")
        source_sdk, source_version = upgrade.configuration(config["upgrade_profile"], Path(config["sdk"]))
        sdk_switch = upgrade.SdkSwitch()
        sdk = sdk_switch.load(source_sdk, source_version)
    else:
        sys.path.insert(0, config["sdk"])
        sdk = importlib.import_module("cigar_sdk")
    sdk_file = sdk.__file__
    if not isinstance(sdk_file, str):
        raise ValueError("UnexpectedSdkImport")
    if (
        Path(sdk_file).resolve()
        != ((source_sdk if upgrade is not None else Path(config["sdk"])) / "cigar_sdk/__init__.py").resolve()
    ):
        raise ValueError("UnexpectedSdkImport")
    result: dict[str, Any] = {
        "status": "error",
        "error_code": None,
        "operations": [],
        "sources": {},
        "owner_closed": False,
    }
    broker: Any = None
    active_owner_version = source_version
    closed_owners: list[tuple[Any, dict[str, Any], BaseException | None]] = []

    def close_owner(owner: Any, *, version: str = "0.15.0") -> dict[str, Any]:
        for previous_owner, previous_record, previous_error in closed_owners:
            if previous_owner is owner:
                if previous_error is not None:
                    raise previous_error
                return previous_record
        start = time.monotonic_ns()
        end = start + 5_000_000_000
        process = owner._process
        primary: BaseException | None = None
        try:
            if upgrade is not None:
                upgrade.close_versioned_owner(owner, version, end)
            else:
                owner.close_gracefully(timeout_seconds=max(0.001, (end - time.monotonic_ns()) / 1e9))
        except BaseException as error:
            primary = error
        record = {"started_ns": str(start), "original_end_ns": str(end),
            "finished_ns": str(time.monotonic_ns()), "worker_pid": process.pid,
            "worker_returncode": process.returncode, "complete": owner.cleanup_complete,
            "reader_alive": owner._thread.is_alive(),
            "streams_closed": all(stream is None or stream.closed for stream in (process.stdin, process.stdout)),
            "error_class": None if primary is None else type(primary).__name__}
        if upgrade is not None:
            record.update(close_kind="legacy-forced" if version == "0.14.0" else "graceful", core_version=version)
        result.setdefault("owner_closures", []).append(record)
        if primary is None and (not record["complete"] or record["reader_alive"] or not record["streams_closed"] or int(record["finished_ns"]) > end):
            primary = ValueError("AuthorityOriginalOwnerCleanup")
        if primary is None and upgrade is not None and process.returncode != (-9 if version == "0.14.0" else 0):
            primary = ValueError("AuthorityUpgradeWorkerTerminal")
        if upgrade is not None and primary is not None:
            record["error_class"] = type(primary).__name__
            record["complete"] = False
        closed_owners.append((owner, record, primary))
        if primary is not None:
            raise primary
        return record

    def refused(stage: str, action: Callable[[], Any]) -> None:
        code, error_class, dispatched = None, None, None
        try:
            action()
        except Exception as error:
            code = getattr(error, "code", type(error).__name__)
            error_class = type(error).__name__
            dispatched = (
                getattr(error, "dispatched", "missing")
                if stage == "old-grant"
                else None
            )
        result["operations"].append(
            {
                "stage": stage,
                "code": code,
                "error_class": error_class,
                "dispatched": dispatched,
            }
        )

    def reviews(client: Any, context: Any) -> tuple[Any, Any]:
        draft = {
            "snapshot_id": context["context"]["snapshot"]["id"],
            "claims": [
                {
                    "text": "Retry at most three times.",
                    "citations": ["fact"],
                    "confidence_bps": 9900,
                }
            ],
        }
        submission = client.submit_answer(context["ticket"], draft)
        review = {
            "authority_revision": "synthetic-review-only",
            "reviews": [
                {"claim_key": key, "verdict": "supported"}
                for key in broker.submission(context["ticket"])["review_keys"]
            ],
            "policy": {},
        }
        if (
            broker.check_answer(context["ticket"], submission, review["reviews"])[
                "assessment"
            ]["decision"]
            != "release"
        ):
            raise ValueError("SyntheticReviewRejected")
        return submission, review

    def grant() -> Any:
        return broker.grant(
            {
                "id": "synthetic-pilot-agent",
                "allowed_sources": ["facts", "notes"],
                "writable_sources": ["notes"],
                "policy_revision": "synthetic",
            },
            limits={"max_proposal_documents": 4},
        )

    def compile_request() -> dict[str, Any]:
        return {
            "query": "",
            "required": ["fact"],
            "allowed": ["fact"],
            "max_tokens": 1024,
            "max_blocks": 1,
        }

    try:
        parent = Path(config["directory"])
        source, backup, target = parent / "source", parent / "backup", parent / "target"
        mode = config["storage_mode"]
        options = {
            "worker_path": config["source_worker"],
            "timeout": 15,
            "graph": {"max_documents": 4},
            "storage": {"directory": str(source), "create_directory": True},
        }
        if mode == "sqlite-rows.v1":
            options["storage_mode"] = mode
        broker = sdk.LocalContextBroker(config["domain"], **options)
        broker.replace_source(
            "facts",
            broker.source_revision("facts"),
            [config["document"]],
            config["provenance"],
        )
        old_revision = broker.source_revision("facts")
        connection = grant()
        old_config = connection.export()
        client = sdk.LocalContextClient(connection, timeout=15)
        context = client.compile(compile_request())
        submission, review = reviews(client, context)
        binding = broker.bind_execution(
            context["ticket"], submission, "synthetic-effect", "1220" + "a" * 64, review
        )
        proposal = client.propose_source(
            "pending-proposal",
            "notes",
            client.source_revision("notes"),
            [
                {
                    "id": "pending-note",
                    "source": "notes",
                    "text": "UNADMITTED_SYNTHETIC_INPUT",
                    "start_line": 1,
                }
            ],
        )
        if (
            proposal["outcome"]["status"] != "pending"
            or len(broker.proposal(proposal["proposal_id"])["documents"]) != 1
        ):
            raise ValueError("ProposalNotPrepared")
        transaction = broker.begin_source_replace(
            "facts", old_revision, config["provenance"]
        )
        if (
            broker.append_source_documents(
                transaction,
                [{**config["document"], "text": "UNCOMMITTED_SYNTHETIC_INPUT"}],
            )
            != 1
        ):
            raise ValueError("StagingNotPrepared")
        old_epoch = broker.capabilities()["epoch"]
        if handoff is not None or upgrade is not None:
            result["public_epochs"] = {"actor_pid": os.getpid(), "old": old_epoch,
                                      "new": None, "old_source_revision": old_revision}
        if binding["epoch"] != old_epoch:
            raise ValueError("BindingNotPrepared")
        result["operations"].append(
            {
                "stage": "authority-prepared",
                "proposal_pending": True,
                "staging_documents": 1,
                "review_released": True,
                "binding_current_epoch": True,
            }
        )
        source_owner = broker
        closed = close_owner(broker, version=source_version) if handoff is not None or upgrade is not None else None
        if handoff is None and upgrade is None:
            broker.close()
        broker = None
        if handoff is not None:
            result["signed_copy_checkpoint"] = handoff.closed_checkpoint(
                config["signed_copy_handoff"], parent, old_epoch, closed)
        else:
            for operation, input_path, output_path in (
            ("backup", source, backup),
            (config["operation"], backup, target),
            ):
                request = {
                    "operation": operation,
                    "domain": config["domain"],
                    "mode": mode,
                    "source": {"directory": str(input_path), "create_directory": False},
                    "destination": {
                        "directory": str(output_path),
                        "create_directory": True,
                    },
                    "graph": {"max_documents": 4},
                }
                maintenance(
                    config["worker"], parent / (operation + "-maintenance"), request
                )
        if upgrade is not None:
            sdk = sdk_switch.load(Path(config["sdk"]), "0.15.0", previous_owner=source_owner)
            active_owner_version = "0.15.0"
            result["upgrade"] = {"schema": upgrade.SCHEMA, "actor_pid": os.getpid(),
                "source_core_version": source_version, "activation_core_version": "0.15.0",
                "source_sdk": str(source_sdk), "activation_sdk": config["sdk"],
                "old_modules_retained": True, "wire_guard_changed": False}
        options["storage"] = {"directory": str(target), "create_directory": False}
        options["worker_path"] = config["worker"]
        if config["target_mode"] == "sqlite-rows.v1":
            options["storage_mode"] = config["target_mode"]
        if config["target_mode"] == "sqlite-checkpoint.v1":
            options.pop("storage_mode", None)
        broker = sdk.LocalContextBroker(config["domain"], **options)
        new_epoch = broker.capabilities()["epoch"]
        if handoff is not None or upgrade is not None:
            result["public_epochs"]["new"] = new_epoch
        if new_epoch == old_epoch:
            raise ValueError("AuthorityEpochReused")
        stale = sdk.LocalContextClient(
            sdk.LocalBrokerConnection.from_config(
                {**old_config, "port": broker.capabilities()["port"]}
            ),
            timeout=5,
        )
        fresh = sdk.LocalContextClient(grant(), timeout=15)
        refused("old-grant", lambda: stale.compile(compile_request()))
        refused("old-ticket", lambda: fresh.revalidate(context["ticket"]))
        refused("old-submission", lambda: broker.submission(context["ticket"]))
        refused(
            "old-review-ticket",
            lambda: broker.check_answer(
                context["ticket"], submission, review["reviews"]
            ),
        )
        refused(
            "old-effect-binding", lambda: broker.take_execution_handoff(binding, review)
        )
        refused("old-agent-proposal", lambda: fresh.proposal_status("pending-proposal"))
        refused("old-host-proposal", lambda: broker.proposal(proposal["proposal_id"]))
        refused("old-staging", lambda: broker.commit_source_replace(transaction))
        refused(
            "old-source-revision",
            lambda: broker.replace_source(
                "facts", old_revision, [], config["provenance"]
            ),
        )
        if broker.abort_source_replace(transaction) is not False:
            raise ValueError("OldStagingRevived")
        current = fresh.compile(compile_request())
        new_submission, new_review = reviews(fresh, current)
        refused(
            "old-review-keys",
            lambda: broker.check_answer(
                current["ticket"], new_submission, review["reviews"]
            ),
        )
        new_binding = broker.bind_execution(
            current["ticket"],
            new_submission,
            "new-synthetic-effect",
            "1220" + "b" * 64,
            new_review,
        )
        fresh_handoff = broker.take_execution_handoff(new_binding, new_review)
        if (
            fresh_handoff["binding"] != new_binding
            or fresh_handoff["checked"]["assessment"]["decision"] != "release"
        ):
            raise ValueError("NewSyntheticHandoffRejected")
        refused(
            "second-new-handoff",
            lambda: broker.take_execution_handoff(new_binding, new_review),
        )
        blocks = current["context"]["snapshot"]["blocks"]
        result["operations"].append(
            {
                "stage": "fresh-context",
                "fresh_epoch": new_epoch != old_epoch,
                "old_staging_abort": False,
                "new_review_release": True,
                "new_handoff_consumed_once": True,
                "documents": [
                    {"text": block["text"], "citation": citation}
                    for block in blocks
                    for citation in block["citations"]
                ],
            }
        )
        result["sources"] = {
            "facts": {
                "revision": broker.source_revision("facts"),
                "provenance": broker.provenance("facts"),
            }
        }
        if handoff is not None or upgrade is not None:
            result["public_epochs"]["new_source_revision"] = result["sources"]["facts"]["revision"]
        fresh.forget_ticket(current["ticket"])
        result["status"] = "ok"
    except Exception as error:
        result["error_code"] = getattr(error, "code", type(error).__name__)
    finally:
        if broker is not None:
            try:
                if handoff is not None or upgrade is not None:
                    close_owner(broker, version=active_owner_version)
                else:
                    broker.close()
                result["owner_closed"] = True
            except Exception as error:
                result["error_code"] = type(error).__name__
                result["status"] = "error"
        else:
            result["owner_closed"] = True
    if sdk_switch is not None:
        try:
            sdk_switch.restore()
        except BaseException as error:
            result.setdefault("secondary_error_classes", []).append(type(error).__name__)
            result["status"] = "error"
            if result["error_code"] is None:
                result["error_code"] = type(error).__name__
    print(json.dumps(result, separators=(",", ":"), allow_nan=False))
    return 0 if result["status"] == "ok" else 1


if __name__ == "__main__":
    raise SystemExit(main())
