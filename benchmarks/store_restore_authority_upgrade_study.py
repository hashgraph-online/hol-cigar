"""Matched 0.14 source SDK to 0.15 activation, genuine handles remain in RAM."""
from __future__ import annotations

import json
import math
from contextlib import closing
import os
from pathlib import Path
import time
import sqlite3
from typing import Any

from store_restore_authority import specification, validate
from store_restore_authority_copy import OwnedAuthorityActor
import store_restore_authority_handoff as handoff
from store_state_evidence import evaluate, require, read_state
from store_graph_fixture import save
from store_restore_authority_upgrade import SCHEMA


def decode_actor_stdout(body: bytes) -> dict[str, Any]:
    """Original actors emit ordered single-line JSON, not signed checkpoints."""
    if (type(body) is not bytes or len(body) > handoff.LIMIT or not body.endswith(b"\n")
            or b"\n" in body[:-1] or b"\r" in body[:-1]):
        raise ValueError("AuthorityUpgradeActorFrame")

    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise ValueError("AuthorityUpgradeActorDuplicateKey")
            result[key] = value
        return result

    def nonfinite(value: str) -> Any:
        raise ValueError("AuthorityUpgradeActorNonfinite")

    def number(value: str) -> float:
        result = float(value)
        if not math.isfinite(result):
            raise ValueError("AuthorityUpgradeActorNonfinite")
        return result

    try:
        result = json.loads(body.decode("utf-8"), object_pairs_hook=pairs,
                            parse_constant=nonfinite, parse_float=number)
    except (UnicodeError, json.JSONDecodeError, RecursionError) as error:
        raise ValueError("AuthorityUpgradeActorJson") from error
    if type(result) is not dict:
        raise ValueError("AuthorityUpgradeActorObject")
    return result

CASES = (
    ("checkpoint-restore", "reference", "sqlite-checkpoint.v1", "restore", "sqlite-checkpoint.v1"),
    ("rows-restore", "candidate", "sqlite-rows.v1", "restore", "sqlite-rows.v1"),
    ("checkpoint-migrate", "reference", "sqlite-checkpoint.v1", "migrate_to_rows", "sqlite-rows.v1"),
)


def store_path(actor_directory: Path, name: str) -> Path:
    if name not in ("source", "backup", "target"):
        raise ValueError("AuthorityUpgradeStoreRole")
    return actor_directory / name / "broker.sqlite3"


class UpgradeActor(OwnedAuthorityActor):
    def workers_closed(self) -> bool:
        reply = self.reply
        if reply is None:
            try:
                _, raw = handoff.read_file(self.directory / "actor-stdout.json", handoff.LIMIT, self.end_ns)
                reply = decode_actor_stdout(raw)
            except (OSError, ValueError, TypeError):
                return False
        if type(reply) is not dict or reply.get("owner_closed") is not True:
            return False
        rows = reply.get("owner_closures")
        epochs = reply.get("public_epochs", {})
        count = 2 if type(epochs) is dict and epochs.get("new") is not None else 1
        source_version = self.configuration["upgrade_profile"]["source_core_version"]
        versions = [source_version, "0.15.0"][:count]
        if type(rows) is not list or len(rows) != count:
            return False
        native = reply.get("worker_observations")
        if native is not None and (type(native) is not list or len(native) != count):
            return False
        for index, (row, version) in enumerate(zip(rows, versions, strict=True)):
            if (type(row) is not dict or row.get("complete") is not True or row.get("core_version") != version
                    or row.get("close_kind") != ("legacy-forced" if version == "0.14.0" else "graceful")):
                return False
            try:
                start, end, finish = (int(row[key]) for key in ("started_ns", "original_end_ns", "finished_ns"))
            except (KeyError, TypeError, ValueError):
                return False
            if end - start != 5_000_000_000 or not start <= finish <= end or row.get("error_class") is not None:
                return False
            if native is None:
                if (row.get("worker_returncode") != (-9 if version == "0.14.0" else 0)
                        or row.get("reader_alive") is not False or row.get("streams_closed") is not True):
                    return False
            else:
                terminal = native[index].get("terminal")
                if (native[index].get("streams_closed") is not True or type(terminal) is not dict
                        or terminal.get("code") != (None if version == "0.14.0" else 0)
                        or terminal.get("signal") != ("SIGKILL" if version == "0.14.0" else None)):
                    return False
        return True

    def finish(self) -> dict[str, Any]:
        while not self.terminal():
            self.check()
            time.sleep(0.02)
        self.check()
        terminal = os.waitid(os.P_PID, self.process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        assert self.output is not None and self.errors is not None
        self.output.flush()
        self.errors.flush()
        _, raw = handoff.read_file(self.directory / "actor-stdout.json", handoff.LIMIT, self.end_ns)
        self.reply = decode_actor_stdout(raw)
        if terminal is None or terminal.si_code != os.CLD_EXITED or terminal.si_status != 0:
            raise ValueError("AuthorityUpgradeOriginalTerminal")
        epochs = self.reply.get("public_epochs", {})
        if (self.reply.get("status") != "ok" or type(epochs) is not dict
                or epochs.get("actor_pid") != self.process.pid or epochs.get("old") == epochs.get("new")
                or not self.workers_closed()):
            raise ValueError("AuthorityUpgradeSameActorClosure")
        handoff.hex64(epochs["old"])
        handoff.hex64(epochs["new"])
        expected_profile = self.configuration["upgrade_profile"]
        upgrade = self.reply.get("upgrade")
        if (type(upgrade) is not dict or upgrade.get("schema") != SCHEMA
                or upgrade.get("actor_pid") != self.process.pid
                or upgrade.get("source_core_version") != expected_profile["source_core_version"]
                or upgrade.get("activation_core_version") != "0.15.0"
                or upgrade.get("source_sdk") != expected_profile["source_sdk"]
                or upgrade.get("activation_sdk") != self.configuration["sdk"]
                or upgrade.get("old_modules_retained") is not True or upgrade.get("wire_guard_changed") is not False):
            raise ValueError("AuthorityUpgradeVersionJoin")
        self.finished = True
        return self.reply


def study(bindings: dict[str, Any], output: Path, environment: dict[str, str]) -> dict[str, Any]:
    require(output.is_absolute() and output.parent.resolve(strict=True) == output.parent, "AuthorityUpgradeOutput")
    output.mkdir(mode=0o700)
    fixture = specification()
    save(output / "expected.json", fixture["expectation"])
    rows: list[dict[str, Any]] = []
    harness = Path(__file__).resolve().parent
    for runtime in ("python", "node"):
        for name, variant, mode, operation, target_mode in CASES:
            directory = output / (runtime + "-" + name)
            directory.mkdir(mode=0o700)
            source = bindings["variants"][variant]
            candidate = bindings["variants"]["candidate"]
            config = {"domain": fixture["expectation"]["state"]["domain"], "document": fixture["document"],
                      "provenance": fixture["provenance"], "sdk": candidate[runtime + "_sdk"],
                      "source_worker": source["worker"], "worker": candidate["worker"], "storage_mode": mode,
                      "operation": operation, "target_mode": target_mode,
                      "upgrade_profile": {"schema": SCHEMA, "source_sdk": source[runtime + "_sdk"],
                                          "source_core_version": "0.14.0" if variant == "reference" else "0.15.0",
                                          "activation_core_version": "0.15.0"}}
            command = [bindings[runtime], str(harness / ("store_restore_authority_actor.py" if runtime == "python" else "store_restore_authority_actor.mjs"))]
            actor: UpgradeActor | None = None
            row: dict[str, Any] = {"runtime": runtime, "case": name, "passed": False, "error_class": None}
            try:
                actor = UpgradeActor(command, config, directory / "actor", environment, upgrade_profile=True)
                raw = actor.finish()
                validate({"returncode": 0, "family_gone": actor.workers_closed(), "watchdog_error": None, "raw": raw}, fixture)
                evidence = [evaluate(store_path(actor.directory, store), output / "expected.json") for store in ("source", "backup", "target")]
                for store, result in zip(("source", "backup", "target"), evidence, strict=True):
                    save(directory / (store + "-evidence.json"), result)
                require(all(item["status"] == "verified-development-evidence" for item in evidence), "AuthorityUpgradeClosedEvidence")
                require(len({item["state_sha256"] for item in evidence}) == 1 and evidence[0]["inputs"]["database"]["sha256"] == evidence[1]["inputs"]["database"]["sha256"], "AuthorityUpgradePermanentProjection")
                require(evidence[2]["sequence"] == (2 if operation == "migrate_to_rows" else evidence[0]["sequence"] + 1), "AuthorityUpgradeTransientState")
                states = []
                for store in ("source", "backup", "target"):
                    path = store_path(actor.directory, store)
                    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as connection:
                        state, layout = read_state(connection)
                    states.append({"state": state, "layout": layout})
                epochs = raw["public_epochs"]
                require(states[0]["state"]["prior_epoch"] == states[1]["state"]["prior_epoch"] == epochs["old"]
                        and states[2]["state"]["prior_epoch"] == epochs["new"], "AuthorityUpgradeClosedEpoch")
                require(epochs["old_source_revision"]["epoch"] == epochs["old"]
                        and epochs["new_source_revision"]["epoch"] == epochs["new"]
                        and epochs["old_source_revision"]["version"] == epochs["new_source_revision"]["version"] == "1", "AuthorityUpgradeRevisionEpoch")
                save(directory / "closed-state.json", states)
                row.update(passed=True, public=raw)
            except (ValueError, OSError, KeyError, TypeError) as error:
                row["error_class"] = type(error).__name__
            finally:
                if actor is not None:
                    try:
                        actor.close()
                    except BaseException as error:
                        row.update(passed=False, cleanup_error_class=type(error).__name__)
                    row["disposition"] = actor.receipt
                    if actor.receipt is None or actor.receipt["returncode"] != 0 or actor.receipt["cleanup_complete"] is not True or actor.receipt["known_workers_closed"] is not True:
                        row["passed"] = False
            save(directory / "result.json", row)
            rows.append(row)
    result = {"schema": "cigar.store-authority-upgrade-result.v1", "all_passed": len(rows) == 6 and all(row["passed"] for row in rows), "conditions": rows, "raw_authority_export": False, "release_qualified": False}
    save(output / "result.json", result)
    return result
