"""Unpublished CIGAR-owned directory-sync fault registration and evidence validation."""
from __future__ import annotations

import argparse
from collections.abc import Callable
import hashlib
import json
from pathlib import Path
import shutil
from typing import Any

from development_sdk_archives import atomic_json, binding
import storage_io_fault_after as previous
import storage_io_faults as direct

STAGES = ("parent-directory", "store-directory", "maintenance-directory")
PROFILES = ("control", *(mode + "-" + stage for stage in STAGES for mode in ("pre", "post")))
PRODUCTION = {
    "worker.rs": "8cf504b805c35ebcbb3b1f4e0ebc8d6f16e1d6e0120966efec9712a17d568c68",
    "broker_worker/persistence/sqlite/path.rs": "7750919eda595627b3fdd83921cda45f045b620ad1357dc5c7e85eb073b96ae1",
    "broker_worker/persistence/sqlite/maintenance.rs": "462d45f2ce2d4d8ffa710f43047b1768995c023186a7afb3c9f5a2770c4a3a7a",
}

def validate_directory_witness(profile: str, stage: str, value: Any) -> None:
    if type(profile) is not str or type(stage) is not str or profile not in PROFILES or stage not in STAGES:
        raise ValueError("RegisteredDirectoryConditionRequired")
    fields = {"schema", "profile", "stage", "call_index", "original_called", "original_ok", "modeled_error", "physical_power_loss"}
    if type(value) is not dict or set(value) != fields:
        raise ValueError("ExactDirectoryWitnessRequired")
    if any(type(value[key]) is not str for key in ("schema", "profile", "stage")):
        raise ValueError("DirectoryWitnessPrimitiveTypes")
    if (value["schema"] != "cigar.directory-sync-witness.v1" or value["profile"] != profile or value["stage"] != stage):
        raise ValueError("DirectoryWitnessIdentity")
    if (type(value["call_index"]) is not int or not 1 <= value["call_index"] <= 2**64 - 1
            or any(type(value[key]) is not bool for key in ("original_called", "modeled_error", "physical_power_loss"))
            or (value["original_ok"] is not None and type(value["original_ok"]) is not bool)):
        raise ValueError("DirectoryWitnessPrimitiveTypes")
    if value["physical_power_loss"] is not False:
        raise ValueError("NoPhysicalPowerLossClaim")
    if value["original_called"] is True and value["original_ok"] is False:
        raise ValueError("OriginalDirectorySyncFailed")
    target = profile != "control" and profile.split("-", 1)[1] == stage
    expected = (False, None, True) if target and profile.startswith("pre-") else (True, True, target)
    actual = (value["original_called"], value["original_ok"], value["modeled_error"])
    if actual != expected:
        raise ValueError("DirectoryDelegationContract")


def transforms(repo: Path, profile: str) -> dict[str, str]:
    if profile not in PROFILES:
        raise ValueError("RegisteredDirectoryProfileRequired")
    paths = {name: previous.checked_source(repo / "crates/cigar-context/src" / name) for name in PRODUCTION}
    source = {}
    for name, path in paths.items():
        data = path.read_bytes()
        if hashlib.sha256(data).hexdigest() != PRODUCTION[name]:
            raise ValueError("PinnedDirectorySourceChanged")
        source[name] = data.decode()
    parent = """                    File::open(parent)
                        .map_err(unavailable)?
                        .sync_all()
                        .map_err(unavailable)?;"""
    source["broker_worker/persistence/sqlite/path.rs"] = previous.replace_once(
        source["broker_worker/persistence/sqlite/path.rs"], parent,
        """                    crate::directory_fault::sync("parent-directory", &File::open(parent).map_err(unavailable)?)
                        .map_err(unavailable)?;""")
    source["broker_worker/persistence/sqlite/path.rs"] = previous.replace_once(
        source["broker_worker/persistence/sqlite/path.rs"], "self.directory.sync_all().map_err(unavailable)",
        'crate::directory_fault::sync("store-directory", &self.directory).map_err(unavailable)')
    maintenance = """    File::open(&destination.directory)
        .map_err(|_| BrokerError::Unavailable)?
        .sync_all()
        .map_err(|_| BrokerError::Unavailable)?;"""
    source["broker_worker/persistence/sqlite/maintenance.rs"] = previous.replace_once(
        source["broker_worker/persistence/sqlite/maintenance.rs"], maintenance,
        """    crate::directory_fault::sync("maintenance-directory", &File::open(&destination.directory)
        .map_err(|_| BrokerError::Unavailable)?)
        .map_err(|_| BrokerError::Unavailable)?;""")
    source["main.rs"] = source.pop("worker.rs") + "\nmod directory_fault;\n"
    source["registered-profile.txt"] = profile
    return source


def prepare(repo: Path, output: Path, profile: str) -> dict[str, Any]:
    changed = transforms(repo, profile)
    hook = previous.checked_source(repo / "tools/storage_directory_fault_hook.rs")
    readme = previous.checked_source(repo / "crates/cigar-context/README.md")
    base = direct.prepare(repo, output)
    for name, text in changed.items():
        (output / "build/src" / name).write_text(text)
    (output / "build/src/directory_fault.rs").write_bytes(hook.read_bytes())
    plan = {"schema": "cigar.directory-fault-profile.v1", "profile": profile,
            "inputs": base["inputs"], "core_readme_include": binding(readme),
            "hook": binding(hook), "tool": binding(Path(__file__)), "unpublished": True,
            "execution_allowed": False, "release_qualified": False,
            "generated": {str(p.relative_to(output)): binding(p)["sha256"] for p in sorted((output / "build").rglob("*")) if p.is_file()},
            "matrix": {"actors": 28, "target_operations": 56, "profiles": list(PROFILES)}}
    atomic_json(output / "directory-plan.json", plan)
    return plan

# Both public SDK protocols are observed without changing any forwarded argv.
BRIDGE = previous.BRIDGE.replace('assert sys.argv[1:]==["--broker"]',
    'assert sys.argv[1:] in (["--broker"],["--broker-maintenance"])').replace(
    'subprocess.Popen([str(worker),"--broker"]', 'subprocess.Popen([str(worker),*sys.argv[1:]]')
_BRIDGE_START = BRIDGE.index('events={')
_BRIDGE_END = BRIDGE.index('failure=[]', _BRIDGE_START)
BRIDGE = (BRIDGE[:_BRIDGE_START] + 'try:\n' +
          ''.join('    ' + line + '\n' for line in BRIDGE[_BRIDGE_START:_BRIDGE_END].splitlines()) +
          '    observed=subprocess.run(["/bin/ps","-p",str(child.pid),"-o","command="],capture_output=True,check=True)\n' +
          '    events.update(child_arguments=[str(worker),*sys.argv[1:]],child_command=observed.stdout.decode().strip(),worker_sha256=config["worker_sha256"])\n' +
          '    assert events["child_command"]==" ".join(events["child_arguments"])\n' +
          '    (directory/"family-start.json").write_text(json.dumps(events))\n' +
          'except BaseException:\n    if child.poll() is None: child.kill()\n    child.wait(timeout=5)\n    raise\n' +
          BRIDGE[_BRIDGE_END:])


def operation_kinds(profile: str) -> tuple[str, ...]:
    if type(profile) is not str or profile not in PROFILES:
        raise ValueError("RegisteredDirectoryProfileRequired")
    if profile == "control":
        return ("new-init", "resume", "backup", "restore")
    if profile.endswith("parent-directory"):
        return ("new-init",)
    if profile.endswith("store-directory"):
        return ("new-init", "resume")
    return ("backup", "restore")


def validate_operation_ledger(profile: str, kind: str, values: Any) -> None:
    """Validate one child-wide callback ledger, including preceding sync stages."""
    if kind not in operation_kinds(profile):
        raise ValueError("RegisteredDirectoryOperationRequired")
    if type(values) is not list or not values or len(values) > 32:
        raise ValueError("BoundedDirectoryLedgerRequired")
    expected_stages = {
        "new-init": ("parent-directory", "store-directory"),
        "resume": ("store-directory",),
        "backup": ("parent-directory", "store-directory", "maintenance-directory"),
        "restore": ("parent-directory", "store-directory", "maintenance-directory"),
    }[kind]
    if profile == "control":
        observed_stages = expected_stages
    else:
        target = profile.split("-", 1)[1]
        observed_stages = expected_stages[:expected_stages.index(target) + 1]
    if len(values) != len(observed_stages):
        raise ValueError("DirectoryPhaseCoverage")
    for index, (value, stage) in enumerate(zip(values, observed_stages, strict=True), 1):
        validate_directory_witness(profile, stage, value)
        if value["call_index"] != index:
            raise ValueError("DirectoryGlobalCallbackOrder")
    errors = sum(value["modeled_error"] for value in values)
    if errors != (0 if profile == "control" else 1):
        raise ValueError("DirectoryModeledFailureCount")


def validate_health(config: dict[str, Any], value: Any, old_epoch: str, empty: bool = False) -> None:
    if type(value) is not dict:
        raise ValueError("RecoveredAuthorityRequired")
    for key, version in (("docs_revision", "0" if empty else "5"), ("notes_revision", "0" if empty else "2")):
        revision = value.get(key)
        if (type(revision) is not dict or revision.get("version") != version
                or type(revision.get("epoch")) is not str or len(revision["epoch"]) != 64
                or any(c not in "0123456789abcdef" for c in revision["epoch"])):
            raise ValueError("RecoveredSourceRevisionRequired")
    if value["docs_revision"]["epoch"] != value["notes_revision"]["epoch"] or value["docs_revision"]["epoch"] == old_epoch:
        raise ValueError("FreshCommonRecoveryEpochRequired")
    if empty:
        if value.get("projection") != "empty" or value.get("blocks") != [] or value.get("following_authorized_call") is not True:
            raise ValueError("EmptyRecoveryRequired")
        return
    if value.get("following_authorized_call") is not True:
        raise ValueError("FollowingAuthorizedCallRequired")
    for key, code in (("old_cas", "Conflict"), ("old_ticket", "AccessDenied"),
                      ("scoped_dependency", "RequiredUnavailable"), ("withdrawn_id", "AccessDenied")):
        refusal = value.get("refusals", {}).get(key)
        if type(refusal) is not dict or refusal.get("code") != code or refusal.get("dispatched") is not True:
            raise ValueError("FreshAuthorityRefusalRequired")
    secret = value.get("refusals", {}).get("old_secret")
    if type(secret) is not dict or secret.get("code") != "Transport" or secret.get("dispatched") is not False:
        raise ValueError("RetiredSecretRefusalRequired")
    for field, documents in (("blocks", config["current_documents"] + config["notes_documents"]),
                             ("notes_blocks", [d for d in config["notes_documents"] if d["id"] == "ref"])):
        blocks = value.get(field)
        if type(blocks) is not list or len(blocks) != len(documents):
            raise ValueError("ExactRenderedEvidenceRequired")
        expected = {d["id"]: d for d in documents}
        seen: set[str] = set()
        for block in blocks:
            if type(block) is not dict or type(block.get("citations")) is not list or len(block["citations"]) != 1:
                raise ValueError("ExactRenderedEvidenceRequired")
            citation = block["citations"][0]
            if type(citation) is not dict or citation.get("node_id") not in expected or citation["node_id"] in seen:
                raise ValueError("ExactRenderedEvidenceRequired")
            document = expected[citation["node_id"]]
            seen.add(citation["node_id"])
            if (block.get("text") != document["text"] or citation.get("source") != document["source"]
                    or type(citation.get("start_line")) is not int or citation["start_line"] != document["start_line"]
                    or type(citation.get("end_line")) is not int
                    or citation["end_line"] != document["start_line"] + len(document["text"].splitlines()) - 1):
                raise ValueError("ExactRenderedEvidenceRequired")


def stock_terminal(case: Path, label: str, worker: dict[str, Any], actor_pid: int) -> None:
    value = json.loads((case / (label + "-terminal.json")).read_text())
    if value.get("gone") is not True or len(value.get("family", [])) != 1:
        raise ValueError("StockWorkerTerminalRequired")
    member = value["family"][0]
    if (type(member.get("pid")) is not int or member["pid"] <= 1 or type(member.get("birth")) is not str
            or type(member.get("parent")) is not int or member["parent"] != actor_pid
            or member.get("arguments") != [worker["path"], "--broker"]
            or member.get("command") != worker["path"] + " --broker"
            or member.get("worker_sha256") != worker["sha256"]
            or member.get("options_forwarded_unmodified") is not True):
        raise ValueError("ActualDefaultWorkerRequired")
    stamp = value.get("before_snapshot_monotonic_ns")
    if (type(stamp) is not int and not (type(stamp) is str and stamp.isdecimal())) or int(stamp) <= 0:
        raise ValueError("BeforeSnapshotTerminalRequired")
    if not (type(member.get("exit_code")) is int and member["exit_code"] in (0, -9)
            or member.get("exit_code") is None and member.get("exit_signal") == "SIGKILL"):
        raise ValueError("ActualDefaultWorkerExitRequired")


def maintenance_reply(path: Path) -> dict[str, Any]:
    # The pinned maintenance worker writes one JSON object without a newline.
    raw = path.read_bytes()
    if not raw or len(raw) > 65536:
        raise ValueError("BoundedMaintenanceReplyRequired")
    def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        value: dict[str, Any] = {}
        for key, item in pairs:
            if key in value:
                raise ValueError("DuplicateMaintenanceReplyField")
            value[key] = item
        return value
    value = json.loads(raw, object_pairs_hook=unique)
    if type(value) is not dict:
        raise ValueError("MaintenanceReplyObjectRequired")
    return value


def validate_cli(case: Path, config: dict[str, Any], value: Any, label: str, operation: str,
                 source: Path, destination: Path | None = None, proxy: str | None = None, failed: bool = False) -> None:
    if type(value) is not dict or type(value.get("exit_code")) is not int or value["exit_code"] != (1 if failed else 0):
        raise ValueError("ActualCLIExitRequired")
    if config["runtime"] == "python":
        argv = [config["python_runtime"], "-I", "-B", "-m", "cigar_sdk.store_cli"]
    else:
        package = Path(config["package_root"])
        manifest = json.loads((package / "package.json").read_text())
        entry = previous.checked_source(package / manifest["bin"]["cigar-store"]).resolve(strict=True)
        if not entry.is_relative_to(package) or value.get("entry_sha256") != binding(entry)["sha256"]:
            raise ValueError("InstalledCLIEntryRequired")
        argv = [config["node_runtime"], str(entry)]
    argv += [operation, "--domain", config["domain"], "--source", str(source), "--mode", config["mode"],
             "--timeout", "10", "--max-journal-records", "3"]
    if destination is not None:
        argv += ["--destination", str(destination)]
    if proxy is not None:
        argv += ["--worker", proxy]
    reply = maintenance_reply(case / (label + ".stdout.log"))
    if value.get("argv") != argv or value.get("reply") != reply or len((case / (label + ".stderr.log")).read_bytes()) > 65536:
        raise ValueError("ActualInstalledCLITranscriptRequired")
    if (reply.get("schema") != "cigar.store-cli.v1" or reply.get("operation") != operation
            or reply.get("worker_stopped") is not True or reply.get("activated") is not False):
        raise ValueError("ActualUnactivatedCLIReplyRequired")
    if failed:
        if (reply.get("status") != "error" or reply.get("error_code") != "Unavailable"
                or reply.get("source_modified") is not False or reply.get("output_state") != "unverified_possible"
                or reply.get("retry") != "reconcile_output"):
            raise ValueError("MaintenanceOutputUncertaintyRequired")
    elif reply.get("status") != "verified" or reply.get("result", {}).get("verified") is not True:
        raise ValueError("ActualVerifiedCLIReplyRequired")


def verify_actor(case: Path, actor: dict[str, Any], profile: str) -> dict[str, Any]:
    config = json.loads((case / "config.json").read_text())
    if (config.get("profile") != profile or actor.get("schema") != "cigar.directory-fault-actor-result.v1"
            or actor.get("profile") != profile or actor.get("mode") != config["mode"]
            or actor.get("runtime") != config["runtime"] or actor.get("package_root") != config["package_root"]
            or actor.get("cleanup_complete") is not True or actor.get("baseline_unchanged") is not True
            or actor.get("release_qualified") is not False or actor.get("physical_power_loss") is not False
            or type(actor.get("actor_pid")) is not int or actor["actor_pid"] <= 1
            or type(actor.get("automatic_retries")) is not int or actor["automatic_retries"] != 0):
        raise ValueError("ExactRegisteredActorRequired")
    operations = actor.get("operations")
    if (type(operations) is not list or any(type(v) is not dict for v in operations)
            or [v.get("kind") for v in operations] != list(operation_kinds(profile))):
        raise ValueError("RegisteredOperationsRequired")
    old = actor.get("old_revision")
    if type(old) is not dict or old.get("version") != "5" or type(old.get("epoch")) is not str:
        raise ValueError("OldBaselineRevisionRequired")
    old_notes = actor.get("old_notes_revision")
    if type(old_notes) is not dict or old_notes.get("version") != "2" or old_notes.get("epoch") != old["epoch"]:
        raise ValueError("OldCommonBaselineRevisionRequired")
    stock_terminal(case, "baseline", config["recovery_worker"], actor["actor_pid"])
    observed = []
    for record, registration in zip(operations, config["registered_operations"], strict=True):
        kind, label = registration["kind"], registration["label"]
        if record.get("label") != label or type(record.get("attempts")) is not int or record["attempts"] != 1:
            raise ValueError("OneRegisteredTargetAttemptRequired")
        directory = case / "observers" / label
        attempted = previous.frames(directory / "stdin-attempted.log")
        forwarded = previous.frames(directory / "stdin-forwarded.log")
        startup = kind in ("new-init", "resume")
        replies = previous.frames(directory / "stdout.log") if startup else [maintenance_reply(directory / "stdout.log")]
        if attempted != forwarded or not forwarded:
            raise ValueError("ActualForwardedTargetRequired")
        ledger = [json.loads(line.removeprefix("DIRECTORY_SYNC_EVENT ")) for line in
                  (directory / "stderr.log").read_text().splitlines() if line.startswith("DIRECTORY_SYNC_EVENT ")]
        validate_operation_ledger(profile, kind, ledger)
        fault = profile != "control"
        if startup:
            if (any(set(v) != {"id", "command"} or type(v.get("id")) is not int
                    or not 1 <= v["id"] <= 2**32 - 1 for v in forwarded)
                    or any(v.get("protocol") != "cigar.context-broker.v1" or type(v.get("id")) is not int
                           or not 1 <= v["id"] <= 2**32 - 1 for v in replies)):
                raise ValueError("ExactBrokerWireProtocolRequired")
            selected = [v for v in forwarded if v.get("command", {}).get("op") in ("init", "init_rows")]
            if len(selected) != 1:
                raise ValueError("OneActuallyForwardedInitRequired")
            target = selected[0]
            command = target["command"]
            if (command.get("op") != ("init_rows" if config["mode"] == "sqlite-rows.v1" else "init")
                    or command.get("domain") != config["domain"]
                    or command.get("storage") != {"directory": str(case / label), "create_directory": kind == "new-init", "max_journal_records": 3}):
                raise ValueError("ExactStartupIntentRequired")
            correlated = [v for v in replies if v.get("id") == target.get("id")]
            if len(correlated) != 1:
                raise ValueError("OneActualStartupReplyRequired")
            reply = correlated[0].get("outcome", {})
            outcome = record.get("outcome")
            if fault:
                if (len(forwarded) != 1 or len(replies) != 1 or type(outcome) is not dict
                        or outcome != {"status": "refused", "code": "Unavailable", "dispatched": False}
                        or reply.get("status") != "error" or reply.get("error") != "Unavailable"
                        or reply.get("dispatched") is not False):
                    raise ValueError("StartupRefusalWithoutHelloRequired")
            elif (reply.get("status") != "ok" or type(outcome) is not dict or outcome.get("status") != "ready"
                  or reply.get("result", {}).get("port") != outcome.get("port")):
                raise ValueError("ActualHelloRequired")
            if not fault:
                validate_health(config, record.get("healthy"), old["epoch"])
            recovery = record.get("target_recovery")
            validate_health(config, recovery, old["epoch"], empty=fault and kind == "new-init")
            stock_terminal(case, label + "-target-recovery", config["recovery_worker"], actor["actor_pid"])
        else:
            if len(forwarded) != 1 or len(replies) != 1:
                raise ValueError("OneActualMaintenanceTargetRequired")
            request = forwarded[0]
            if (request.get("operation") != kind or request.get("domain") != config["domain"]
                    or request.get("destination") != {"directory": str(case / label), "create_directory": True, "max_journal_records": 3}
                    or request.get("source") != {"directory": str(case / ("baseline" if kind == "backup" else "baseline-backup")), "create_directory": False, "max_journal_records": 3}
                    or request.get("mode") != config["mode"]):
                raise ValueError("ExactMaintenanceIntentRequired")
            cli = record.get("cli", {})
            validate_cli(case, config, cli, label, kind, case / ("baseline" if kind == "backup" else "baseline-backup"),
                         case / label, registration["proxy"], fault)
            if cli.get("reply", {}).get("activated") is not False or cli.get("reply", {}).get("worker_stopped") is not True:
                raise ValueError("MaintenanceTerminalUnactivatedRequired")
            if fault:
                if (cli.get("exit_code") != 1 or cli.get("reply", {}).get("error_code") != "Unavailable"
                        or cli["reply"].get("output_state") != "unverified_possible"
                        or cli["reply"].get("retry") != "reconcile_output"
                        or cli["reply"].get("source_modified") is not False
                        or replies[0].get("ok") is not False or replies[0].get("error") != "Unavailable"):
                    raise ValueError("MaintenanceOutputUncertaintyRequired")
            elif cli.get("exit_code") != 0 or cli.get("reply", {}).get("status") != "verified":
                raise ValueError("MaintenanceVerifiedControlRequired")
            if record.get("output_verification", {}).get("reply", {}).get("status") != "verified":
                raise ValueError("ReadOnlyOutputVerificationRequired")
            validate_cli(case, config, record.get("output_verification"), label + "-output-verify", "verify", case / label)
        start = json.loads((directory / "family-start.json").read_text())
        end = json.loads((case / (label + "-terminal.json")).read_text())
        expected = [{"pid": start[k + "_pid"], "birth": start[k + "_birth"][1]} for k in ("proxy", "child")]
        if (end.get("family") != expected or end.get("gone") is not True
                or start.get("observer_owned_session") is not True
                or start.get("child_arguments") != [config["profile_worker"]["path"], "--broker" if startup else "--broker-maintenance"]
                or start.get("child_command") != " ".join(start["child_arguments"])
                or start.get("worker_sha256") != config["profile_worker"]["sha256"]
                or type(end.get("before_snapshot_monotonic_ns")) not in (str, int)
                or int(end["before_snapshot_monotonic_ns"]) <= start["start_monotonic_ns"]
                or not previous.family_gone(directory)):
            raise ValueError("OriginalFamilyTerminalBeforeSealRequired")
        validate_health(config, record.get("activation"), old["epoch"])
        stock_terminal(case, label + "-activation", config["recovery_worker"], actor["actor_pid"])
        observed.append({"kind": kind, "forwarded_target_frames": 1, "callbacks": ledger,
                         "startup_refused_before_hello": fault and startup})
    maintenance = actor.get("maintenance")
    if type(maintenance) is not list or len(maintenance) != 3 + 2 * len(operations):
        raise ValueError("BaselineAndNewDestinationRestoresRequired")
    validate_cli(case, config, maintenance[0], "baseline-verify", "verify", case / "baseline")
    validate_cli(case, config, maintenance[1], "baseline-backup", "backup", case / "baseline", case / "baseline-backup")
    validate_cli(case, config, maintenance[2], "baseline-backup-verify", "verify", case / "baseline-backup")
    for index, record in enumerate(operations):
        label = record["label"]
        validate_cli(case, config, maintenance[3 + 2 * index], label + "-restore", "restore", case / "baseline-backup", case / (label + "-operator-restored"))
        validate_cli(case, config, maintenance[4 + 2 * index], label + "-restored-verify", "verify", case / (label + "-operator-restored"))
    return {"target_operations": len(observed), "operations": observed, "release_qualified": False}


def execute(repo: Path, output: Path, python_consumer: Path, node_consumer: Path) -> None:
    repo = repo.resolve(strict=True)
    if output.exists() or output.resolve().is_relative_to(repo):
        raise ValueError("NewOutsideCheckoutOutputRequired")
    output.mkdir(parents=True, mode=0o700)
    receipt: dict[str, Any] = {"schema": "cigar.directory-fault-execution.v1", "commands": [], "passed": False,
                               "release_qualified": False, "cases": [], "profiles": {}}
    commands = previous.Commands(output, receipt)
    (output / "temporary").mkdir()
    (output / "profiles").mkdir()
    (output / "cases").mkdir()
    python = python_consumer / "bin/python"
    node = Path("/usr/local/bin/node")
    actors = {"python": previous.checked_source(repo / "tools/storage_directory_fault_actor.py"),
              "node": previous.checked_source(repo / "tools/storage_directory_fault_actor.mjs")}
    inputs = {str(p): binding(previous.checked_source(p))["sha256"] for p in (Path(__file__), *actors.values(), repo / "tools/storage_directory_fault_hook.rs",
              repo / "tools/storage_io_fault_after.py", repo / "tools/storage_io_fault_after_actor.py", repo / "tools/fixtures/storage-after-graph-v1.json", repo / "tools/storage_io_fault_support.rs", repo / "tools/storage_io_faults.py", repo / "tools/development_sdk_archives.py",
              repo / "tools/tests/test_storage_directory_faults.py", repo / "tools/tests/test_storage_directory_faults_adversarial.py",
              repo / "docs/release/context-sdk-0.15.0-storage-directory-faults.md")}
    try:
        commands.run("python-origin", [str(python), "-I", "-B", "-c", "import cigar_sdk; from pathlib import Path; print(Path(cigar_sdk.__file__).resolve().parent)"], output)
        python_package = Path((output / "python-origin.log").read_text().strip())
        node_package = node_consumer / "node_modules/@hol-org/cigar"
        if not python_package.is_relative_to(python_consumer.resolve()) or not node_package.resolve().is_relative_to(node_consumer.resolve()):
            raise ValueError("ConsumerPackageOrigin")
        packages = {"python": python_package, "node": node_package}
        inventories = {name: previous.sdk_inventory(path) for name, path in packages.items()}
        prior_receipt = previous.checked_source(python_consumer.parent / "result.json")
        prior = json.loads(prior_receipt.read_text())
        if node_consumer.parent != python_consumer.parent or prior.get("passed") is not True or prior.get("declared_source_commit") != "b6c57e082e8d42c5c7cbb8e861d599262e3d8352":
            raise ValueError("QualifiedDevelopmentConsumerRequired")
        original = {name: {str(Path(value["path"]).relative_to(packages[name])): value["sha256"]
                           for value in prior["installed_inventory"][name]} for name in packages}
        if inventories != original or sum(map(len, inventories.values())) != 475:
            raise ValueError("OriginalInstalledInventoryMismatch")
        receipt["prior_installed_receipt"] = binding(prior_receipt)
        receipt["installed_before"] = inventories
        receipt["tools"] = {name: binding(previous.checked_source(path.resolve(strict=True))) for name, path in
                            {"python": python, "node": node, "cargo": direct.RUST_BIN / "cargo",
                             "rustc": direct.RUST_BIN / "rustc", "rustdoc": direct.RUST_BIN / "rustdoc"}.items()}
        frozen_actor = output / "storage_directory_fault_actor.py"
        with frozen_actor.open("xb") as stream:
            stream.write(actors["python"].read_bytes())
        receipt["python_actor"] = binding(frozen_actor)
        node_actor = node_consumer / ("storage-directory-" + output.name + ".mjs")
        with node_actor.open("xb") as stream:
            stream.write(actors["node"].read_bytes())
        receipt["node_actor"] = binding(node_actor)
        rust_env = ["/usr/bin/env", "CARGO_HOME=/private/tmp/cigar-015-cargo", f"RUSTC={direct.RUST_BIN / 'rustc'}",
                    f"RUSTDOC={direct.RUST_BIN / 'rustdoc'}", f"CARGO_TARGET_DIR={output / 'target'}", f"TMPDIR={output / 'temporary'}"]
        for profile in PROFILES:
            directory = output / "profiles" / profile
            plan = prepare(repo, directory, profile)
            if any(binding(directory / path)["sha256"] != digest for path, digest in plan["generated"].items()):
                raise ValueError("ProtocolGeneratedChanged")
            base = json.loads((directory / "plan.json").read_text())
            host = next(line.removeprefix("host: ") for line in base["rustc_version"].splitlines() if line.startswith("host: "))
            commands.run(profile + "-resolve", [*rust_env, str(direct.RUST_BIN / "cargo"), "metadata", "--offline",
                         "--format-version=1", "--filter-platform", host], directory / "build", timeout=60)
            direct.resolved_lock_matches(repo / "Cargo.lock", directory / "build/Cargo.lock")
            metadata_lines = [line for line in (output / (profile + "-resolve.log")).read_text().splitlines()
                              if line.startswith('{"packages":')]
            if len(metadata_lines) != 1:
                raise ValueError("OneCargoMetadataRecordRequired")
            metadata = json.loads(metadata_lines[0])
            sqlite_packages = [value for value in metadata["packages"] if value["name"] == "libsqlite3-sys" and value["version"] == "0.37.0"]
            if len(sqlite_packages) != 1:
                raise ValueError("OnePinnedSQLitePackageRequired")
            bundled = previous.checked_source(Path(sqlite_packages[0]["manifest_path"])).parent / "sqlite3"
            sqlite_sources = {str(path): binding(previous.checked_source(path))["sha256"] for path in sorted(bundled.rglob("*")) if path.is_file()}
            if not sqlite_sources or str(bundled / "sqlite3.c") not in sqlite_sources:
                raise ValueError("BundledSQLiteSourceRequired")
            commands.run(profile + "-build", [*rust_env, str(direct.RUST_BIN / "cargo"), "build", "--offline", "--locked", "--jobs=1"],
                         directory / "build", timeout=900)
            built = output / "target/debug/cigar-explicit-storage-io-fault-tests"
            retained = directory / "protocol-worker"
            shutil.copyfile(built, retained)
            retained.chmod(0o700)
            receipt["profiles"][profile] = {"worker": binding(retained), "plan": binding(directory / "directory-plan.json"),
                                            "lock": binding(directory / "build/Cargo.lock"),
                                            "sqlite_sources": sqlite_sources,
                                            "generated_after_lock_resolution": {
                                                str(path): binding(path)["sha256"] for path in sorted((directory / "build").rglob("*")) if path.is_file()},
                                            "production_inputs": plan["inputs"], "readme": plan["core_readme_include"]}
        fixture_path = previous.checked_source(repo / "tools/fixtures/storage-after-graph-v1.json")
        if binding(fixture_path)["sha256"] != "df2c8a21292bd086d4b71c286081a20cd0b16db695dbbdcc404a139b8ad7f6e0":
            raise ValueError("RegisteredGraphFixtureChanged")
        fixture = json.loads(fixture_path.read_text())
        if fixture["schema"] != "cigar.storage-after-graph-fixture.v1" or fixture["nonce"] != "77" * 32:
            raise ValueError("RegisteredGraphFixtureRequired")
        utilities = output / "frozen-after-utilities.py"
        utilities.write_bytes((repo / "tools/storage_io_fault_after_actor.py").read_bytes())
        receipt["utilities"] = binding(utilities)
        registered: list[dict[str, Any]] = []
        for profile in PROFILES:
            for runtime in ("python", "node"):
                package = packages[runtime]
                workers = list((package / ("_native" if runtime == "python" else "native")).glob("*/cigar-context-worker"))
                if len(workers) != 1:
                    raise ValueError("OneBundledRecoveryWorkerRequired")
                for codec in ("checkpoint", "rows"):
                    name = profile + "-" + runtime + "-" + codec
                    case = output / "cases" / name
                    case.mkdir(mode=0o700)
                    (case / "observers").mkdir(mode=0o700)
                    operations = []
                    for kind in operation_kinds(profile):
                        observed = case / "observers" / kind
                        observed.mkdir(mode=0o700)
                        bridge_config = {"directory": str(observed), "worker": receipt["profiles"][profile]["worker"]["path"],
                                         "worker_sha256": receipt["profiles"][profile]["worker"]["sha256"]}
                        bridge = case / (kind + "-worker")
                        bridge.write_text("#!" + str(python) + "\n" + BRIDGE.replace("@@CONFIG@@", repr(json.dumps(bridge_config))))
                        bridge.chmod(0o700)
                        operations.append({"kind": kind, "label": kind, "proxy": str(bridge)})
                    config = {**fixture, "schema": "cigar.directory-fault-actor.v1", "runtime": runtime, "profile": profile,
                              "mode": "sqlite-rows.v1" if codec == "rows" else "sqlite-checkpoint.v1",
                              "output": str(case), "package_root": str(package.resolve()),
                              "utilities": str(utilities), "utilities_sha256": receipt["utilities"]["sha256"],
                              "python_runtime": str(python), "node_runtime": str(node),
                              "registered_operations": operations, "recovery_worker": binding(workers[0]),
                              "profile_worker": receipt["profiles"][profile]["worker"],
                              "recovery_worker_sha256": binding(workers[0])["sha256"]}
                    atomic_json(case / "config.json", config)
                    registered.append({"name": name, "runtime": runtime, "profile": profile, "case": str(case),
                                       "config": binding(case / "config.json"),
                                       "bridges": [binding(Path(op["proxy"])) for op in operations],
                                       "recovery_worker": binding(workers[0])})
        if len(registered) != 28 or sum(len(item["bridges"]) for item in registered) != 56:
            raise ValueError("Exact28Actors56OperationsRequired")
        execution_plan = {"schema": "cigar.directory-fault-execution-plan.v1", "inputs": inputs, "profiles": receipt["profiles"],
                          "actors": {name: binding(path) for name, path in actors.items()}, "node_actor": binding(node_actor),
                          "installed_before": inventories, "registered_cases": registered, "actors_count": 28, "target_operations": 56, "execution_allowed": True, "release_qualified": False}
        atomic_json(output / "execution-plan.json", execution_plan)
        receipt["execution_plan"] = binding(output / "execution-plan.json")
        for item in registered:
            case = Path(item["case"])
            argv = [str(python), "-I", "-B", str(frozen_actor)] if item["runtime"] == "python" else [str(node), str(node_actor)]
            commands.run(item["name"], [*argv, "--config", str(case / "config.json")], output, timeout=180)
            actor = json.loads((output / (item["name"] + ".log")).read_text())
            if actor.get("actor_pid") != receipt["commands"][-1]["pid"]:
                raise ValueError("ObservedActorPidMismatch")
            observation = verify_actor(case, actor, item["profile"])
            receipt["cases"].append({"name": item["name"], "actor": actor, "observation": observation})
        receipt["passed"] = True
    except BaseException as error:
        receipt["error"] = type(error).__name__ + ":" + str(error)
        raise
    finally:
        # A failed audit must not hide the primary command failure or prevent the
        # terminal receipt. Never signal a numeric process group after its owner
        # has disappeared: that identifier may have been reused.
        finalization_errors: list[str] = []
        audits: dict[str, Callable[[], bool]] = {
            "inputs_stable": lambda: all(binding(Path(path))["sha256"] == digest for path, digest in inputs.items()),
            "installed_stable": lambda: "installed_before" in receipt and all(
                previous.sdk_inventory(path) == receipt["installed_before"][name] for name, path in packages.items()),
            "profile_binaries_stable": lambda: all(
                binding(Path(value["worker"]["path"])) == value["worker"] for value in receipt["profiles"].values()),
            "profile_plans_and_locks_stable": lambda: all(
                all(binding(Path(value[key]["path"])) == value[key] for key in ("plan", "lock"))
                for value in receipt["profiles"].values()),
            "prior_installed_receipt_stable": lambda: "prior_installed_receipt" in receipt and
                binding(Path(receipt["prior_installed_receipt"]["path"])) == receipt["prior_installed_receipt"],
            "generated_and_source_stable": lambda: all(
                all(binding(Path(path))["sha256"] == digest for path, digest in value["generated_after_lock_resolution"].items())
                and all(binding(repo / path)["sha256"] == digest for path, digest in value["production_inputs"].items())
                and binding(Path(value["readme"]["path"])) == value["readme"]
                for value in receipt["profiles"].values()),
            "utilities_stable": lambda: "utilities" in receipt and binding(Path(receipt["utilities"]["path"])) == receipt["utilities"],
            "frozen_actors_stable": lambda: all(binding(Path(receipt[key]["path"])) == receipt[key]
                                                for key in ("python_actor", "node_actor")),
            "tools_stable": lambda: "tools" in receipt and all(binding(Path(value["path"])) == value for value in receipt["tools"].values()),
            "sqlite_sources_stable": lambda: all(all(binding(Path(path))["sha256"] == digest for path, digest in value["sqlite_sources"].items())
                                                 for value in receipt["profiles"].values()),
            "execution_plan_stable": lambda: "execution_plan" in receipt and binding(Path(receipt["execution_plan"]["path"])) == receipt["execution_plan"],
            "case_inputs_stable": lambda: all(all(binding(Path(item[key]["path"])) == item[key] for key in ("config", "recovery_worker")) and all(binding(Path(value["path"])) == value for value in item["bridges"])
                                              for item in registered),
        }
        for key, audit in audits.items():
            try:
                receipt[key] = audit()
            except BaseException as error:
                receipt[key] = False
                finalization_errors.append(key + ":" + type(error).__name__ + ":" + str(error))
        receipt["family_checks"] = []
        for family in (output / "cases").glob("*/observers/*/family-start.json"):
            try:
                gone = previous.family_gone(family.parent)
                receipt["family_checks"].append({"path": str(family), "gone": gone})
                if not gone:
                    receipt["passed"] = False
                    finalization_errors.append("FamilyStillLive:" + str(family))
            except BaseException as error:
                receipt["passed"] = False
                finalization_errors.append("FamilyObservation:" + type(error).__name__ + ":" + str(error))
        receipt["finalization_errors"] = finalization_errors
        if finalization_errors:
            receipt["passed"] = False
        if not all(receipt.get(key, False) for key in audits):
            receipt["passed"] = False
        commands.save()
        atomic_json(output / "result.json", receipt)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--python-consumer", type=Path, required=True)
    parser.add_argument("--node-consumer", type=Path, required=True)
    args = parser.parse_args()
    execute(args.repo, args.output, args.python_consumer, args.node_consumer)


if __name__ == "__main__":
    main()
