"""Register immutable copied-source transforms for unpublished protocol fault controls."""
from __future__ import annotations

import argparse
from collections.abc import Callable
import hashlib
import json
import os
from pathlib import Path
import shutil
import selectors
import signal
import subprocess
import time
from typing import Any

from development_sdk_archives import Commands as ArchiveCommands, atomic_json, binding
import storage_io_faults as direct

PROFILES = ("control", "partial-journal-write", "partial-database-write", "post-journal-sync", "post-database-sync")
NONCE = "77" * 32


class Commands(ArchiveCommands):
    """Protocol-local bounded runner; never signals a reaped session owner."""

    def run(self, name: str, argv: list[str], cwd: Path, *, timeout: float = 180, log_limit: int = 8 * 1024 * 1024) -> None:
        step: dict[str, Any] = {"name": name, "argv": argv, "cwd": str(cwd), "status": "starting"}
        self.receipt["commands"].append(step)
        self.save()
        process = None
        log = self.output / f"{name}.log"
        try:
            with log.open("xb") as stream:
                process = subprocess.Popen(argv, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                           start_new_session=True, env={"PATH": os.defpath})
                step.update(status="running", pid=process.pid)
                self.save()
                assert process.stdout
                deadline = time.monotonic() + timeout
                retained = 0
                with selectors.DefaultSelector() as observer:
                    observer.register(process.stdout, selectors.EVENT_READ)
                    while observer.get_map():
                        if time.monotonic() >= deadline:
                            raise RuntimeError("CommandTimeout")
                        for key, _ in observer.select(0.05):
                            data = os.read(key.fd, 65536)
                            if not data:
                                observer.unregister(key.fileobj)
                                continue
                            allowed = min(len(data), log_limit - retained)
                            stream.write(data[:allowed])
                            retained += allowed
                            if allowed != len(data):
                                raise RuntimeError("LogLimit")
                code = process.wait(timeout=max(0.01, deadline - time.monotonic()))
                step.update(status="completed", exit_code=code)
                if code:
                    raise RuntimeError("CommandFailed")
        except BaseException as error:
            step.update(status="failed", error=type(error).__name__)
            raise
        finally:
            try:
                if process is not None:
                    # This unreaped Popen child reserves its PID. poll() returning
                    # None is required before any signal to its private session.
                    if process.poll() is None:
                        os.killpg(process.pid, signal.SIGKILL)
                    step["exit_code"] = process.wait(timeout=5)
                    if process.stdout:
                        process.stdout.close()
                if log.exists():
                    step["log"] = binding(log)
            finally:
                self.save()
PRODUCTION = {
    "worker.rs": "8cf504b805c35ebcbb3b1f4e0ebc8d6f16e1d6e0120966efec9712a17d568c68",
    "broker_worker.rs": "e4112e42954db85cc3197da9414e05a3dd83e4fc110297a3ac244a6563081a55",
    "broker_worker/persistence.rs": "7b126ab0484511e516c40adb0e391369b314ab3c93a1abc167f50bc874110b56",
}


def checked_source(path: Path) -> Path:
    if path.is_symlink() or path.resolve(strict=True) != path.absolute():
        raise ValueError("SourceSymlink")
    if not path.is_file():
        raise ValueError("RegularSourceRequired")
    return path


def replace_once(text: str, before: str, after: str) -> str:
    if text.count(before) != 1:
        raise ValueError("UniqueLiteralAnchorRequired")
    return text.replace(before, after, 1)


def transforms(repo: Path, profile: str) -> dict[str, str]:
    if profile not in PROFILES:
        raise ValueError("UnregisteredProfile")
    repo = repo.resolve(strict=True)
    original = repo / "crates/cigar-context/src"
    paths = {name: checked_source(original / name) for name in PRODUCTION}
    source = {}
    for name, expected in PRODUCTION.items():
        data = paths[name].read_bytes()
        if hashlib.sha256(data).hexdigest() != expected:
            raise ValueError("ProductionSourceIdentity")
        source[name] = data.decode("utf-8")
    worker = replace_once(source["worker.rs"], "fn main() -> std::io::Result<()> {",
                          "fn main() -> std::io::Result<()> {\n    fault_vfs::install();")
    worker += "\nmod fault_vfs;\nmod protocol_fault;\n"
    persistence = replace_once(source["broker_worker/persistence.rs"],
        "        if let Some((identity, lifetime_ms)) = self.pending_receipt.take() {",
        "        crate::protocol_fault::before_commit(matches!(event.operation, Operation::PatchSource)\n"
        "            && event.expected.len() == 1 && event.resulting.len() == 1\n"
        "            && event.expected.get(\"docs\").is_some_and(|revision| revision.version == 4)\n"
        "            && event.resulting.get(\"docs\").is_some_and(|revision| revision.version == 5)\n"
        f"            && self.pending_receipt.as_ref().is_some_and(|(identity, _)| identity.nonce == \"{NONCE}\"));\n"
        "        if let Some((identity, lifetime_ms)) = self.pending_receipt.take() {")
    broker = replace_once(source["broker_worker.rs"],
        "                    // a dispatched storage failure cannot be reported as a safe-to-retry error.\n                    break;",
        "                    // a dispatched storage failure cannot be reported as a safe-to-retry error.\n"
        "                    crate::protocol_fault::commit_failed();\n                    break;")
    broker = replace_once(broker,
        "        if close {\n            shared.stop();\n        }\n        shared.emit(",
        "        if crate::protocol_fault::should_drop_reply() {\n            break;\n        }\n"
        "        crate::protocol_fault::emit_path();\n"
        "        if close {\n            shared.stop();\n        }\n        shared.emit(")
    return {"main.rs": worker, "broker_worker.rs": broker,
            "broker_worker/persistence.rs": persistence, "registered-profile.txt": profile}


def prepare(repo: Path, output: Path, profile: str) -> dict[str, Any]:
    # Validate all immutable production anchors before creating any output.
    repo = repo.resolve(strict=True)
    changed = transforms(repo, profile)
    hook = checked_source(repo / "tools/storage_io_fault_after_hook.rs")
    readme = checked_source(repo / "crates/cigar-context/README.md")
    actors = [repo / "tools" / name for name in ("storage_io_fault_after_actor.py", "storage_io_fault_after_actor.mjs")]
    actor_bindings = [binding(checked_source(path)) for path in actors if path.exists() or path.is_symlink()]
    base = direct.prepare(repo, output)
    support = checked_source(repo / "tools/storage_io_fault_after_support.rs")
    (output / "build/src/fault_vfs.rs").write_bytes(support.read_bytes())
    for name, text in changed.items():
        (output / "build/src" / name).write_text(text)
    (output / "build/src/protocol_fault.rs").write_bytes(hook.read_bytes())
    plan = {"schema": "cigar.unpublished-protocol-fault.v1", "base_direct_registration": binding(output / "plan.json"),
            "source_commit": base["source_commit"], "profile": profile,
            "mechanism": "control" if profile == "control" else "prefix-write-then-error" if profile.startswith("partial") else "successful-sync-then-error",
            "target": {"source": "docs", "prior_version": "4", "resulting_version": "5", "nonce": NONCE,
                       "operation": "checked-source-delta", "checked_delta_attempts": 1},
            "original_production_hashes": PRODUCTION, "inputs": base["inputs"],
            "protocol_tool": binding(Path(__file__)), "protocol_hook": binding(hook),
            "after_support": binding(support),
            "core_readme_include": binding(readme), "actors": actor_bindings,
            "generated": {str(p.relative_to(output)): binding(p)["sha256"] for p in sorted((output / "build").rglob("*")) if p.is_file()},
            "unpublished": True, "runtime_environment_trigger": False, "release_qualified": False,
            "execution_allowed": False,
            "full_matrix": {"runtimes": ["python", "node"], "codecs": ["checkpoint", "rows"], "profiles": list(PROFILES), "natural_conditions": 20, "corruption_controls": 4, "conditions": 24}}
    atomic_json(output / "protocol-plan.json", plan)
    return plan


BRIDGE = r'''import hashlib,json,os,pathlib,signal,subprocess,sys,threading,time
config=json.loads(@@CONFIG@@)
assert sys.argv[1:]==["--broker"]
created_session=os.getpgrp()!=os.getpid()
if created_session: os.setsid()
assert os.getpgrp()==os.getpid()
directory=pathlib.Path(config["directory"])
worker=pathlib.Path(config["worker"])
assert hashlib.sha256(worker.read_bytes()).hexdigest()==config["worker_sha256"]
child=subprocess.Popen([str(worker),"--broker"],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
def birth(pid):
    run=subprocess.run(["/bin/ps","-p",str(pid),"-o","lstart="],capture_output=True,check=True)
    value=run.stdout.strip();assert value
    return value.decode("ascii"),hashlib.sha256(value).hexdigest()
events={"proxy_pid":os.getpid(),"child_pid":child.pid,"group":os.getpgrp(),"observer_owned_session":True,"created_session":created_session,"start_monotonic_ns":time.monotonic_ns(),
        "proxy_birth":birth(os.getpid()),"child_birth":birth(child.pid)}
(directory/"family-start.json").write_text(json.dumps(events));(directory/"family-start.json").chmod(0o600)
failure=[]
def stream(name):
    descriptor=os.open(directory/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    return os.fdopen(descriptor,"wb",buffering=0)
def retain(output,data,total):
    total+=len(data)
    if total>8*1024*1024: raise ValueError("observer byte bound")
    output.write(data);return total
def input_loop():
    attempted=forwarded=0
    try:
        with stream("stdin-attempted.log") as a,stream("stdin-forwarded.log") as f:
            while True:
                data=os.read(0,65536)
                if not data: break
                attempted=retain(a,data,attempted)
                child.stdin.write(data);child.stdin.flush()
                forwarded=retain(f,data,forwarded)
    except BrokenPipeError: pass
    except BaseException as error: failure.append(type(error).__name__);child.kill()
    finally:
        try: child.stdin.close()
        except BrokenPipeError: pass
def stderr_loop():
    total=0
    try:
        with stream("stderr.log") as log:
            while True:
                data=os.read(child.stderr.fileno(),65536)
                if not data: break
                total=retain(log,data,total)
                sys.stderr.buffer.write(data);sys.stderr.buffer.flush()
    except BaseException as error: failure.append(type(error).__name__);child.kill()
def terminate(signum,frame):
    child.terminate()
    try: child.wait(timeout=2)
    except subprocess.TimeoutExpired: child.kill();child.wait(timeout=2)
    raise SystemExit(128+signum)
signal.signal(signal.SIGTERM,terminate)
threads=[threading.Thread(target=input_loop,daemon=True),threading.Thread(target=stderr_loop,daemon=True)]
for thread in threads: thread.start()
total=0
try:
    with stream("stdout.log") as log:
        while True:
            data=os.read(child.stdout.fileno(),65536)
            if not data: break
            total=retain(log,data,total)
            sys.stdout.buffer.write(data);sys.stdout.buffer.flush()
    code=child.wait(timeout=5)
    threads[1].join(timeout=2)
    assert not failure and not threads[1].is_alive()
    (directory/"family-end.json").write_text(json.dumps({"child_exit_code":code,"observer_failures":failure}))
    raise SystemExit(code)
finally:
    if child.poll() is None: child.kill();child.wait(timeout=2)
'''


def sdk_inventory(package: Path) -> dict[str, str]:
    return {str(p.relative_to(package)): binding(checked_source(p))["sha256"] for p in sorted(package.rglob("*")) if p.is_file()}


def frames(path: Path) -> list[dict[str, Any]]:
    data = path.read_bytes()
    if len(data) > 8 * 1024 * 1024 or data and not data.endswith(b"\n"):
        raise ValueError("WireJournalBoundOrFraming")
    values = [json.loads(line) for line in data.splitlines()]
    if any(type(value) is not dict for value in values):
        raise ValueError("WireObjectRequired")
    return values


def family_gone(directory: Path) -> bool:
    value = json.loads((directory / "family-start.json").read_text())
    if value["group"] != value["proxy_pid"] or min(value["proxy_pid"], value["child_pid"]) <= 1:
        raise ValueError("PrivateFamilyRequired")
    for prefix in ("proxy", "child"):
        process = subprocess.run(["/bin/ps", "-p", str(value[prefix + "_pid"]), "-o", "lstart="], capture_output=True, check=False)
        if process.returncode not in (0, 1) or process.stderr:
            raise ValueError("FamilyObservationFailed")
        if process.returncode == 0 and hashlib.sha256(process.stdout.strip()).hexdigest() == value[prefix + "_birth"][1]:
            return False
    return True


def validate_delegation(profile: str, value: Any) -> None:
    if profile not in PROFILES:
        raise ValueError("UnregisteredDelegationProfile")
    if profile == "control":
        if value is not None:
            raise ValueError("ControlMustNotInjectDelegation")
        return
    fields = {"kind", "requested_bytes", "delegated_bytes", "original_offset", "original_sync_flags", "delegated_result", "returned_error"}
    if type(value) is not dict or set(value) != fields:
        raise ValueError("ExactDelegationWitnessRequired")
    if type(value["kind"]) is not str or any(type(value[name]) is not int for name in fields - {"kind"}):
        raise ValueError("PrimitiveDelegationIntegersRequired")
    if value["delegated_result"] != 0:
        raise ValueError("SuccessfulOriginalCallbackRequired")
    if profile.startswith("partial-"):
        amount = value["requested_bytes"]
        if (value["kind"] != "prefix-write" or not 2 <= amount <= 2**31 - 1
                or value["delegated_bytes"] != amount // 2 or value["original_sync_flags"] != 0
                or not 0 <= value["original_offset"] <= 2**63 - 1 - amount or value["returned_error"] != 778):
            raise ValueError("ExactEligiblePrefixThenIOERRRequired")
    elif profile.startswith("post-"):
        if (value["kind"] != "sync-then-error" or value["requested_bytes"] != 0 or value["delegated_bytes"] != 0
                or value["original_offset"] != 0 or value["original_sync_flags"] not in (2, 3, 18, 19)
                or value["returned_error"] != 1034):
            raise ValueError("OriginalSyncFlagsThenIOERRRequired")
    else:
        raise ValueError("UnregisteredDelegationProfile")


def verify_actor(case: Path, actor: dict[str, Any], profile: str) -> dict[str, Any]:
    config = json.loads((case / "config.json").read_text())
    if profile not in PROFILES or config.get("profile") != profile or config.get("recovery_fixture") not in ("natural", "corrupt-copy"):
        raise ValueError("RegisteredProfileRequired")
    if actor.get("profile") != profile or actor.get("mode") != config["mode"] or actor.get("runtime") != config["runtime"]:
        raise ValueError("RegisteredActorDomain")
    recovery = actor.get("recovery_outcome")
    if type(recovery) is not dict or recovery.get("status") not in ("exact-prior", "exact-current", "refused"):
        raise ValueError("RegisteredRecoveryOutcomeRequired")
    refused = recovery["status"] == "refused"
    if config["recovery_fixture"] == "corrupt-copy" and not refused:
        raise ValueError("CorruptRecoveryMustRefuse")
    if profile == "control" and config["recovery_fixture"] == "natural" and recovery["status"] != "exact-current":
        raise ValueError("ControlMustRecoverCurrent")
    if refused:
        if type(recovery.get("code")) is not str or (recovery.get("dispatched", "missing") is not None and type(recovery.get("dispatched")) is not bool):
            raise ValueError("ActualRecoveryRefusalRequired")
        restoration = actor.get("restoration_outcome")
        if type(restoration) is not dict or restoration.get("status") != "exact-prior":
            raise ValueError("RefusalRequiresVerifiedBaselineRestoration")
    for state in ([actor["restoration_outcome"]] if refused else [recovery]):
        expected_version = "5" if state["status"] == "exact-current" else "4"
        revision = state.get("revision")
        notes_revision = state.get("notes_revision")
        if (type(revision) is not dict or revision.get("version") != expected_version
                or type(revision.get("epoch")) is not str or revision["epoch"] == actor.get("old_revision", {}).get("epoch")
                or type(notes_revision) is not dict or notes_revision.get("version") != "2"):
            raise ValueError("ExactRecoveredGraphRevisionRequired")
        proof = state.get("proof")
        if type(proof) is not dict or proof.get("status") != ("admitted" if expected_version == "5" else "unknown"):
            raise ValueError("ReceiptAtomicityRequired")
        if expected_version == "5" and proof.get("receipt", {}).get("identity") != actor.get("identity"):
            raise ValueError("ExactRecoveredReceiptIdentityRequired")
        for field, code in (("old_cas_refusal", "Conflict"), ("old_ticket_refusal", "AccessDenied"), ("hijack_refusal", "AccessDenied"), ("scoped_dependency_refusal", "RequiredUnavailable")):
            if type(state.get(field)) is not dict or state[field].get("code") != code:
                raise ValueError("FreshAuthorityRefusalsRequired")
        if state["scoped_dependency_refusal"].get("dispatched") is not True:
            raise ValueError("KnownScopedDependencyRefusalRequired")
        if (state["old_cas_refusal"].get("equal_version") is not (expected_version == "4")
                or state.get("following_authorized_call") is not True):
            raise ValueError("EqualVersionCASAndFollowingHealthyRequired")
        documents = (config["current_documents"] if expected_version == "5" else config["prior_documents"]) + config["notes_documents"]
        for blocks, expected_docs in ((state.get("blocks"), documents), (state.get("notes_blocks"), [document for document in config["notes_documents"] if document["id"] == "ref"])):
            if type(blocks) is not list or len(blocks) != len(expected_docs):
                raise ValueError("ExactFullAndScopedEvidenceRequired")
            expected = {document["id"]: document for document in expected_docs}
            seen = set()
            for block in blocks:
                if type(block) is not dict or type(block.get("citations")) is not list or len(block["citations"]) != 1:
                    raise ValueError("ExactFullAndScopedEvidenceRequired")
                citation = block["citations"][0]
                if type(citation) is not dict or citation.get("node_id") not in expected or citation["node_id"] in seen:
                    raise ValueError("ExactFullAndScopedEvidenceRequired")
                document = expected[citation["node_id"]]
                seen.add(citation["node_id"])
                if (block.get("text") != document["text"] or citation.get("source") != document["source"]
                        or type(citation.get("start_line")) is not int or citation["start_line"] != document["start_line"]
                        or type(citation.get("end_line")) is not int
                        or citation["end_line"] != document["start_line"] + len(document["text"].splitlines()) - 1):
                    raise ValueError("ExactFullAndScopedEvidenceRequired")
    if actor.get("cleanup_complete") is not True or actor.get("physical_power_loss") is not False or actor.get("release_qualified") is not False:
        raise ValueError("ExactActorScopeRequired")
    for name, expected_count in (("initial_mutation_attempts", 1), ("stale_negative_attempts", 1), ("automatic_mutation_retries", 0)):
        if type(actor.get(name)) is not int or actor[name] != expected_count:
            raise ValueError("ActorIntentCounter")
    outcome = actor.get("initial_outcome")
    if type(outcome) is not dict or outcome.get("status") != ("ack" if profile == "control" else "error"):
        raise ValueError("ActorReplyDisposition")
    if profile != "control" and (outcome.get("dispatched", "missing") is not None or type(outcome.get("code")) is not str):
        raise ValueError("UnknownDeliveryRequired")
    observed = case / "observer"
    attempted, forwarded = frames(observed / "stdin-attempted.log"), frames(observed / "stdin-forwarded.log")
    def selected(values: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [v for v in values if type(v.get("command")) is dict and v["command"].get("op") == "patch_source_checked"]
    sent, attempts = selected(forwarded), selected(attempted)
    if len(sent) != 1 or attempts != sent:
        raise ValueError("OneActuallyForwardedCheckedFrameRequired")
    command = sent[0]["command"]
    if (command["identity"] != actor["identity"] or command["expected"] != actor["old_revision"] or command["identity"]["nonce"] != NONCE
            or command.get("source") != "docs" or command.get("documents") != config["upserts"]
            or command.get("removed") != config["removals"] or command.get("provenance") != config["current_provenance"]):
        raise ValueError("ActualIntentIdentity")
    replies = [v for v in frames(observed / "stdout.log") if v.get("id") == sent[0]["id"]]
    if len(replies) != (1 if profile == "control" else 0):
        raise ValueError("ActualCorrelatedReplyDisposition")
    if profile == "control" and replies[0]["outcome"] != {"status": "ok", "result": actor["initial_outcome"]["receipt"]}:
        raise ValueError("ActualAckMismatch")
    records = [json.loads(line.split("PROTOCOL_FAULT_EVENT ", 1)[1])
               for line in (observed / "stderr.log").read_text().splitlines() if "PROTOCOL_FAULT_EVENT " in line]
    if len(records) != 1:
        raise ValueError("OneCommitHookWitnessRequired")
    hook = records[0]
    if type(hook) is not dict or set(hook) != {"profile", "commit_ok", "reply_intent", "callback_order", "calls", "injected", "delegation", "protocol_ack_witness", "physical_power_loss"}:
        raise ValueError("ExactAfterHookWitnessRequired")
    committed = profile == "control"
    intent = "emit-path" if committed else "commit-error-before-emit"
    if hook["profile"] != profile or hook["commit_ok"] is not committed or hook["reply_intent"] != intent:
        raise ValueError("CommitVsReplyMechanismMismatch")
    if (type(hook.get("injected")) is not int or hook["injected"] != (0 if committed else 1)
            or hook.get("callback_order") != direct.CALLBACKS
            or type(hook.get("calls")) is not list or len(hook["calls"]) != 4
            or any(type(value) is not int or not 0 <= value <= 2**64 - 1 for value in hook["calls"])
            or hook.get("protocol_ack_witness") is not False or hook.get("physical_power_loss") is not False):
        raise ValueError("CallbackHookMismatch")
    validate_delegation(profile, hook.get("delegation", "missing"))
    target = profile.removeprefix("partial-").removeprefix("post-")
    if not committed and hook["calls"][direct.CALLBACKS.index(target)] < 1:
        raise ValueError("ActualTargetNotHit")
    if not family_gone(observed):
        raise ValueError("ObserverFamilyStillLive")
    terminal_bindings = {}
    start = json.loads((observed / "family-start.json").read_text())
    original = [{"pid": start[prefix + "_pid"], "birth": start[prefix + "_birth"][1]} for prefix in ("proxy", "child")]
    names = ["observer-terminal.json", "observer-baseline-terminal.json", "recovery-terminal.json"]
    if refused:
        names.append("restoration-terminal.json")
    for name in names:
        terminal = json.loads((case / name).read_text())
        if terminal.get("gone") is not True or type(terminal.get("family")) is not list or not terminal["family"]:
            raise ValueError("PreSnapshotFamilyWitnessRequired")
        if name == "observer-terminal.json" and terminal["family"] != original:
            raise ValueError("OriginalFamilyIdentityMismatch")
        if name == "observer-baseline-terminal.json":
            baseline_start = json.loads((case / "observer-baseline/family-start.json").read_text())
            baseline_family = [{"pid": baseline_start[prefix + "_pid"], "birth": baseline_start[prefix + "_birth"][1]} for prefix in ("proxy", "child")]
            if terminal["family"] != baseline_family or not family_gone(case / "observer-baseline"):
                raise ValueError("BaselineFamilyIdentityMismatch")
        if name in ("recovery-terminal.json", "restoration-terminal.json"):
            family_key = "recovery_family" if name == "recovery-terminal.json" else "restoration_family"
            if terminal["family"] != actor.get(family_key) or len(terminal["family"]) != 1:
                raise ValueError("RecoveryFamilyIdentityMismatch")
            family = terminal["family"][0]
            if (type(family.get("pid")) is not int or family["pid"] <= 1
                    or type(family.get("parent")) is not int or family["parent"] <= 1
                    or family["parent"] != actor.get("actor_pid")
                    or type(family.get("birth")) is not str or len(family["birth"]) != 64
                    or any(character not in "0123456789abcdef" for character in family["birth"])
                    or family.get("command") != actor.get("recovery_worker", "") + " --broker"
                    or family.get("arguments") != [actor.get("recovery_worker"), "--broker"]
                    or family.get("worker_sha256") != config["recovery_worker_sha256"]
                    or family.get("options_forwarded_unmodified") is not True):
                raise ValueError("RecoveryCommandBirthRequired")
        stamp = terminal.get("before_snapshot_monotonic_ns")
        if not ((type(stamp) is int and stamp > 0) or (type(stamp) is str and stamp.isascii() and stamp.isdecimal() and not stamp.startswith("0"))):
            raise ValueError("TerminalBeforeSnapshotRequired")
        terminal_bindings[name] = binding(case / name)
    return {"forwarded_checked_frames": 1, "attempted_checked_frames": 1, "correlated_replies": len(replies),
            "hook": hook, "family_gone": True, "pre_snapshot_terminal_bindings": terminal_bindings,
            "wire_bindings": {name: binding(observed / name) for name in
                              ("stdin-attempted.log", "stdin-forwarded.log", "stdout.log", "stderr.log", "family-start.json")}}


def execute(repo: Path, output: Path, python_consumer: Path, node_consumer: Path) -> None:
    repo = repo.resolve(strict=True)
    if output.exists() or output.resolve().is_relative_to(repo):
        raise ValueError("NewOutsideCheckoutOutputRequired")
    output.mkdir(parents=True, mode=0o700)
    receipt: dict[str, Any] = {"schema": "cigar.protocol-fault-execution.v1", "commands": [], "passed": False,
                               "release_qualified": False, "cases": [], "profiles": {}}
    commands = Commands(output, receipt)
    (output / "temporary").mkdir()
    (output / "profiles").mkdir()
    (output / "cases").mkdir()
    python = python_consumer / "bin/python"
    node = Path("/usr/local/bin/node")
    actors = {"python": checked_source(repo / "tools/storage_io_fault_after_actor.py"),
              "node": checked_source(repo / "tools/storage_io_fault_after_actor.mjs")}
    inputs = {str(p): binding(p)["sha256"] for p in (Path(__file__), *actors.values(), repo / "tools/storage_io_fault_after_hook.rs",
              repo / "tools/storage_io_fault_after_support.rs", repo / "tools/fixtures/storage-after-graph-v1.json", repo / "tools/storage_io_fault_support.rs", repo / "tools/storage_io_faults.py", repo / "tools/development_sdk_archives.py")}
    try:
        commands.run("python-origin", [str(python), "-I", "-B", "-c", "import cigar_sdk; from pathlib import Path; print(Path(cigar_sdk.__file__).resolve().parent)"], output)
        python_package = Path((output / "python-origin.log").read_text().strip())
        node_package = node_consumer / "node_modules/@hol-org/cigar"
        if not python_package.is_relative_to(python_consumer.resolve()) or not node_package.resolve().is_relative_to(node_consumer.resolve()):
            raise ValueError("ConsumerPackageOrigin")
        packages = {"python": python_package, "node": node_package}
        inventories = {name: sdk_inventory(path) for name, path in packages.items()}
        prior_receipt = checked_source(python_consumer.parent / "result.json")
        prior = json.loads(prior_receipt.read_text())
        if node_consumer.parent != python_consumer.parent or prior.get("passed") is not True or prior.get("declared_source_commit") != "b6c57e082e8d42c5c7cbb8e861d599262e3d8352":
            raise ValueError("QualifiedDevelopmentConsumerRequired")
        original = {name: {str(Path(value["path"]).relative_to(packages[name])): value["sha256"]
                           for value in prior["installed_inventory"][name]} for name in packages}
        if inventories != original or sum(map(len, inventories.values())) != 475:
            raise ValueError("OriginalInstalledInventoryMismatch")
        receipt["prior_installed_receipt"] = binding(prior_receipt)
        receipt["installed_before"] = inventories
        receipt["tools"] = {name: binding(checked_source(path.resolve(strict=True))) for name, path in
                            {"python": python, "node": node, "cargo": direct.RUST_BIN / "cargo",
                             "rustc": direct.RUST_BIN / "rustc", "rustdoc": direct.RUST_BIN / "rustdoc"}.items()}
        frozen_actor = output / "storage_io_fault_after_actor.py"
        with frozen_actor.open("xb") as stream:
            stream.write(actors["python"].read_bytes())
        receipt["python_actor"] = binding(frozen_actor)
        node_actor = node_consumer / ("storage-protocol-" + output.name + ".mjs")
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
            bundled = checked_source(Path(sqlite_packages[0]["manifest_path"])).parent / "sqlite3"
            sqlite_sources = {str(path): binding(checked_source(path))["sha256"] for path in sorted(bundled.rglob("*")) if path.is_file()}
            if not sqlite_sources or str(bundled / "sqlite3.c") not in sqlite_sources:
                raise ValueError("BundledSQLiteSourceRequired")
            commands.run(profile + "-build", [*rust_env, str(direct.RUST_BIN / "cargo"), "build", "--offline", "--locked", "--jobs=1"],
                         directory / "build", timeout=900)
            built = output / "target/debug/cigar-explicit-storage-io-fault-tests"
            retained = directory / "protocol-worker"
            shutil.copyfile(built, retained)
            retained.chmod(0o700)
            receipt["profiles"][profile] = {"worker": binding(retained), "plan": binding(directory / "protocol-plan.json"),
                                            "lock": binding(directory / "build/Cargo.lock"),
                                            "sqlite_sources": sqlite_sources,
                                            "generated_after_lock_resolution": {
                                                str(path): binding(path)["sha256"] for path in sorted((directory / "build").rglob("*")) if path.is_file()},
                                            "production_inputs": plan["inputs"], "readme": plan["core_readme_include"]}
        fixture_path = checked_source(repo / "tools/fixtures/storage-after-graph-v1.json")
        if binding(fixture_path)["sha256"] != "df2c8a21292bd086d4b71c286081a20cd0b16db695dbbdcc404a139b8ad7f6e0":
            raise ValueError("RegisteredGraphFixtureChanged")
        fixture = json.loads(fixture_path.read_text())
        if fixture["schema"] != "cigar.storage-after-graph-fixture.v1" or fixture["nonce"] != NONCE:
            raise ValueError("RegisteredGraphFixtureRequired")
        registered: list[dict[str, Any]] = []
        conditions = [(profile, "natural") for profile in PROFILES] + [("control", "corrupt-copy")]
        for profile, recovery_fixture in conditions:
            for runtime in ("python", "node"):
                package = packages[runtime]
                workers = list((package / ("_native" if runtime == "python" else "native")).glob("*/cigar-context-worker"))
                if len(workers) != 1:
                    raise ValueError("OneBundledRecoveryWorkerRequired")
                for codec in ("checkpoint", "rows"):
                    name = profile + "-" + runtime + "-" + codec + "-" + recovery_fixture
                    case = output / "cases" / name
                    case.mkdir(mode=0o700)
                    bridges = {}
                    for observer_name, build_profile in (("observer-baseline", "control"), ("observer", profile)):
                        observed = case / observer_name
                        observed.mkdir(mode=0o700)
                        bridge_config = {"directory": str(observed), "worker": receipt["profiles"][build_profile]["worker"]["path"],
                                         "worker_sha256": receipt["profiles"][build_profile]["worker"]["sha256"]}
                        bridge = case / (observer_name + "-worker")
                        bridge.write_text("#!" + str(python) + "\n" + BRIDGE.replace("@@CONFIG@@", repr(json.dumps(bridge_config))))
                        bridge.chmod(0o700)
                        bridges[observer_name] = bridge
                    config = {**fixture, "schema": "cigar.after-fault-actor.v1", "runtime": runtime, "profile": profile,
                              "mode": "sqlite-rows.v1" if codec == "rows" else "sqlite-checkpoint.v1",
                              "output": str(case), "package_root": str(package.resolve()), "recovery_fixture": recovery_fixture,
                              "baseline_helper": str(bridges["observer-baseline"]), "observed_helper": str(bridges["observer"]),
                              "corruption_digest": "00" * 32, "python_runtime": str(python),
                              "recovery_worker_sha256": binding(workers[0])["sha256"]}
                    atomic_json(case / "config.json", config)
                    registered.append({"name": name, "runtime": runtime, "profile": profile, "case": str(case),
                                       "config": binding(case / "config.json"), "bridge": binding(bridges["observer"]),
                                       "baseline_bridge": binding(bridges["observer-baseline"]), "recovery_worker": binding(workers[0])})
        execution_plan = {"schema": "cigar.protocol-fault-execution-plan.v1", "inputs": inputs, "profiles": receipt["profiles"],
                          "actors": {name: binding(path) for name, path in actors.items()}, "node_actor": binding(node_actor),
                          "installed_before": inventories, "registered_cases": registered, "release_qualified": False}
        atomic_json(output / "execution-plan.json", execution_plan)
        receipt["execution_plan"] = binding(output / "execution-plan.json")
        for item in registered:
            case = Path(item["case"])
            argv = [str(python), "-I", "-B", str(frozen_actor)] if item["runtime"] == "python" else [str(node), str(node_actor)]
            commands.run(item["name"], [*argv, "--config", str(case / "config.json")], output, timeout=60)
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
                sdk_inventory(path) == receipt["installed_before"][name] for name, path in packages.items()),
            "profile_binaries_stable": lambda: all(
                binding(Path(value["worker"]["path"])) == value["worker"] for value in receipt["profiles"].values()),
            "generated_and_source_stable": lambda: all(
                all(binding(Path(path))["sha256"] == digest for path, digest in value["generated_after_lock_resolution"].items())
                and all(binding(repo / path)["sha256"] == digest for path, digest in value["production_inputs"].items())
                and binding(Path(value["readme"]["path"])) == value["readme"]
                for value in receipt["profiles"].values()),
            "frozen_actors_stable": lambda: all(binding(Path(receipt[key]["path"])) == receipt[key]
                                                for key in ("python_actor", "node_actor")),
            "tools_stable": lambda: "tools" in receipt and all(binding(Path(value["path"])) == value for value in receipt["tools"].values()),
            "sqlite_sources_stable": lambda: all(all(binding(Path(path))["sha256"] == digest for path, digest in value["sqlite_sources"].items())
                                                 for value in receipt["profiles"].values()),
            "execution_plan_stable": lambda: "execution_plan" in receipt and binding(Path(receipt["execution_plan"]["path"])) == receipt["execution_plan"],
            "case_inputs_stable": lambda: all(all(binding(Path(item[key]["path"])) == item[key] for key in ("config", "bridge", "baseline_bridge", "recovery_worker"))
                                              for item in registered),
        }
        for key, audit in audits.items():
            try:
                receipt[key] = audit()
            except BaseException as error:
                receipt[key] = False
                finalization_errors.append(key + ":" + type(error).__name__ + ":" + str(error))
        receipt["family_checks"] = []
        for family in (output / "cases").glob("*/observer*/family-start.json"):
            try:
                gone = family_gone(family.parent)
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
