"""Offline installed-SDK compact/activate/restore development qualification.

Exactly four cases, no pressure or performance study. A separately reviewed
immutable plan supplies tools, archives, sources, destinations and deadlines.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import selectors
import signal
import subprocess
import sys
import time
import tarfile
import zipfile
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
from installed_sdk_qualification import verify_installed_files
from compact_workflow_control import HELPERS, config

sys.path.insert(0, str(HELPERS))
from durable_acceptance import MAX_RUNTIME_FILE, binding, decode, strict_record
from durable_acceptance_compaction import private_bytes
from durable_acceptance_controller import join_resource_terminals
from durable_acceptance_fixture import encoded, recipe
from durable_update_ownership import run_actor


def owned_setup(command: list[str], directory: Path, environment: dict[str, str], log: Path,
                attempts: list[dict[str, Any]], *, timeout: int = 120) -> None:
    """Original private installer handle stays owned through any BaseException."""
    record: dict[str, Any] = {"command": command, "cwd": str(directory), "timeout_seconds": timeout,
        "status": "starting", "cleanup_complete": False, "cleanup_errors": []}
    attempts.append(record)
    child = None
    primary = None
    deadline = time.monotonic() + timeout
    try:
        with log.open("xb") as stream:
            child = subprocess.Popen(command, cwd=directory, env=environment, stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True)
            record.update(status="running", pid=child.pid, private_pgid=child.pid)
            if child.stdout is None:
                raise ValueError("OriginalInstallerOutputRequired")
            retained = 0
            with selectors.DefaultSelector() as observer:
                observer.register(child.stdout, selectors.EVENT_READ)
                while observer.get_map():
                    if time.monotonic() >= deadline:
                        raise ValueError("InstallerDeadline")
                    for key, _ in observer.select(0.05):
                        chunk = os.read(key.fd, 65536)
                        if not chunk:
                            observer.unregister(key.fileobj)
                            continue
                        allowed = min(len(chunk), 8 * 1024**2 - retained)
                        stream.write(chunk[:allowed])
                        retained += allowed
                        record["retained_bytes"] = retained
                        if allowed != len(chunk):
                            raise ValueError("InstallerLogBound")
            record["returncode"] = child.wait(timeout=max(0.01, deadline - time.monotonic()))
            if child.returncode != 0:
                raise ValueError("InstallerCommandFailed")
            record["status"] = "completed"
    except BaseException as error:
        primary = error
        record.update(status="failed", error_class=type(error).__name__)
        raise
    finally:
        failures = record["cleanup_errors"]
        if child is not None:
            try:
                if child.returncode is None:
                    # No poll/wait before signaling: the original unreaped child
                    # reserves its private process group even after leader exit.
                    try:
                        group = os.getpgid(child.pid)
                        if group != child.pid:
                            raise ValueError("OriginalInstallerPrivateGroupRequired")
                        os.killpg(group, signal.SIGKILL)
                        record["group_signal_sent"] = True
                    except ProcessLookupError:
                        record["group_reservation"] = "private-launch-unreaped-owner"
                        try:
                            os.killpg(child.pid, signal.SIGKILL)
                            record["group_signal_sent"] = True
                        except ProcessLookupError:
                            record["group_already_gone"] = True
                record["returncode"] = child.wait(timeout=5)
            except Exception as error:
                failures.append(type(error).__name__)
            finally:
                if child.stdout is not None:
                    try:
                        child.stdout.close()
                    except Exception as error:
                        failures.append(type(error).__name__)
            record["cleanup_complete"] = child.returncode is not None and not failures
        if log.exists():
            record["log"] = binding(log)
        if failures and primary is None:
            raise ValueError("OriginalInstallerCleanupFailed")


def check_inputs(records: list[dict[str, Any]]) -> None:
    for record in records:
        maximum = MAX_RUNTIME_FILE if record.get("role") == "runtime" else 128 * 1024**2
        expected = {key: record[key] for key in ("path", "bytes", "sha256")}
        if binding(Path(record["path"]), maximum=maximum) != expected:
            raise ValueError("ProspectiveWorkflowInputChanged")


def inventory(root: Path) -> list[dict[str, Any]]:
    paths = []
    for current in root.rglob("*"):
        if current.is_symlink():
            raise ValueError("InstalledSdkSymlinkRefused")
        if current.is_file():
            paths.append(current)
            if len(paths) > 4096:
                raise ValueError("InstalledSdkInventoryBound")
    return [binding(path) for path in sorted(paths)]


def exact_installed_membership(archive: Path, package: Path, runtime: str) -> list[dict[str, Any]]:
    verify_installed_files(archive, package, runtime)
    if runtime == "python":
        with zipfile.ZipFile(archive) as retained:
            expected = {item.filename.removeprefix("cigar_sdk/") for item in retained.infolist()
                if item.filename.startswith("cigar_sdk/") and not item.is_dir()}
    else:
        with tarfile.open(archive, "r:gz") as retained:
            expected = {item.name.removeprefix("package/") for item in retained if item.isfile()}
    observed = inventory(package)
    if {str(Path(record["path"]).relative_to(package)) for record in observed} != expected:
        raise ValueError("InstalledArchiveMembershipMismatch")
    return observed


def observer_case_config(plan: dict[str, Any], value: dict[str, Any]) -> dict[str, Any]:
    if "observer_profile" in value:
        raise ValueError("ControllerOwnedObserverProfileRequired")
    if "observer_profile" not in plan:
        return dict(value)
    if plan["observer_profile"] != "cigar.development-independent-observer.v1":
        raise ValueError("ExplicitDevelopmentObserverProfileRequired")
    if sys.platform not in ("darwin", "linux"):
        raise ValueError("DevelopmentObserverPlatformUnavailable")
    return {**value, "observer_profile": plan["observer_profile"]}


def run_workflows(plan_path: Path) -> dict[str, Any]:
    if plan_path.stat().st_size > 4 * 1024**2:
        raise ValueError("WorkflowPlanBound")
    plan = decode(plan_path.read_bytes(), maximum=4 * 1024**2)
    strict_record(plan, {"schema", "head", "inputs", "sources", "output", "python", "node", "npm_cli",
        "wheel", "npm", "python_dependencies", "node_dependencies", "timeout_seconds", "scope"} | ({"observer_profile"} if "observer_profile" in plan else set()),
        "ClosedWorkflowPlanRequired")
    if plan["schema"] != "cigar.compact-workflow-plan.v1" or plan["timeout_seconds"] != 300 or plan["scope"] not in {"four-installed-development-correctness-cases", "two-installed-node-development-correctness-cases"}:
        raise ValueError("BoundedDevelopmentWorkflowRequired")
    observer_case_config(plan, {})  # Refuse unsupported opt-in before installer effects.
    check_inputs(plan["inputs"])
    executing = binding(Path(__file__).resolve())
    if executing not in plan["sources"]:
        raise ValueError("ExecutingWorkflowControllerRequired")
    output = Path(plan["output"])
    if not output.is_absolute() or output.parent.resolve(strict=True) != output.parent or output.exists() or output.is_symlink():
        raise ValueError("ExclusiveWorkflowOutputRequired")
    # Covers64 bounded DB copies/outputs per case plus bounded auxiliaries,
    # install/archive expansion and ordinary sidecars; no pressure allocation.
    if os.statvfs(output.parent).f_bavail * os.statvfs(output.parent).f_frsize < 8 * 1024**3:
        raise ValueError("DevelopmentWorkflowReserveRequired")
    output.mkdir(mode=0o700)
    result: dict[str, Any] = {"schema": "cigar.compact-workflow-controller-result.v1", "status": "pending",
        "attempts": [], "cases": [], "acceptance_qualified": False, "performance_qualified": False,
        "release_qualified": False, "inputs": plan["inputs"], "sources": plan["sources"]}
    home = output / "home"
    home.mkdir(mode=0o700)
    (home / "tmp").mkdir(mode=0o700)
    (home / "npm-user.conf").write_text("")
    (home / "npm-global.conf").write_text("")
    environment = {"PATH": os.defpath, "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "TZ": "UTC",
        "TMPDIR": str(home / "tmp"), "TEMP": str(home / "tmp"), "TMP": str(home / "tmp"),
        "PYTHONDONTWRITEBYTECODE": "1", "PIP_CONFIG_FILE": os.devnull,
        "npm_config_userconfig": str(home / "npm-user.conf"), "npm_config_globalconfig": str(home / "npm-global.conf")}

    def execute(command: list[str], label: str, cwd: Path = output) -> None:
        owned_setup(command, cwd, environment, output / (label + ".log"), result["attempts"], timeout=120)

    previous_environment = dict(os.environ)
    try:
        python = plan["python"]["path"]
        node = plan["node"]["path"]
        venv = output / "python"
        execute([python, "-I", "-B", "-m", "venv", str(venv)], "python-venv")
        installed_python = str(venv / "bin/python")
        execute([installed_python, "-I", "-B", "-m", "pip", "install", "--no-index", "--no-deps", "--no-cache-dir", "--no-compile",
            *[record["path"] for record in plan["python_dependencies"]], plan["wheel"]["path"]], "python-install")
        execute([installed_python, "-I", "-B", "-m", "pip", "check"], "python-dependencies")
        consumer = output / "node"
        consumer.mkdir(mode=0o700)
        private_bytes(consumer / "package.json", encoded({"name": "cigar-compact-workflow-consumer", "version": "1.0.0",
            "private": True, "type": "module"}), 65536)
        execute([node, plan["npm_cli"]["path"], "install", "--offline", "--ignore-scripts", "--no-audit", "--no-fund",
            "--cache", str(home / "npm-cache"), "--registry", "https://registry.npmjs.org/",
            *[record["path"] for record in plan["node_dependencies"]], plan["npm"]["path"]], "node-install", consumer)
        site = venv / "lib/python3.14/site-packages"
        packages = {"python": site / "cigar_sdk", "node": consumer / "node_modules/@hol-org/cigar"}
        installed_inventories = {}
        for runtime, package in packages.items():
            installed_inventories[runtime] = exact_installed_membership(
                Path(plan["wheel" if runtime == "python" else "npm"]["path"]), package, runtime)
        result["installed_inventories"] = installed_inventories
        os.environ.clear()
        os.environ.update(environment)
        for runtime in (("python", "node") if plan["scope"] == "four-installed-development-correctness-cases" else ("node",)):
            package = packages[runtime]
            worker = binding(package / ("_native" if runtime == "python" else "native") / "darwin-arm64/cigar-context-worker", maximum=MAX_RUNTIME_FILE)
            if worker["sha256"] != "7b6ddde3dc556276d19fee25493de6b8049f03f694f5524697994e0f8611e738":
                raise ValueError("MatchedInstalledNativeWorkerRequired")
            for mode in ("sqlite-checkpoint.v1", "sqlite-rows.v1"):
                case = output / (runtime + "-" + ("rows" if mode == "sqlite-rows.v1" else "checkpoint"))
                case.mkdir(mode=0o700)
                (case / "snapshots").mkdir(mode=0o700)
                value = {"schema": "cigar.compact-workflow-development-case.v1", "runtime_name": runtime,
                    "runtime": plan[runtime], "snapshot_python": python, "snapshot_runtime": plan["python"],
                    "worker": worker, "recipe": recipe(100, "small-source"), "domain": "durable-acceptance-workflow-" + case.name,
                    "mode": mode, "output": str(case), "sdk": str(site if runtime == "python" else package),
                    "sdk_package": str(package), "sdk_entry": str(package / ("__init__.py" if runtime == "python" else "dist/context-api.js")),
                    "sdk_cli": str(package / ("store_cli.py" if runtime == "python" else "dist/store-tools.js")),
                    "storage_bounds": {"max_checkpoint_bytes": 1024**2, "max_database_bytes": 8 * 1024**2, "max_journal_records": 3},
                    "graph": {"max_documents": 101}, "retention": {}, "control": str(Path(__file__).with_name("compact_workflow_control.py")),
                    "sources": plan["sources"], "sdk_inventory": installed_inventories[runtime], "artifact": plan["wheel" if runtime == "python" else "npm"],
                    "compactor": {"worker": worker, "preflight_flag": "--broker-compact-capabilities-stdio-v2",
                        "copy_flag": "--broker-compact-copy-stdio-v2", "completion_protocol": "owned-stdio-release-byte.v2",
                        "timeout_seconds": 60, "max_checkpoint_bytes": 1024**2, "max_cells": 4_000_000, "max_proof_bytes": 4 * 1024**3}}
                value = observer_case_config(plan, value)
                config_path = case / "case-config.json"
                private_bytes(config_path, encoded(value), 4 * 1024**2)
                descriptor = binding(config_path)
                config(config_path, descriptor["sha256"])
                entry = Path(__file__).with_name("compact_workflow_python.py" if runtime == "python" else "compact_workflow_node.mjs")
                argv = ([installed_python, "-I", "-B", str(entry)] if runtime == "python" else [node, str(entry)]) + [str(config_path), descriptor["sha256"]]
                owned = run_actor(argv, b"", case, timeout=300, stdout_limit=4 * 1024**2, stderr_limit=1024**2)
                item: dict[str, Any] = {"runtime": runtime, "mode": mode, "config": descriptor, "owned": owned, "status": "error"}
                result["cases"].append(item)
                if owned.get("cleanup_complete") is not True or owned.get("actor_returncode") != 0:
                    raise ValueError("OriginalWorkflowActorFailed")
                actor = decode((case / "raw.json").read_bytes(), maximum=4 * 1024**2)
                if actor.get("status") != "verified-development-workflow":
                    raise ValueError("CompleteDevelopmentWorkflowRequired")
                item["resources"] = join_resource_terminals(case, actor, owned, plan[runtime])
                item["actor"] = binding(case / "actor-result.json")
                item["status"] = "verified-development-workflow"
        check_inputs(plan["inputs"])
        result["status"] = ("verified-four-installed-development-workflows" if plan["scope"] == "four-installed-development-correctness-cases"
            else "verified-two-installed-node-development-workflows")
    except BaseException as error:
        result.update(status="error", error_class=type(error).__name__)
        raise
    finally:
        os.environ.clear()
        os.environ.update(previous_environment)
        private_bytes(output / "result.json", encoded(result), 8 * 1024**2)
    return result


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise ValueError("ProspectiveWorkflowPlanRequired")
    print(json.dumps(run_workflows(Path(sys.argv[1])), separators=(",", ":"), allow_nan=False))
