"""Build and run explicit unpublished SQLite fault tests, never production hooks."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import shutil
import subprocess
import tomllib
from typing import Any

from development_sdk_archives import Commands, atomic_json, binding

PHASES = ("off", "journal-write", "database-write", "journal-sync", "database-sync")
CASE = "broker_worker::persistence::sqlite::tests::explicit_io_fault_child"
CALLBACKS = ["journal-write", "database-write", "journal-sync", "database-sync"]
RUST_BIN = Path("/Users/construct/.rustup/toolchains/1.92.0-aarch64-apple-darwin/bin")


def inventory(repo: Path) -> dict[str, str]:
    paths = [repo / "Cargo.toml", repo / "Cargo.lock", repo / "crates/cigar-context/Cargo.toml"]
    paths += sorted((repo / "crates/cigar-context/src").rglob("*.rs"))
    paths += [repo / "tools" / name for name in (
        "storage_io_faults.py", "storage_io_fault_support.rs", "storage_io_fault_cases.rs", "development_sdk_archives.py"
    )]
    if any(path.is_symlink() for path in paths):
        raise ValueError("SourceSymlink")
    return {str(path.relative_to(repo)): binding(path)["sha256"] for path in paths}


def prepare(repo: Path, output: Path) -> dict[str, Any]:
    repo = repo.resolve(strict=True)
    output = output.absolute()
    if output.exists() or output.resolve().is_relative_to(repo):
        raise ValueError("NewOutsideCheckoutOutputRequired")
    inputs = inventory(repo)
    output.mkdir(parents=True)
    source = output / "build/src"
    source.mkdir(parents=True)
    original = repo / "crates/cigar-context/src"
    shutil.copytree(original / "broker_worker", source / "broker_worker")
    shutil.copy2(original / "broker_worker.rs", source / "broker_worker.rs")
    # Only this copied test build changes: a cfg(test) module and appended test.
    worker = (original / "worker.rs").read_text()
    (source / "main.rs").write_text(worker + "\n#[cfg(test)]\nmod fault_vfs;\n")
    shutil.copy2(repo / "tools/storage_io_fault_support.rs", source / "fault_vfs.rs")
    cases = repo / "tools/storage_io_fault_cases.rs"
    test = source / "broker_worker/persistence/sqlite/tests.rs"
    with test.open("a") as stream:
        stream.write("\n" + cases.read_text())
    manifest = f'''[package]
name = "cigar-explicit-storage-io-fault-tests"
version = "0.14.0"
edition = "2024"
publish = false
[workspace]
[features]
default = ["bpe", "broker", "broker-persistence"]
bpe = []
broker = []
broker-persistence = []
[dependencies]
cigar-context = {{ path = {json.dumps(str(repo / "crates/cigar-context"))}, features = ["bpe", "broker-persistence"] }}
serde = {{ version = "=1.0.228", features = ["derive"] }}
serde_json = "=1.0.150"
sha2 = "=0.11.0"
rusqlite = {{ version = "=0.39.0", features = ["backup", "bundled", "limits"] }}
rustix = {{ version = "=1.1.4", features = ["fs", "process"] }}
tempfile = "=3.27.0"
'''
    (output / "build/Cargo.toml").write_text(manifest)
    # Retain every production lock constraint. The only new package is this
    # unpublished harness, whose dependencies already occur in that lock.
    locked = (repo / "Cargo.lock").read_text()
    locked += '''
[[package]]
name = "cigar-explicit-storage-io-fault-tests"
version = "0.14.0"
dependencies = [
 "cigar-context", "rusqlite", "rustix", "serde", "serde_json",
 "sha2 0.11.0", "tempfile",
]
'''
    (output / "build/Cargo.lock").write_text(locked)
    plan: dict[str, Any] = {
        "schema": "cigar.explicit-storage-io-fault.v1", "repo": str(repo), "inputs": inputs,
        "source_commit": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip(),
        "codecs": ["checkpoint", "rows"], "phases": list(PHASES),
        "failure_position": "first matching callback before delegation, once after baseline commit",
        "direct_core_test": True, "protocol_ack_witness": False, "physical_power_loss": False,
        "release_qualified": False,
        "generated": {str(p.relative_to(output)): binding(p)["sha256"] for p in sorted((output / "build").rglob("*")) if p.is_file()},
        "tools": {name: binding(RUST_BIN / name) for name in ("cargo", "rustc", "rustdoc")},
        "rustc_version": subprocess.check_output([str(RUST_BIN / "rustc"), "-vV"], text=True),
    }
    atomic_json(output / "plan.json", plan)
    return plan


def parse_case(log: str, codec: str, phase: str) -> dict[str, Any]:
    if codec not in ("checkpoint", "rows") or phase not in PHASES:
        raise ValueError("UnregisteredCondition")
    lines = [line.split("IO_FAULT_RESULT ", 1)[1] for line in log.splitlines() if "IO_FAULT_RESULT " in line]
    if len(lines) != 1:
        raise ValueError("ExactlyOneCaseWitnessRequired")
    value = json.loads(lines[0])
    required = {"codec", "phase", "callback_order", "calls", "injected", "commit_ok", "prior_version",
                "recovered_version", "fresh_epoch", "direct_core_test", "protocol_ack_witness", "physical_power_loss"}
    if type(value) is not dict or set(value) != required:
        raise ValueError("WitnessSchema")
    for key in ("commit_ok", "fresh_epoch", "direct_core_test", "protocol_ack_witness", "physical_power_loss"):
        if type(value[key]) is not bool:
            raise ValueError("WitnessBoolean")
    if type(value["injected"]) is not int:
        raise ValueError("WitnessInteger")
    if value["callback_order"] != CALLBACKS or type(value["calls"]) is not list or len(value["calls"]) != 4:
        raise ValueError("CallbackSchema")
    if any(type(count) is not int or not 0 <= count <= 2**64 - 1 for count in value["calls"]):
        raise ValueError("CallbackCounter")
    if phase != "off" and value["calls"][CALLBACKS.index(phase)] < 1:
        raise ValueError("TargetCallbackMissing")
    for key in ("prior_version", "recovered_version"):
        if type(value[key]) is not str or not re.fullmatch(r"0|[1-9][0-9]{0,19}", value[key]) or int(value[key]) > 2**64 - 1:
            raise ValueError("RevisionEncoding")
    if value["codec"] != codec or value["phase"] != phase:
        raise ValueError("CaseIdentity")
    if value["injected"] != (0 if phase == "off" else 1) or value["commit_ok"] != (phase == "off"):
        raise ValueError("FaultOutcome")
    if not value["fresh_epoch"] or not value["direct_core_test"] or value["protocol_ack_witness"] or value["physical_power_loss"]:
        raise ValueError("OverclaimedWitness")
    old, new = int(value["prior_version"]), int(value["recovered_version"])
    if new != old + (1 if phase == "off" else 0):
        raise ValueError("RecoveryState")
    return value


def resolved_lock_matches(production: Path, resolved: Path) -> None:
    def identity(package: dict[str, Any]) -> tuple[Any, ...]:
        return tuple(package.get(key) for key in ("name", "version", "source", "checksum"))
    allowed = {identity(p) for p in tomllib.loads(production.read_text())["package"]}
    harness = ("cigar-explicit-storage-io-fault-tests", "0.14.0", None, None)
    selected = {identity(p) for p in tomllib.loads(resolved.read_text())["package"]}
    if harness not in selected or not selected.issubset(allowed | {harness}):
        raise ValueError("ResolvedDependencyDrift")


def run(output: Path) -> None:
    plan = json.loads((output / "plan.json").read_text())
    repo = Path(plan["repo"])
    if inventory(repo) != plan["inputs"]:
        raise ValueError("SourceChangedBeforeRun")
    receipt: dict[str, Any] = {"schema": "cigar.explicit-storage-io-fault-result.v1", "commands": [],
                               "passed": False, "release_qualified": False, "cases": [], "plan": binding(output / "plan.json")}
    commands = Commands(output, receipt)
    (output / "temporary").mkdir()
    rust_env = ["/usr/bin/env", "CARGO_HOME=/private/tmp/cigar-015-cargo",
                f"RUSTC={RUST_BIN / 'rustc'}", f"RUSTDOC={RUST_BIN / 'rustdoc'}",
                f"TMPDIR={output / 'temporary'}",
                f"CARGO_TARGET_DIR={output / 'target'}"]
    try:
        for path, digest in plan["generated"].items():
            if binding(output / path)["sha256"] != digest:
                raise ValueError("GeneratedInputChanged")
        host = next(line.removeprefix("host: ") for line in plan["rustc_version"].splitlines() if line.startswith("host: "))
        commands.run("resolve-lock", [*rust_env, str(RUST_BIN / "cargo"), "metadata", "--offline", "--format-version=1",
                                      "--filter-platform", host],
                     output / "build", timeout=60)
        resolved_lock_matches(repo / "Cargo.lock", output / "build/Cargo.lock")
        receipt["test_lock"] = binding(output / "build/Cargo.lock")
        bundled = Path("/private/tmp/cigar-015-cargo/registry/src/index.crates.io-1949cf8c6b5b557f/libsqlite3-sys-0.37.0/sqlite3")
        receipt["bundled_sqlite_sources"] = {str(p): binding(p)["sha256"] for p in sorted(bundled.rglob("*")) if p.is_file()}
        commands.run("build", [*rust_env, str(RUST_BIN / "cargo"), "test", "--offline", "--locked", "--no-run",
                               "--jobs", "1", "--message-format=json"], output / "build", timeout=900)
        artifacts = []
        for line in (output / "build.log").read_text().splitlines():
            if line.startswith("{"):
                value = json.loads(line)
                if value.get("reason") == "compiler-artifact" and value.get("profile", {}).get("test") and value.get("executable"):
                    artifacts.append(Path(value["executable"]))
        if len(artifacts) != 1:
            raise ValueError("OneExplicitTestBinaryRequired")
        receipt["test_binary"] = binding(artifacts[0])
        (output / "cases").mkdir()
        for codec in plan["codecs"]:
            for phase in plan["phases"]:
                name = codec + "-" + phase
                commands.run(name, ["/usr/bin/env", f"CIGAR_EXPLICIT_TEST_CODEC={codec}", f"CIGAR_EXPLICIT_TEST_PHASE={phase}",
                                    f"CIGAR_EXPLICIT_TEST_DIRECTORY={output / 'cases' / name}",
                                    str(artifacts[0]), "--exact", CASE, "--ignored", "--nocapture", "--test-threads=1"],
                             output / "build", timeout=30)
                receipt["cases"].append(parse_case((output / (name + ".log")).read_text(), codec, phase))
        receipt["passed"] = True
    except BaseException as error:
        receipt["error"] = type(error).__name__ + ":" + str(error)
        raise
    finally:
        receipt["sources_stable"] = inventory(repo) == plan["inputs"]
        receipt["generated_stable"] = all(binding(output / path)["sha256"] == digest
            for path, digest in plan["generated"].items() if path != "build/Cargo.lock")
        receipt["tools_stable"] = all(binding(Path(value["path"])) == value for value in plan["tools"].values())
        receipt["lock_stable"] = "test_lock" in receipt and binding(Path(receipt["test_lock"]["path"])) == receipt["test_lock"]
        receipt["binary_stable"] = "test_binary" in receipt and binding(Path(receipt["test_binary"]["path"])) == receipt["test_binary"]
        receipt["sqlite_sources_stable"] = "bundled_sqlite_sources" in receipt and all(binding(Path(p))["sha256"] == digest
            for p, digest in receipt["bundled_sqlite_sources"].items())
        if not all(receipt[key] for key in ("sources_stable", "generated_stable", "tools_stable", "lock_stable", "binary_stable", "sqlite_sources_stable")):
            receipt["passed"] = False
        commands.save()
        atomic_json(output / "result.json", receipt)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--prepare-only", action="store_true")
    args = parser.parse_args()
    prepare(args.repo, args.output)
    if not args.prepare_only:
        run(args.output)


if __name__ == "__main__":
    main()
