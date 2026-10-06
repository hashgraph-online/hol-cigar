"""Full-state offline maintenance controls against separately registered stores."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import signal
import subprocess
import time
from typing import Any

from store_graph_fixture import (
    family_gone,
    identities,
    run_actor,
    save,
    terminate_family,
    validate_readback,
)
from store_state_evidence import (
    decode,
    encoded,
    evaluate,
    file_identity,
    hex64,
    obj,
    require,
)


def validate_reply(receipt: Any, code: str | None, mode: str) -> Any:
    require(
        receipt["returncode"] == 0
        and receipt["family_gone"] is True
        and receipt["watchdog_error"] is None,
        "MaintenanceProcessDisposition",
    )
    raw = receipt["raw"]
    if code is not None:
        obj(
            raw,
            ("ok", "error", "source_modified", "output_state", "retry"),
            ordered=False,
        )
        require(
            raw["ok"] is False
            and raw["error"] == code
            and raw["source_modified"] is False
            and raw["output_state"] == "unverified_possible"
            and raw["retry"] == "reconcile_output",
            "MaintenanceRefusal",
        )
        return None
    obj(raw, ("ok", "result"), ordered=False)
    require(raw["ok"] is True, "MaintenanceSuccess")
    result = raw["result"]
    fields = ("schema", "mode", "verified", "evidence_sha256", "source_modified")
    copied = "activation" in result
    obj(
        result,
        fields + (("activation", "failed_output_policy") if copied else ()),
        ordered=False,
    )
    require(
        result["schema"] == "cigar.storage-maintenance.v1"
        and result["mode"] == mode
        and result["verified"] is True
        and result["source_modified"] is False,
        "MaintenanceResult",
    )
    hex64(result["evidence_sha256"])
    if copied:
        require(
            result["activation"] == "explicit"
            and result["failed_output_policy"] == "retain and reject until verified",
            "MaintenanceActivation",
        )
    return result


def validate_manifest(directory: Path, mode: str, domain: str, evidence: str) -> None:
    identity = file_identity(directory / "manifest.json", 65536)
    manifest = decode((directory / "manifest.json").read_bytes(), 65536)
    obj(
        manifest,
        (
            "schema",
            "mode",
            "domain",
            "database_sha256",
            "evidence_sha256",
            "required_capabilities",
        ),
        ordered=False,
    )
    require(
        manifest["schema"] == "cigar.storage-backup.v1"
        and manifest["mode"] == mode
        and manifest["domain"] == domain
        and manifest["evidence_sha256"] == evidence
        and manifest["required_capabilities"] == ["storage." + mode]
        and manifest["database_sha256"]
        == file_identity(directory / "broker.sqlite3", 8 * 1024 * 1024)["sha256"],
        "MaintenanceManifest",
    )
    require(
        identity == file_identity(directory / "manifest.json", 65536), "ManifestChanged"
    )


def inventory(directory: Path) -> dict[str, Any]:
    require(
        directory.is_absolute()
        and directory.resolve(strict=True) == directory
        and directory.is_dir(),
        "MaintenanceStoreDirectory",
    )
    result = {}
    for path in sorted(directory.iterdir()):
        require(path.is_file() and not path.is_symlink(), "MaintenanceStoreEntry")
        result[path.name] = file_identity(path, 8 * 1024 * 1024, allow_empty=True)
    require("broker.sqlite3" in result, "MaintenanceStoreMissing")
    return result


def run_maintenance(directory: Path, worker: str, request: Any) -> dict[str, Any]:
    body = encoded(request) + b"\n"
    require(len(body) <= 65536, "MaintenanceInputBound")
    directory.mkdir(mode=0o700)
    save(directory / "request.json", request)
    stdout, stderr = directory / "stdout.json", directory / "stderr.log"
    with stdout.open("xb") as output, stderr.open("xb") as errors:
        environment = {
            key: os.environ[key]
            for key in ("PATH", "HOME", "TMPDIR", "LANG", "SYSTEMROOT")
            if key in os.environ
        }
        environment["PYTHONDONTWRITEBYTECODE"] = "1"
        process = subprocess.Popen(
            [worker, "--broker-maintenance"],
            stdin=subprocess.PIPE,
            stdout=output,
            stderr=errors,
            start_new_session=True,
            env=environment,
        )
        if process.stdin is None:
            terminate_family(process)
            raise ValueError("MaintenanceStdin")
        try:
            process.stdin.write(body)
            process.stdin.close()
            deadline = time.monotonic() + 45
            failure = None
            while process.poll() is None:
                if (
                    time.monotonic() > deadline
                    or max(stdout.stat().st_size, stderr.stat().st_size) > 1048576
                ):
                    failure = "MaintenanceDeadlineOrOutputBound"
                    terminate_family(process)
                    break
                time.sleep(0.02)
            process.wait()
            gone = family_gone(process.pid)
            if not gone:
                failure = "MaintenanceFamilyNotClosed"
                terminate_family(process)
        except BaseException:
            if not family_gone(process.pid):
                os.killpg(process.pid, signal.SIGTERM)
            terminate_family(process)
            raise
    receipt = {
        "returncode": process.returncode,
        "family_gone": gone,
        "watchdog_error": failure,
        "stdout_sha256": file_identity(stdout, 1048576)["sha256"],
        "stderr_sha256": file_identity(stderr, 1048576, allow_empty=True)["sha256"],
        "raw": decode(stdout.read_bytes(), 1048576),
    }
    save(directory / "receipt.json", receipt)
    return receipt


def request(
    operation: str,
    domain: str,
    mode: str,
    source: Path,
    destination: Path | None = None,
) -> dict[str, Any]:
    return {
        "operation": operation,
        "domain": domain,
        "mode": mode,
        "source": {"directory": str(source), "create_directory": False},
        "destination": None
        if destination is None
        else {"directory": str(destination), "create_directory": True},
        "graph": {"max_documents": 32},
    }


def study(bindings: Any, source_study: Path, output: Path) -> dict[str, Any]:
    require(os.name == "posix", "PosixMaintenanceProfileRequired")
    require(
        output.is_absolute() and output.parent.resolve(strict=True) == output.parent,
        "MaintenanceOutputParent",
    )
    harness = Path(__file__).resolve().parent
    inputs = identities(bindings, harness)
    inputs["maintenance_harness"] = file_identity(
        harness / "store_maintenance_fixture.py", 1048576
    )
    source_result = decode((source_study / "result.json").read_bytes(), 1048576)
    expected_path = source_study / "expected.json"
    expected = decode(expected_path.read_bytes(), 1048576)
    require(
        source_result["all_passed"] is True and source_result["input_stable"] is True,
        "MaintenanceSourceStudy",
    )
    source_before = {
        f"{runtime}-{variant}": inventory(source_study / f"{runtime}-{variant}/store")
        for runtime in ("python", "node")
        for variant in ("reference", "candidate")
    }
    source_paths = [source_study / "result.json", expected_path] + [
        source_study / name / "recover/receipt.json" for name in source_before
    ]
    source_inputs = {str(path): file_identity(path, 1048576) for path in source_paths}
    output.mkdir(mode=0o700)
    save(output / "expected.json", expected)
    save(
        output / "plan.json",
        {
            "schema": "cigar.native-maintenance-plan.v1",
            "inputs": inputs,
            "source_study": str(source_study),
            "source_study_result": file_identity(source_study / "result.json", 1048576),
            "expected": file_identity(expected_path, 1048576),
            "source_stores": source_before,
            "source_inputs": source_inputs,
            "operations": [
                "verify",
                "backup",
                "restore",
                "migrate_to_rows(checkpoint only)",
                "activate fresh SDK owner",
            ],
            "activation_worker": "candidate",
            "refusals": {
                "wrong_domain": "Integrity",
                "existing_destination": "InvalidInput",
                "missing_manifest": "Unavailable",
                "corrupt_manifest": "Integrity",
            },
            "release_qualified": False,
        },
    )
    rows = []
    worker = bindings["variants"]["candidate"]["worker"]
    for runtime in ("python", "node"):
        for variant in ("reference", "candidate"):
            name = f"{runtime}-{variant}"
            directory = output / name
            directory.mkdir(mode=0o700)
            source = source_study / name / "store"
            mode = (
                "sqlite-checkpoint.v1" if variant == "reference" else "sqlite-rows.v1"
            )
            row: dict[str, Any] = {
                "runtime": runtime,
                "variant": variant,
                "status": "error",
                "error_code": None,
            }
            rows.append(row)
            try:
                initial = evaluate(source / "broker.sqlite3", output / "expected.json")
                require(
                    initial["status"] == "verified-development-evidence",
                    "MaintenanceSourceEvidence",
                )
                save(directory / "source-evidence.json", initial)
                verified = validate_reply(
                    run_maintenance(
                        directory / "verify",
                        worker,
                        request("verify", expected["state"]["domain"], mode, source),
                    ),
                    None,
                    mode,
                )
                evidence = verified["evidence_sha256"]
                backup = directory / "backup-store"
                validate_reply(
                    run_maintenance(
                        directory / "backup",
                        worker,
                        request(
                            "backup", expected["state"]["domain"], mode, source, backup
                        ),
                    ),
                    None,
                    mode,
                )
                validate_manifest(backup, mode, expected["state"]["domain"], evidence)
                backup_before = inventory(backup)
                require(
                    backup_before["broker.sqlite3"]["sha256"]
                    == source_before[name]["broker.sqlite3"]["sha256"],
                    "BackupNotExactCopy",
                )
                targets = [("restore", mode, variant)]
                if variant == "reference":
                    targets.append(("migrate_to_rows", "sqlite-rows.v1", "candidate"))
                for operation, target_mode, sdk_variant in targets:
                    target = directory / (operation + "-store")
                    reply = validate_reply(
                        run_maintenance(
                            directory / operation,
                            worker,
                            request(
                                operation,
                                expected["state"]["domain"],
                                mode,
                                backup,
                                target,
                            ),
                        ),
                        None,
                        target_mode,
                    )
                    require(
                        reply["evidence_sha256"] == evidence,
                        "MaintenanceEvidenceIdentityChanged",
                    )
                    validate_manifest(
                        target, target_mode, expected["state"]["domain"], evidence
                    )
                    closed = evaluate(
                        target / "broker.sqlite3", output / "expected.json"
                    )
                    save(directory / (operation + "-before.json"), closed)
                    require(
                        closed["status"] == "verified-development-evidence"
                        and closed["state_sha256"] == initial["state_sha256"],
                        "MaintenanceCopiedEvidenceChanged",
                    )
                    selected = bindings["variants"][sdk_variant]
                    config = {
                        "mode": "recover",
                        "domain": expected["state"]["domain"],
                        "worker": worker,
                        "sdk": selected[runtime + "_sdk"],
                        "directory": str(target),
                        "storage_mode": target_mode,
                        "max_documents": 32,
                        "sources": [
                            item["source"] for item in expected["state"]["sources"]
                        ],
                        "operations": [],
                    }
                    command = [
                        bindings[runtime],
                        str(
                            harness
                            / (
                                "store_graph_actor.py"
                                if runtime == "python"
                                else "store_graph_actor.mjs"
                            )
                        ),
                    ]
                    recovered = run_actor(
                        directory / (operation + "-activate"), command, config
                    )
                    require(
                        recovered["returncode"] == 0
                        and recovered["family_gone"] is True
                        and recovered["watchdog_error"] is None,
                        "MaintenanceActivationFailed",
                    )
                    epoch = validate_readback(recovered["raw"], expected)
                    prior = decode(
                        (source_study / name / "recover/receipt.json").read_bytes(),
                        1048576,
                    )["raw"]
                    require(
                        epoch != validate_readback(prior, expected),
                        "MaintenanceAuthorityReused",
                    )
                    after = evaluate(
                        target / "broker.sqlite3", output / "expected.json"
                    )
                    save(directory / (operation + "-after.json"), after)
                    require(
                        after["status"] == "verified-development-evidence"
                        and after["state_sha256"] == initial["state_sha256"]
                        and after["sequence"] == closed["sequence"] + 1,
                        "MaintenanceActivationChangedEvidence",
                    )
                domain = expected["state"]["domain"]
                controls = [
                    (
                        "wrong-domain",
                        request("verify", domain + "-wrong", mode, source),
                        "Integrity",
                        None,
                    ),
                    (
                        "existing-output",
                        request("backup", domain, mode, source, backup),
                        "InvalidInput",
                        None,
                    ),
                    (
                        "missing-manifest",
                        request(
                            "restore",
                            domain,
                            mode,
                            source,
                            directory / "missing-output",
                        ),
                        "Unavailable",
                        directory / "missing-output",
                    ),
                ]
                corrupt = directory / "corrupt-backup"
                corrupt.mkdir(mode=0o700)
                for filename in ("broker.sqlite3", "manifest.json"):
                    data = (
                        (backup / filename).read_bytes()
                        if filename == "broker.sqlite3"
                        else b"{}\n"
                    )
                    with (corrupt / filename).open("xb") as handle:
                        handle.write(data)
                    (corrupt / filename).chmod(0o600)
                corrupt_before = inventory(corrupt)
                controls.append(
                    (
                        "corrupt-manifest",
                        request(
                            "restore",
                            domain,
                            mode,
                            corrupt,
                            directory / "corrupt-output",
                        ),
                        "Integrity",
                        directory / "corrupt-output",
                    )
                )
                for label, control, code, refused_output in controls:
                    validate_reply(
                        run_maintenance(directory / label, worker, control), code, mode
                    )
                    require(
                        refused_output is None or not os.path.lexists(refused_output),
                        "MaintenanceRefusalCreatedOutput",
                    )
                require(
                    inventory(corrupt) == corrupt_before
                    and inventory(backup) == backup_before
                    and inventory(source) == source_before[name],
                    "MaintenanceSourceModified",
                )
                row.update(
                    {
                        "status": "verified-development-evidence",
                        "complete_state_sha256": initial["state_sha256"],
                        "frozen_source_unchanged": True,
                        "backup_unchanged": True,
                        "restore_verified": True,
                        "migration_verified": variant == "reference",
                        "fresh_authority_verified": True,
                        "refusal_controls": 4,
                    }
                )
            except (ValueError, OSError, KeyError, TypeError) as error:
                row["error_code"] = (
                    str(error)
                    if type(error).__name__ == "InvalidEvidence"
                    else type(error).__name__
                )
            save(directory / "result.json", row)
    after_inputs = identities(bindings, harness)
    after_inputs["maintenance_harness"] = file_identity(
        harness / "store_maintenance_fixture.py", 1048576
    )
    unchanged = all(
        inventory(source_study / name / "store") == value
        for name, value in source_before.items()
    ) and source_inputs == {
        str(path): file_identity(path, 1048576) for path in source_paths
    }
    result = {
        "schema": "cigar.native-maintenance-result.v1",
        "all_passed": unchanged
        and inputs == after_inputs
        and all(row["status"] == "verified-development-evidence" for row in rows),
        "input_stable": inputs == after_inputs,
        "original_stores_unchanged": unchanged,
        "conditions": rows,
        "release_qualified": False,
        "performance_qualified": False,
        "power_loss_qualified": False,
        "authority_revocation_qualified": False,
        "finite_freshness_qualified": False,
    }
    save(output / "result.json", result)
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bindings", type=Path, required=True)
    parser.add_argument("--source-study", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    file_identity(args.bindings, 1048576)
    result = study(
        decode(args.bindings.read_bytes(), 1048576), args.source_study, args.output
    )
    print(encoded(result).decode())
    return 0 if result["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
