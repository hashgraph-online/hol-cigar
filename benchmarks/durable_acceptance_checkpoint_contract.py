"""Opt-in registered native storage bounds; no choice of bound or authority."""
from __future__ import annotations

from typing import Any

CHECKPOINT_EXECUTION_SCHEMA = "cigar.acceptance-execution-registration.v6"
CHECKPOINT_SPECIFICATION_SCHEMA = "cigar.acceptance-execution-specification.v2"
COMBINED_EXECUTION_SCHEMA = "cigar.acceptance-execution-registration.v7"
COMBINED_SPECIFICATION_SCHEMA = "cigar.acceptance-execution-specification.v3"
COMBINED_PROFILE = "compact-copy-maintenance-resume.v4"
CONTRACT_SCHEMA = "cigar.registered-native-checkpoint-contract.v1"


def storage_contract(database: object, checkpoint: object) -> dict[str, Any]:
    if type(checkpoint) is not int or not 1024 <= checkpoint <= 512 * 1024**2:
        raise ValueError("RegisteredNativeCheckpointBoundRequired")
    if type(database) is not int or not 4096 <= database <= 1024**3:
        raise ValueError("RegisteredNativeDatabaseBoundRequired")
    if database < 2 * checkpoint + 65536:
        raise ValueError("RegisteredCheckpointDatabaseCompatibilityRequired")
    return {"schema": CONTRACT_SCHEMA, "max_database_bytes": database,
            "max_checkpoint_bytes": checkpoint}


def require_compactor_storage_contract(compactor: object, contract: dict[str, Any]) -> None:
    if type(compactor) is not dict or type(compactor.get("max_checkpoint_bytes")) is not int or compactor["max_checkpoint_bytes"] != contract["max_checkpoint_bytes"]:
        raise ValueError("RegisteredCompactorCheckpointJoinRequired")


def manifest_storage_contract(manifest: dict[str, Any]) -> dict[str, Any] | None:
    schema = manifest.get("schema")
    if schema not in (CHECKPOINT_EXECUTION_SCHEMA, COMBINED_EXECUTION_SCHEMA):
        if "store_max_checkpoint_bytes" in manifest:
            raise ValueError("LegacyCheckpointOverrideRefused")
        return None
    if "store_max_checkpoint_bytes" not in manifest:
        raise ValueError("RegisteredNativeCheckpointBoundRequired")
    contract = storage_contract(manifest["store_max_database_bytes"], manifest["store_max_checkpoint_bytes"])
    if schema == COMBINED_EXECUTION_SCHEMA:
        if manifest.get("schedule_profile") != COMBINED_PROFILE:
            raise ValueError("CombinedCheckpointCompactionProfileRequired")
        require_compactor_storage_contract(manifest.get("compactor"), contract)
    return contract


def storage_options(manifest: dict[str, Any]) -> dict[str, Any]:
    contract = manifest_storage_contract(manifest)
    if contract is None:
        return {"max_database_bytes": manifest["store_max_database_bytes"]}
    return {"max_database_bytes": contract["max_database_bytes"],
            "max_checkpoint_bytes": contract["max_checkpoint_bytes"]}
