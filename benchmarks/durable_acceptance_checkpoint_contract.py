"""Opt-in registered native storage bounds; no choice of bound or authority."""
from __future__ import annotations

from typing import Any

CHECKPOINT_EXECUTION_SCHEMA = "cigar.acceptance-execution-registration.v6"
CHECKPOINT_SPECIFICATION_SCHEMA = "cigar.acceptance-execution-specification.v2"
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


def manifest_storage_contract(manifest: dict[str, Any]) -> dict[str, Any] | None:
    if manifest.get("schema") != CHECKPOINT_EXECUTION_SCHEMA:
        if "store_max_checkpoint_bytes" in manifest:
            raise ValueError("LegacyCheckpointOverrideRefused")
        return None
    if "store_max_checkpoint_bytes" not in manifest:
        raise ValueError("RegisteredNativeCheckpointBoundRequired")
    return storage_contract(manifest["store_max_database_bytes"],
                            manifest["store_max_checkpoint_bytes"])


def storage_options(manifest: dict[str, Any]) -> dict[str, Any]:
    contract = manifest_storage_contract(manifest)
    if contract is None:
        return {"max_database_bytes": manifest["store_max_database_bytes"]}
    return {"max_database_bytes": contract["max_database_bytes"],
            "max_checkpoint_bytes": contract["max_checkpoint_bytes"]}
