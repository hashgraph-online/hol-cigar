"""Optional preregistration check for unchanged native default checkpoint storage."""
from __future__ import annotations

ORIGINAL_DEFAULT_CHECKPOINT_BYTES = 64 * 1024 * 1024
ORIGINAL_DATABASE_OVERHEAD_BYTES = 65536
STUDY_DATABASE_MAXIMUM_BYTES = 1024 ** 3


def validate_original_storage_budget(database_bytes: int, checkpoint_bytes: int) -> None:
    """Validate metadata only; never authorize a process or choose a lower checkpoint cap.

    Existing ordinary actors omit max_checkpoint_bytes. An explicit smaller value
    here would not describe the actual native call, so it is refused until the
    runtime/registration contract is independently extended and qualified.
    """
    if type(checkpoint_bytes) is not int or checkpoint_bytes != ORIGINAL_DEFAULT_CHECKPOINT_BYTES:
        raise ValueError("OriginalNativeDefaultCheckpointRequired")
    if type(database_bytes) is not int or not 4096 <= database_bytes <= STUDY_DATABASE_MAXIMUM_BYTES:
        raise ValueError("BoundedStudyDatabaseRequired")
    minimum = 2 * checkpoint_bytes + ORIGINAL_DATABASE_OVERHEAD_BYTES
    if database_bytes < minimum:
        raise ValueError("OriginalCheckpointDatabaseCompatibilityRequired")
