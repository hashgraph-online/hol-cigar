"""Bounded capacity snapshots of a concurrently published retrieval cell.

The guardian publishes two control files by linking a complete .pending file
to its final name, then unlinking the temporary name. Directory enumeration can
therefore retain a temporary name after it disappears. Resolve only these two
documented transitions; other missing entries and invalid types remain errors.
This is storage accounting, not a completion or process-ownership witness.
"""
from __future__ import annotations

from pathlib import Path
import stat

CONTROL_PUBLICATIONS = {
    "guardian-birth.json.pending": "guardian-birth.json",
    "guardian-terminal.json.pending": "guardian-terminal.json",
}


def require(condition: bool, reason: str) -> None:
    if not condition:
        raise ValueError(reason)


def cell_bytes(directory: Path, device: int) -> int:
    """Conservatively account one cell without retrying its producer.

Both names may coexist during link/unlink publication. Counting both is
deliberately conservative; resolving a vanished temporary name never treats
its bytes as zero. This function does not alter any actor or cleanup deadline.
"""
    require(type(device) is int and device >= 0, "CellDeviceRequired")
    try:
        ds = directory.lstat()
    except FileNotFoundError:
        return 0
    require(directory.resolve(strict=True) == directory, "CellPathChanged")
    require(stat.S_ISDIR(ds.st_mode) and ds.st_dev == device, "CellVolumeChanged")
    entries = list(directory.iterdir())
    require(len(entries) <= 20, "CellMetadataBound")
    total = 0
    for item in entries:
        try:
            info = item.lstat()
        except FileNotFoundError:
            destination = CONTROL_PUBLICATIONS.get(item.name)
            if destination is None:
                raise
            # Final name must exist and be a regular file on this device.
            # Symlinks, another disappearing name and permission errors fail.
            info = (directory / destination).lstat()
        if stat.S_ISDIR(info.st_mode):
            require(item.name == "artifacts", "UnexpectedCellDirectory")
            children = list(item.iterdir())
            require(len(children) <= 2, "ArtifactMembershipBound")
            for child in children:
                child_info = child.lstat()
                require(stat.S_ISREG(child_info.st_mode) and child_info.st_dev == device,
                        "ArtifactTypeChanged")
                total += max(child_info.st_size, child_info.st_blocks * 512)
        else:
            require(stat.S_ISREG(info.st_mode) and info.st_dev == device,
                    "CellFileTypeChanged")
            total += max(info.st_size, info.st_blocks * 512)
    return total
