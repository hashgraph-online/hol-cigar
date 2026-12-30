"""Read-only sizing for a fresh 256-case combined checkpoint and compaction study.

The estimates include the full growth check again after all cases have written.
The execution controller remains responsible for host, device, custody and
pressure admission. This tool does not allocate, provision or approve a volume.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from durable_acceptance_checkpoint_contract import (
    COMBINED_EXECUTION_SCHEMA,
    COMBINED_PROFILE,
    COMBINED_SPECIFICATION_SCHEMA,
    manifest_storage_contract,
)
from durable_acceptance_controller import required_growth, verify_growth
from durable_acceptance_phases import (
    MAX_PRESSURE_CHUNK_BYTES,
    MAX_PRESSURE_SAMPLES,
    PRESSURE_SAMPLE_HEADROOM,
)

MIB = 1024**2
GIB = 1024**3
# Prospective test-only limits, identical for both engines and their compactor.
CHECKPOINT = 12 * MIB
DATABASE = 2 * CHECKPOINT + 65536
# Conservatively charge the historical backing and metadata allowance on each device.
RESERVE = 220 * GIB
# A ceiling from the allocation sampler. The actual schedule further constrains
# sample counts, elapsed time and the free-space band during pressure.
PRESSURE_CEILING = (
    MAX_PRESSURE_SAMPLES - PRESSURE_SAMPLE_HEADROOM
) * MAX_PRESSURE_CHUNK_BYTES


def storage_fields() -> dict:
    growth = required_growth(COMBINED_PROFILE, DATABASE)
    fields = {
        "schema": COMBINED_SPECIFICATION_SCHEMA,
        "schedule_profile": COMBINED_PROFILE,
        "store_max_checkpoint_bytes": CHECKPOINT,
        "store_max_database_bytes": DATABASE,
        "compactor": {"max_checkpoint_bytes": CHECKPOINT},
        "artifact_volume": {
            "retained_growth_bytes": growth["artifacts"],
            "reserve_bytes": RESERVE,
        },
        "pressure": {
            "specification": {
                "remaining_growth_bytes": growth["live"],
                "reserve_bytes": RESERVE,
            }
        },
    }
    # Check both the prospective input and the corresponding registered contract.
    verify_growth(fields, COMBINED_PROFILE)
    manifest_storage_contract({**fields, "schema": COMBINED_EXECUTION_SCHEMA})
    return fields


def measure(root: Path) -> dict:
    if not root.is_absolute() or root.resolve(strict=True) != root or not root.is_dir():
        raise ValueError("AbsoluteCanonicalBackingPathRequired")
    device = root.stat().st_dev
    info = os.statvfs(root)
    if root.stat().st_dev != device:
        raise ValueError("BackingDeviceChanged")
    return {
        "root": str(root),
        "device": device,
        "free_bytes": info.f_bavail * info.f_frsize,
        "capacity_bytes": info.f_blocks * info.f_frsize,
        "mount_point": root.is_mount(),
        "writable": os.access(root, os.W_OK),
        "ownership_marker_present": (root / ".cigar-owned-volume.json").is_file(),
    }


def estimate(artifacts: dict, stores: dict, pressure_bytes: int | None = None) -> dict:
    for volume in (artifacts, stores):
        if any(
            type(volume[k]) is not int or volume[k] < 0
            for k in ("device", "free_bytes", "capacity_bytes")
        ):
            raise ValueError("NonnegativeDeviceAndByteCountsRequired")
        if volume["free_bytes"] > volume["capacity_bytes"]:
            raise ValueError("InvalidAvailableSpace")
    if artifacts["device"] == stores["device"]:
        raise ValueError("IndependentBackingDevicesRequired")
    if pressure_bytes is not None and (
        type(pressure_bytes) is not int or not 0 < pressure_bytes <= PRESSURE_CEILING
    ):
        raise ValueError("PositivePressureBytesRequired")
    fields = storage_fields()
    growth = required_growth(COMBINED_PROFILE, DATABASE)

    def size(volume, one_pass, extra):
        # Never deduct previously allocated evidence from the controller's reserve.
        required = RESERVE + 2 * one_pass + extra
        return {
            **volume,
            "required_free_bytes": required,
            "margin_bytes": volume["free_bytes"] - required,
        }

    left = size(artifacts, growth["artifacts"], 0)
    allowance = PRESSURE_CEILING if pressure_bytes is None else pressure_bytes
    right = size(stores, growth["live"], allowance)
    fits = min(left["margin_bytes"], right["margin_bytes"]) >= 0
    return {
        "schema": "cigar.durable-capacity-plan.v1",
        "specification_fields": fields,
        "cases": 256,
        "database_copies": 256 * growth["database_copies_per_case"],
        "growth": growth,
        "artifacts": left,
        "stores": right,
        "pressure_allowance_bytes": allowance,
        "pressure_basis": "sampler-ceiling" if pressure_bytes is None else "specified",
        "space_including_pressure_sufficient": fits,
        "dedicated_mounts_verified": False,
        "execution_authorized": False,
        "release_qualified": False,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifacts", type=Path, required=True)
    parser.add_argument("--stores", type=Path, required=True)
    parser.add_argument(
        "--pressure-bytes",
        type=int,
        help="additional registered allocation on the store device",
    )
    args = parser.parse_args()
    report = estimate(
        measure(args.artifacts), measure(args.stores), args.pressure_bytes
    )
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["space_including_pressure_sufficient"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
