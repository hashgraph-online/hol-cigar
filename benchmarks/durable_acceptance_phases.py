"""Actual checkpoint maintenance and bounded dedicated-volume pressure work.

Allocation fixtures may use synthetic mode, which cannot enter acceptance.
Neither allocated blocks nor statvfs observations measure physical write traffic.
"""
from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import time
from typing import Any, BinaryIO, Callable

from durable_acceptance import binding, canonical, decode, strict_record
from durable_acceptance_fixture import encoded
from durable_acceptance_resources import integer

SCHEDULE = "checkpoint-maintenance-resume.v2"
COMPACT_SCHEDULE = "compact-copy-maintenance-resume.v3"
STDIO_COMPACT_SCHEDULE = "compact-copy-maintenance-resume.v4"
MAX_PRESSURE_CHUNK_BYTES = 4 * 1024 * 1024
MAX_PRESSURE_SAMPLES = 100_000
PRESSURE_SAMPLE_HEADROOM = 64


def sequence(applied: int, label: str, profile: str) -> int:
    if type(applied) is not int or not 0 <= applied <= 38:
        raise ValueError("PhaseScheduleIndexRequired")
    if profile not in ("original.v1", SCHEDULE, COMPACT_SCHEDULE, STDIO_COMPACT_SCHEDULE):
        raise ValueError("RegisteredPhaseScheduleRequired")
    if profile == "original.v1":
        return 45 if label == "restored-closed" else 6 + applied
    if label in ("maintenance-before", "maintenance-after", "source-closed", "compacted-closed"):
        if applied != 14:
            raise ValueError("MaintenanceBoundaryRequired")
        if label in ("source-closed", "compacted-closed") and profile not in (COMPACT_SCHEDULE, STDIO_COMPACT_SCHEDULE):
            raise ValueError("ActualCompactionScheduleRequired")
        if label == "maintenance-before" and profile in (COMPACT_SCHEDULE, STDIO_COMPACT_SCHEDULE):
            raise ValueError("ExplicitSourceClosedCompactionBoundaryRequired")
        return 21 if label == "maintenance-after" else 20
    return 46 if label == "restored-closed" else 6 + applied + int(applied > 14)


@dataclass
class MaintenanceHandoff:
    # Private local values: owner and authority never enter phase JSON.
    owner: Any
    action: dict[str, Any]


def checkpoint_maintenance(owner: Any, reopen: Callable[[], Any], *, before: Callable[[Any], dict[str, Any]],
                           after: Callable[[Any], dict[str, Any]], authority: Callable[[Any, Any], dict[str, Any]],
                           witness: dict[str, Any],
                           clock: Callable[[], int] = time.monotonic_ns) -> MaintenanceHandoff:
    fresh = None
    witness.update(phase="maintenance", operation="checkpoint-load-and-resume", outcome="pending", primary_application_bytes_excluded=True, compaction_performed=False)
    try:
        witness["before"] = before(owner)
        witness["started_ns"] = str(clock())
        owner.close()
        witness.update(close_outcome="ok", closed_ns=str(clock()))
        fresh = reopen()
        # Preserve known successful reopen before supplemental authority/copy work.
        witness.update(reopen_outcome="ok", reopened_ns=str(clock()))
        witness["authority"] = authority(owner, fresh)
        witness["after"] = after(fresh)
        witness.update(finished_ns=str(clock()), status="verified", outcome="ok")
        return MaintenanceHandoff(fresh, witness)
    except BaseException as error:
        witness.update(status="error", error_class=type(error).__name__)
        if fresh is not None:
            try:
                fresh.close()
                witness["fresh_cleanup_outcome"] = "ok"
            except Exception as cleanup:
                witness["fresh_cleanup_error_class"] = type(cleanup).__name__
        raise


def compact_copy_maintenance(owner: Any, reopen: Callable[[], Any], *,
                             source_closed: Callable[[], dict[str, Any]],
                             compact: Callable[[], dict[str, Any]],
                             compacted_closed: Callable[[], dict[str, Any]],
                             after: Callable[[Any], dict[str, Any]],
                             authority: Callable[[Any, Any], dict[str, Any]],
                             witness: dict[str, Any],
                             clock: Callable[[], int] = time.monotonic_ns) -> MaintenanceHandoff:
    """Explicit new output activation only after actual offline proof/copy capture."""
    fresh = None
    witness.update(phase="maintenance", operation="compact-copy-and-resume", profile=STDIO_COMPACT_SCHEDULE,
                   outcome="pending", primary_application_bytes_excluded=True, activated=False)
    try:
        witness["started_ns"] = str(clock())
        owner.close()
        witness.update(close_outcome="ok", closed_ns=str(clock()))
        witness["before"] = source_closed()
        witness["source_closed_finished_ns"] = str(clock())
        witness["compaction"] = compact()
        if witness["compaction"].get("status") != "verified-closed-before-activation" or witness["compaction"].get("activated") is not False:
            raise ValueError("ClosedCompactionProofBeforeActivationRequired")
        witness["compacted"] = compacted_closed()
        witness["compacted_closed_finished_ns"] = str(clock())
        fresh = reopen()
        witness.update(reopen_outcome="ok", reopened_ns=str(clock()), activated=True)
        witness["authority"] = authority(owner, fresh)
        witness["after"] = after(fresh)
        witness.update(finished_ns=str(clock()), status="verified", outcome="ok")
        return MaintenanceHandoff(fresh, witness)
    except BaseException as error:
        witness.update(status="error", error_class=type(error).__name__)
        if getattr(error, "compaction_witness", None) is not None:
            witness["compaction"] = getattr(error, "compaction_witness")
        if fresh is not None:
            try:
                fresh.close()
                witness["fresh_cleanup_outcome"] = "ok"
            except Exception as cleanup:
                witness["fresh_cleanup_error_class"] = type(cleanup).__name__
        raise


class PressureVolume:
    """Exclusive finite allocation on a registered dedicated mount only.

    Marker/operator declarations are admission inputs, not independent isolation
    authentication. The controller additionally requires qualified host receipts.
    No allocation is allowed on a general parent filesystem in acceptance mode.
    """
    def __init__(self, specification: dict[str, Any], output: Path, *, synthetic: bool = False,
                 statvfs: Callable[[Path], Any] = os.statvfs,
                 clock: Callable[[], int] = time.monotonic_ns, journal_path: Path | None = None) -> None:
        strict_record(specification, {"root", "device", "marker", "capacity_min_bytes", "capacity_max_bytes",
                                     "reserve_bytes", "remaining_growth_bytes", "allocation_bytes", "chunk_bytes", "max_files", "timeout_ns",
                                     "available_min_bytes", "available_max_bytes", "max_samples"}, "ClosedPressureVolumeRequired")
        self.specification, self.synthetic = specification, synthetic
        self.clock, self.statvfs = clock, statvfs
        self.root = canonical(Path(specification["root"]), directory=True)
        if not integer(specification["device"], 0, 2**53 - 1) or self.root.stat().st_dev != specification["device"]:
            raise ValueError("PressureDeviceMismatch")
        if not synthetic and (self.root == Path("/") or not self.root.is_mount() or self.root.stat().st_dev == self.root.parent.stat().st_dev):
            raise ValueError("DedicatedPressureMountRequired")
        marker = specification["marker"]
        from durable_acceptance import strict_binding
        strict_binding(marker)
        if binding(self.root / ".cigar-owned-volume.json") != marker:
            raise ValueError("OwnedVolumeMarkerMismatch")
        declared = decode((self.root / ".cigar-owned-volume.json").read_bytes(), maximum=4096)
        strict_record(declared, {"schema", "exclusive", "purpose"}, "ClosedVolumeMarkerRequired")
        if declared != {"schema": "cigar.owned-pressure-volume.v1", "exclusive": True, "purpose": "durable-acceptance"} or declared["exclusive"] is not True:
            raise ValueError("ExclusivePressureVolumeRequired")
        for key in ("capacity_min_bytes", "capacity_max_bytes", "reserve_bytes", "remaining_growth_bytes", "allocation_bytes", "chunk_bytes", "max_files", "timeout_ns", "available_min_bytes", "available_max_bytes", "max_samples"):
            if not integer(specification[key], 1, 2**53 - 1):
                raise ValueError("PlainPressureBoundsRequired")
        if not 4096 <= specification["chunk_bytes"] <= MAX_PRESSURE_CHUNK_BYTES or specification["max_files"] > 64 or specification["timeout_ns"] > 300_000_000_000:
            raise ValueError("PressureWorkBound")
        if specification["max_samples"] > MAX_PRESSURE_SAMPLES or (specification["allocation_bytes"] + specification["chunk_bytes"] - 1) // specification["chunk_bytes"] + PRESSURE_SAMPLE_HEADROOM > specification["max_samples"]:
            raise ValueError("PressureSampleBound")
        if output.exists() or output.is_symlink() or output.parent != self.root or not output.is_absolute():
            raise ValueError("FreshOwnedPressureOutputRequired")
        self.output = output
        self.files: list[dict[str, Any]] = []
        self.samples: list[dict[str, Any]] = []
        self.started_ns: int | None = None
        self.active = False
        self.failure: str | None = None
        self.cleanup_result: dict[str, Any] | None = None
        self.journal: BinaryIO | None = None
        self.measure(allocating=True)
        if journal_path is not None:
            self.journal = journal_path.open("xb")
            try:
                self.journal.write(encoded(self.samples[0]))
                self.journal.flush()
            except BaseException:
                self.journal.close()
                raise

    def measure(self, *, allocating: bool = False, upcoming_bytes: int = 0) -> dict[str, Any]:
        data = self.statvfs(self.root)
        capacity, available = data.f_blocks * data.f_frsize, data.f_bavail * data.f_frsize
        spec = self.specification
        if self.root.stat().st_dev != spec["device"] or not spec["capacity_min_bytes"] <= capacity <= spec["capacity_max_bytes"]:
            raise ValueError("PressureVolumeChanged")
        required = spec["reserve_bytes"] + spec["remaining_growth_bytes"] + (spec["allocation_bytes"] if allocating else upcoming_bytes)
        if available < required:
            raise ValueError("PressureSafetyReserve")
        if self.active and not spec["available_min_bytes"] <= available <= spec["available_max_bytes"]:
            raise ValueError("RegisteredPressureThresholdNotMet")
        allocated = 0
        for item in self.files:
            path = Path(item["path"])
            stat = path.lstat()
            if path.is_symlink() or (stat.st_dev, stat.st_ino) != (item["device"], item["inode"]):
                raise ValueError("PressureOwnedFileChanged")
            allocated += stat.st_blocks * 512
        record = {"monotonic_ns": str(self.clock()), "capacity_bytes": capacity, "available_bytes": available,
                  "allocated_bytes": allocated, "active": self.active, "synthetic": self.synthetic}
        self.samples.append(record)
        if self.journal is not None:
            self.journal.write(encoded(record))
            self.journal.flush()
        if len(self.samples) > spec["max_samples"]:
            raise ValueError("PressureSampleBound")
        return record

    def activate(self, *, observation: Callable[[], Any] | None = None) -> dict[str, Any]:
        if self.active or self.started_ns is not None:
            raise ValueError("PressureAllocationNotRetryable")
        self.started_ns = self.clock()
        path = self.output / "reserved-blocks.bin"
        try:
            self.output.mkdir(mode=0o700)
            with path.open("xb", buffering=0) as stream:
                stat = os.fstat(stream.fileno())
                self.files.append({"path": str(path), "device": stat.st_dev, "inode": stat.st_ino})
                remaining = self.specification["allocation_bytes"]
                block = bytes([0xA7]) * self.specification["chunk_bytes"]
                while remaining:
                    if self.clock() - self.started_ns > self.specification["timeout_ns"]:
                        raise ValueError("PressureAllocationDeadline")
                    # Conservatively check the full safety reserve before each write.
                    amount = min(len(block), remaining)
                    self.measure(upcoming_bytes=amount)
                    if observation is not None:
                        observation()
                    written = stream.write(block[:amount])
                    if written != amount:
                        raise ValueError("PressureShortWrite")
                    remaining -= written
                if observation is not None:
                    observation()
                os.fsync(stream.fileno())
                if observation is not None:
                    observation()  # A long fsync honestly invalidates the RSS gap.
            self.active = True
            observed = self.measure()
            if observed["allocated_bytes"] < self.specification["allocation_bytes"]:
                raise ValueError("NonSparseAllocatedPressureRequired")
            return {"phase": "pressure", "status": "verified", "allocation_started_ns": str(self.started_ns),
                    "observation": observed, "physical_write_bytes": None}
        except Exception as error:
            self.failure = type(error).__name__
            raise

    def checkpoint(self) -> dict[str, Any]:
        if not self.active or self.failure is not None:
            raise ValueError("SustainedPressureRequired")
        try:
            observed = self.measure()
            if observed["allocated_bytes"] < self.specification["allocation_bytes"]:
                raise ValueError("PressureAllocationLost")
            return observed
        except Exception as error:
            self.failure = self.failure or type(error).__name__
            raise

    def close(self) -> dict[str, Any]:
        if self.cleanup_result is not None:
            return self.cleanup_result
        failures = []
        for item in self.files:
            path = Path(item["path"])
            try:
                stat = path.lstat()
                if path.is_symlink() or (stat.st_dev, stat.st_ino) != (item["device"], item["inode"]):
                    raise ValueError("PressureCleanupIdentityMismatch")
                path.unlink()
            except Exception as error:
                failures.append(type(error).__name__)
        if self.output.exists() and not failures:
            try:
                self.output.rmdir()
                descriptor = os.open(self.root, os.O_RDONLY)
                try:
                    os.fsync(descriptor)
                finally:
                    os.close(descriptor)
            except Exception as error:
                failures.append(type(error).__name__)
        self.active = False
        journal_binding = None
        if self.journal is not None:
            try:
                self.journal.flush()
                os.fsync(self.journal.fileno())
                self.journal.close()
                journal_binding = binding(Path(self.journal.name))
            except Exception as error:
                failures.append(type(error).__name__)
        self.cleanup_result = {"cleanup_complete": not failures, "cleanup_errors": failures,
                               "failure": self.failure, "sample_count": len(self.samples), "samples": journal_binding, "synthetic": self.synthetic}
        return self.cleanup_result
