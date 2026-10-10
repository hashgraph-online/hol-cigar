"""Registered paired execution; publication/isolation authentication is external.

Development execution is descriptive and never acceptance-qualified. Acceptance
requires an independently supplied admission verifier, unavailable at this CLI.
No registration boolean, version string, or inventory hash authenticates a host.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import platform
import sys
import time
import subprocess
import importlib
from types import SimpleNamespace
from typing import Any, Callable, cast

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from durable_acceptance import MAX_RUNTIME_FILE, binding, canonical, decode, inventory, strict_binding, strict_record, verify_registration, write
from durable_acceptance_fixture import encoded
from durable_acceptance_phases import SCHEDULE, STDIO_COMPACT_SCHEDULE as COMPACT_SCHEDULE
from durable_acceptance_resources import integer
from durable_update_ownership import control_encoded, read_control, run_actor, validate_birth
from durable_acceptance_rules import EXECUTION_SCHEMA, STDIO_COMPACT_EXECUTION_SCHEMA as COMPACT_EXECUTION_SCHEMA, analysis_policy, emit_rules, rule_body, validate_rules

from durable_acceptance_checkpoint_contract import (CHECKPOINT_EXECUTION_SCHEMA, CHECKPOINT_SPECIFICATION_SCHEMA, COMBINED_EXECUTION_SCHEMA, COMBINED_SPECIFICATION_SCHEMA, manifest_storage_contract, storage_contract, require_compactor_storage_contract)

SCHEMA = EXECUTION_SCHEMA
SOURCES = ("durable_acceptance_controller.py", "durable_acceptance_resources.py", "durable_acceptance_phases.py", "compact_workflow_observer.py", "durable_acceptance_checkpoint_contract.mjs")


def development_exit_code(result: dict[str, Any]) -> int:
    """Only a completed descriptive run exits zero; this confers no acceptance."""
    return 0 if (
        result.get("status") == "requires-independent-reduction"
        and result.get("inputs_stable") is True
    ) else 1


def execute_development_cli(registration: Path, output: Path) -> None:
    raise SystemExit(development_exit_code(run_execution(registration, output)))


def darwin_text_encoding() -> str:
    """Public UID-derived CF startup field; never selects admission authority."""
    if sys.platform != "darwin":
        raise ValueError("DarwinStartupEnvironmentPlatformRequired")
    return f"0x{os.getuid():X}:0x0:0x0"


FRESH_ENVIRONMENT_PROFILE = "cigar.owned-execution-environment.v2"
FRESH_ENVIRONMENT_FIELD = "CIGAR_STUDY_ENVIRONMENT_PROFILE"
FRESH_PRIVATE_DIRECTORY_FIELD = "CIGAR_STUDY_PRIVATE_DIRECTORY"


def fresh_execution_environment(private_directory: Path, temporary_directory: Path,
                                artifact_root: Path) -> dict[str, str]:
    """Construct a fresh bound environment; never reuse or alter a legacy record."""
    if sys.platform not in {"darwin", "linux"}:
        raise ValueError("FreshExecutionEnvironmentPlatformRequired")
    value = {FRESH_ENVIRONMENT_FIELD: FRESH_ENVIRONMENT_PROFILE,
             FRESH_PRIVATE_DIRECTORY_FIELD: str(private_directory), "TMPDIR": str(temporary_directory),
             "PATH": "/usr/bin:/bin", "PYTHONDONTWRITEBYTECODE": "1", "LANG": "C", "LC_ALL": "C",
             "PYTHONHASHSEED": "0", "PYTHONCOERCECLOCALE": "0", "PYTHONUTF8": "1"}
    if sys.platform == "darwin":
        value["__CF_USER_TEXT_ENCODING"] = darwin_text_encoding()
    _fresh_execution_environment(value, artifact_root, actual=False)
    return value


def _fresh_execution_environment(value: dict[str, Any], artifact_root: Path, *, actual: bool) -> None:
    required = {FRESH_ENVIRONMENT_FIELD, FRESH_PRIVATE_DIRECTORY_FIELD, "TMPDIR", "PATH",
                "PYTHONDONTWRITEBYTECODE", "LANG", "LC_ALL", "PYTHONHASHSEED", "PYTHONCOERCECLOCALE", "PYTHONUTF8"}
    startup_field = "__CF_USER_TEXT_ENCODING"
    includes_startup = startup_field in value
    strict_record(value, required | ({startup_field} if includes_startup else set()), "ClosedExecutionEnvironmentRequired")
    if value[FRESH_ENVIRONMENT_FIELD] != FRESH_ENVIRONMENT_PROFILE:
        raise ValueError("FreshExecutionEnvironmentVersionRequired")
    if type(actual) is not bool or any(type(item) is not str or not item or len(item) > 4096 or "\x00" in item for item in value.values()):
        raise ValueError("BoundedExecutionEnvironmentRequired")
    if includes_startup and value[startup_field] != darwin_text_encoding():
        raise ValueError("RegisteredDarwinStartupEnvironmentRequired")
    if value["PATH"] != "/usr/bin:/bin" or value["PYTHONDONTWRITEBYTECODE"] != "1" or value["PYTHONHASHSEED"] != "0" or value["LANG"] != "C" or value["LC_ALL"] != "C" or value["PYTHONCOERCECLOCALE"] != "0" or value["PYTHONUTF8"] != "1":
        raise ValueError("RegisteredDeterministicEnvironmentRequired")
    root = canonical(artifact_root, directory=True)
    for key in (FRESH_PRIVATE_DIRECTORY_FIELD, "TMPDIR"):
        selected = canonical(Path(value[key]), directory=True)
        if not selected.is_relative_to(root) or selected == root:
            raise ValueError("PrivateExecutionEnvironmentDirectoryRequired")
        metadata = selected.stat()
        if metadata.st_uid != os.getuid() or metadata.st_mode & 0o777 != 0o700:
            raise ValueError("OwnedPrivateExecutionEnvironmentDirectoryRequired")
    if actual and dict(os.environ) != value:
        raise ValueError("InheritedExecutionEnvironmentMismatch")


def execution_environment(value: dict[str, Any], artifact_root: Path, *, actual: bool) -> None:
    """Require a preregistered clean inherited environment, without reading credentials."""
    if FRESH_ENVIRONMENT_FIELD in value:
        _fresh_execution_environment(value, artifact_root, actual=actual)
        return
    required = {"HOME", "TMPDIR", "PATH", "PYTHONDONTWRITEBYTECODE", "LANG", "LC_ALL", "PYTHONHASHSEED", "PYTHONCOERCECLOCALE", "PYTHONUTF8"}
    startup_field = "__CF_USER_TEXT_ENCODING"
    includes_startup = startup_field in value
    strict_record(value, required | ({startup_field} if includes_startup else set()), "ClosedExecutionEnvironmentRequired")
    if includes_startup and value[startup_field] != darwin_text_encoding():
        raise ValueError("RegisteredDarwinStartupEnvironmentRequired")
    if any(type(item) is not str or not item or len(item) > 4096 or "\x00" in item for item in value.values()):
        raise ValueError("BoundedExecutionEnvironmentRequired")
    if value["PYTHONDONTWRITEBYTECODE"] != "1" or value["PYTHONHASHSEED"] != "0" or value["LANG"] != "C" or value["LC_ALL"] != "C" or value["PYTHONCOERCECLOCALE"] != "0" or value["PYTHONUTF8"] != "1":
        raise ValueError("RegisteredDeterministicEnvironmentRequired")
    for key in ("HOME", "TMPDIR"):
        selected = canonical(Path(value[key]), directory=True)
        if not selected.is_relative_to(artifact_root) or selected == artifact_root:
            raise ValueError("PrivateExecutionEnvironmentDirectoryRequired")
    if actual and dict(os.environ) != value:
        raise ValueError("InheritedExecutionEnvironmentMismatch")


def runtime_sources() -> list[Path]:
    # One invocation-local walk of the combined original roots. Every call reads
    # and parses the complete closure freshly; no source body or digest survives.
    from durable_acceptance import SOURCES as preparation_roots, source_names
    root = Path(__file__).resolve().parent
    paths = [root / name for name in source_names((*preparation_roots, *SOURCES))]
    for path in paths:
        canonical(path)
    return paths

def lease_evidence(manifest: dict[str, Any], authentication: Callable[[dict[str, Any], dict[str, Any]], bool] | None = None) -> bool:
    host = bound_json(manifest["host_evidence"], 64 * 1024)
    fields = {"schema", "platform", "machine", "boot_identity", "start_monotonic_ns", "expiry_monotonic_ns", "isolation_evidence"}
    version = host.get("schema")
    strict_record(host, fields | ({"boot_identity_kind"} if version == "cigar.isolated-host-observation.v2" else set()), "ClosedHostObservationRequired")
    if host["platform"] != sys.platform or host["machine"] != platform.machine():
        raise ValueError("RegisteredHostEpochMismatch")
    if version == "cigar.isolated-host-observation.v1":
        # Historical registrations remain bound to their original byte formula.
        observed_boot = boot_identity()
    elif version == "cigar.isolated-host-observation.v2" and sys.platform == "darwin" and host["boot_identity_kind"] == "darwin-kern.bootsessionuuid.v1":
        observed_boot = stable_darwin_boot_identity()
    else:
        raise ValueError("RegisteredHostEpochMismatch")
    if host["platform"] != sys.platform or host["machine"] != platform.machine() or host["boot_identity"] != observed_boot:
        raise ValueError("RegisteredHostEpochMismatch")
    if not all(integer(host[key], 1, 2**63 - 1) for key in ("start_monotonic_ns", "expiry_monotonic_ns")) or not host["start_monotonic_ns"] <= time.monotonic_ns() < host["expiry_monotonic_ns"]:
        raise ValueError("HostObservationExpired")
    bound_json(host["isolation_evidence"], 64 * 1024)
    artifacts = bound_json(manifest["artifact_evidence"], 64 * 1024)
    strict_record(artifacts, {"schema", "platform", "worker_bindings", "sdk_inventory_sha256", "start_monotonic_ns", "expiry_monotonic_ns", "publisher_evidence"}, "ClosedArtifactLeaseRequired")
    if artifacts["schema"] != "cigar.artifact-admission-lease.v1" or artifacts["platform"] != sys.platform or not all(integer(artifacts[key], 1, 2**63 - 1) for key in ("start_monotonic_ns", "expiry_monotonic_ns")) or not artifacts["start_monotonic_ns"] <= time.monotonic_ns() < artifacts["expiry_monotonic_ns"]:
        raise ValueError("ArtifactAdmissionLeaseExpired")
    if encoded(artifacts["worker_bindings"]) != encoded({variant: item["worker"] for variant, item in manifest["inventory"]["variants"].items()}) or artifacts["sdk_inventory_sha256"] != hashlib.sha256(encoded(manifest["inventory"])).hexdigest():
        raise ValueError("ArtifactAdmissionIdentityMismatch")
    bound_json(artifacts["publisher_evidence"], 64 * 1024)
    authenticated = authentication is not None and authentication(host, artifacts) is True
    if manifest["mode"] == "acceptance" and not authenticated:
        raise ValueError("AcceptanceAuthenticationUnavailable")
    return authenticated


def bound_json(record: dict[str, Any], maximum: int) -> dict[str, Any]:
    strict_binding(record)
    path = canonical(Path(record["path"]))
    if record["bytes"] > maximum or binding(path) != record:
        raise ValueError("ExecutionEvidenceBindingMismatch")
    value: dict[str, Any] = decode(path.read_bytes(), maximum=maximum)
    return value


def required_growth(profile: str, maximum_database_bytes: int) -> dict[str, int]:
    if profile not in (SCHEDULE, COMPACT_SCHEDULE) or not integer(maximum_database_bytes, 4096, 1024**3):
        raise ValueError("BoundedGrowthProfileRequired")
    compact = profile == COMPACT_SCHEDULE
    auxiliary = (43 * (16 * 1024**2 + 128 * 1024 + 16 * 1024)
                 + 4 * 1024**2 + 32 * 1024**2) if compact else 0
    return {"live": 256 * maximum_database_bytes * (5 if compact else 3),
            "artifacts": 256 * ((45 if compact else 42) * maximum_database_bytes + auxiliary),
            "database_copies_per_case": 45 if compact else 42, "auxiliary_bytes_per_case": auxiliary}


def verify_growth(specification: dict[str, Any], profile: str) -> None:
    growth = required_growth(profile, specification["store_max_database_bytes"])
    live = specification["pressure"]["specification"]["remaining_growth_bytes"]
    artifacts = specification["artifact_volume"]["retained_growth_bytes"]
    if not integer(live, growth["live"], 2**63 - 1) or not integer(artifacts, growth["artifacts"], 2**63 - 1):
        raise ValueError("RegisteredRetainedEvidenceGrowthRequired")


def prepare_execution(specification_path: Path, output: Path, *, original_checkpoint_bytes: int | None = None) -> dict[str, Any]:
    """Emit a prospectively rule-bound v3 plan, without launch or authentication."""
    spec = decode(canonical(specification_path).read_bytes(), maximum=1024 * 1024)
    compact = spec.get("schedule_profile") == COMPACT_SCHEDULE
    combined = spec.get("schema") == COMBINED_SPECIFICATION_SCHEMA
    checkpoint = spec.get("schema") in (CHECKPOINT_SPECIFICATION_SCHEMA, COMBINED_SPECIFICATION_SCHEMA)
    strict_record(spec, {"mode", "prepared", "bindings", "host_evidence", "artifact_evidence", "observer", "pressure", "artifact_volume", "store_max_database_bytes", "environment"} | ({"schedule_profile", "compactor"} if compact else set()) | ({"schema", "store_max_checkpoint_bytes"} if checkpoint else set()), "ClosedExecutionSpecificationRequired")
    registered_storage = storage_contract(spec["store_max_database_bytes"], spec["store_max_checkpoint_bytes"]) if checkpoint else None
    if combined and not compact:
        raise ValueError("CombinedCheckpointCompactionProfileRequired")
    if combined:
        assert registered_storage is not None
        require_compactor_storage_contract(spec["compactor"], registered_storage)
    if checkpoint and compact and not combined:
        raise ValueError("CheckpointContractCompactionNotYetSupported")
    if checkpoint and original_checkpoint_bytes is not None:
        raise ValueError("CheckpointContractCannotMixLegacyPreflight")
    if original_checkpoint_bytes is not None:
        from durable_acceptance_storage_budget import validate_original_storage_budget
        validate_original_storage_budget(spec["store_max_database_bytes"], original_checkpoint_bytes)
    if compact:
        from durable_acceptance_compaction import admit_compactor
        admit_compactor(spec["compactor"], spec["store_max_database_bytes"])
        verify_growth(spec, COMPACT_SCHEDULE)
    prepared = bound_json(spec["prepared"], 4 * 1024 * 1024)
    if encoded(verify_registration(Path(spec["prepared"]["path"]).parent)) != encoded(prepared):
        raise ValueError("PreparedRegistrationChanged")
    if output.exists() or output.is_symlink() or not output.is_absolute() or output.parent.resolve(strict=True) != output.parent:
        raise ValueError("FreshExecutionRegistrationRequired")
    observed = inventory(bound_json(spec["bindings"], 1024 * 1024))
    if compact and encoded(spec["compactor"]["worker"]) != encoded(observed["variants"]["candidate"]["worker"]):
        raise ValueError("MatchedCandidateCompactorRequired")
    if encoded(observed) != encoded(prepared["sdk_runtime_inventory"]):
        raise ValueError("ExecutionSdkMembershipChanged")
    protected = [Path(__file__).resolve().parents[1], Path(spec["prepared"]["path"]).parent]
    protected.extend(Path(item[runtime]["root"]) for item in observed["variants"].values() for runtime in ("python", "node"))
    if any(output.is_relative_to(item) for item in protected):
        raise ValueError("ExecutionRegistrationInsideProtectedInputs")
    artifact_root = Path(spec["artifact_volume"]["root"])
    execution_environment(spec["environment"], canonical(artifact_root, directory=True), actual=False)
    store_root = Path(spec["pressure"]["specification"]["root"])
    cases = [{"prepared_config": item["config"], "output": str(artifact_root / f"case-{index:03d}"), "store_directory": str(store_root / f"case-{index:03d}"), "pressure_output": str(store_root / f"pressure-{index:03d}")} for index, item in enumerate(prepared["cases"])]
    if compact:
        for index, case in enumerate(cases):
            case["compacted_store_directory"] = str(store_root / f"compacted-{index:03d}")
    profile = COMPACT_SCHEDULE if compact else SCHEDULE
    manifest = {**spec, "schema": COMBINED_EXECUTION_SCHEMA if combined else CHECKPOINT_EXECUTION_SCHEMA if checkpoint else COMPACT_EXECUTION_SCHEMA if compact else SCHEMA, "schedule_profile": profile, "inventory": observed, "sources": [binding(path) for path in runtime_sources()], "cases": cases, "actor_timeout_seconds": 300, "guardian_timeout_seconds": 310}
    rule_body(spec["prepared"], prepared, manifest["sources"], profile=profile, compactor=spec.get("compactor"), registered_storage=registered_storage)
    body = encoded(manifest)
    if len(body) > 4 * 1024 * 1024:
        raise ValueError("ExecutionRegistrationBound")
    # This directory and immutable manifest are the only preparation effects.
    output.mkdir(mode=0o700)
    manifest["analysis_rules"], manifest["analysis_rules_identity"] = emit_rules(output / "analysis-rules.json", spec["prepared"], prepared, manifest["sources"], profile=profile, compactor=spec.get("compactor"), registered_storage=registered_storage)
    write(output / "registration.json", manifest, maximum=4 * 1024 * 1024)
    return manifest


def boot_identity() -> str:
    if sys.platform == "linux":
        return hashlib.sha256(Path("/proc/sys/kernel/random/boot_id").read_bytes()).hexdigest()
    if sys.platform == "darwin":
        # OS birth observations are libproc; this is only a host epoch bound.
        import ctypes
        library = ctypes.CDLL(None, use_errno=True)
        class Timeval(ctypes.Structure):
            _fields_ = [("seconds", ctypes.c_long), ("microseconds", ctypes.c_int)]
        value = Timeval()
        length = ctypes.c_size_t(ctypes.sizeof(value))
        library.sysctlbyname.argtypes = [ctypes.c_char_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_size_t), ctypes.c_void_p, ctypes.c_size_t]
        library.sysctlbyname.restype = ctypes.c_int
        if library.sysctlbyname(b"kern.boottime", ctypes.byref(value), ctypes.byref(length), None, 0) != 0 or length.value != ctypes.sizeof(value):
            raise ValueError("HostBootIdentityUnavailable")
        return hashlib.sha256(encoded(["darwin", value.seconds, value.microseconds])).hexdigest()
    raise ValueError("ExecutionPlatformUnsupported")


def darwin_boot_session_uuid() -> str:
    """Fresh public kernel session identity; no fallback to wall-clock boot time."""
    if sys.platform != "darwin":
        raise ValueError("DarwinBootSessionPlatformRequired")
    import ctypes
    import re
    try:
        library = ctypes.CDLL(None, use_errno=True)
    except OSError as error:
        raise ValueError("HostBootSessionUnavailable") from error
    library.sysctlbyname.argtypes = [ctypes.c_char_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_size_t), ctypes.c_void_p, ctypes.c_size_t]
    library.sysctlbyname.restype = ctypes.c_int
    buffer = ctypes.create_string_buffer(37)
    length = ctypes.c_size_t(37)
    ctypes.set_errno(0)
    if library.sysctlbyname(b"kern.bootsessionuuid", buffer, ctypes.byref(length), None, 0) != 0 or ctypes.get_errno() != 0 or length.value != 37:
        raise ValueError("HostBootSessionUnavailable")
    raw = bytes(buffer)
    if raw[-1:] != b"\x00" or re.fullmatch(rb"[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}", raw[:-1]) is None or raw[:-1] == b"00000000-0000-0000-0000-000000000000":
        raise ValueError("HostBootSessionMalformed")
    return raw[:-1].decode("ascii")


def stable_darwin_boot_identity() -> str:
    return hashlib.sha256(encoded(["darwin-kern.bootsessionuuid.v1", darwin_boot_session_uuid()])).hexdigest()


def fresh_host_observation(isolation_evidence: dict[str, Any], start_monotonic_ns: int, expiry_monotonic_ns: int) -> dict[str, Any]:
    """Construct a new observation; never upgrade or reinterpret a stored receipt."""
    strict_binding(isolation_evidence)
    if not integer(start_monotonic_ns, 1, 2**63 - 1) or not integer(expiry_monotonic_ns, 1, 2**63 - 1) or start_monotonic_ns >= expiry_monotonic_ns:
        raise ValueError("HostObservationWindowRequired")
    darwin = sys.platform == "darwin"
    result: dict[str, Any] = {"schema": "cigar.isolated-host-observation.v2" if darwin else "cigar.isolated-host-observation.v1", "platform": sys.platform, "machine": platform.machine(), "boot_identity": stable_darwin_boot_identity() if darwin else boot_identity(), "start_monotonic_ns": start_monotonic_ns, "expiry_monotonic_ns": expiry_monotonic_ns, "isolation_evidence": dict(isolation_evidence)}
    if darwin:
        result["boot_identity_kind"] = "darwin-kern.bootsessionuuid.v1"
    return result


def prepare_host_observation(specification: Path, output: Path) -> dict[str, Any]:
    """Publish one new, pinned observation; this does not authenticate isolation."""
    if not output.is_absolute():
        raise ValueError("PrivateFreshHostObservationOutputRequired")
    parent = canonical(output.parent, directory=True)
    if output.exists() or output.is_symlink():
        raise FileExistsError(output)
    spec_pin = binding(canonical(specification))
    spec = bound_json(spec_pin, 64 * 1024)
    strict_record(spec, {"schema", "isolation_evidence", "start_monotonic_ns", "expiry_monotonic_ns"}, "ClosedHostObservationSpecificationRequired")
    if spec["schema"] != "cigar.host-observation-specification.v1":
        raise ValueError("HostObservationSpecificationRequired")
    bound_json(spec["isolation_evidence"], 64 * 1024)
    if parent.stat().st_uid != os.getuid() or parent.stat().st_mode & 0o777 != 0o700 or output == specification or str(output) == spec["isolation_evidence"]["path"]:
        raise ValueError("PrivateFreshHostObservationOutputRequired")
    start, expiry = spec["start_monotonic_ns"], spec["expiry_monotonic_ns"]
    if not integer(start, 1, 2**63 - 1) or not integer(expiry, 1, 2**63 - 1) or not start <= time.monotonic_ns() < expiry:
        raise ValueError("HostObservationExpired")
    result = fresh_host_observation(spec["isolation_evidence"], spec["start_monotonic_ns"], spec["expiry_monotonic_ns"])
    if not start <= time.monotonic_ns() < expiry:
        raise ValueError("HostObservationExpired")
    bound_json(spec_pin, 64 * 1024)
    bound_json(spec["isolation_evidence"], 64 * 1024)
    write(output, result, maximum=64 * 1024)
    return result


def validate_volume(specification: dict[str, Any], *, protected: list[Path]) -> Path:
    # Admission only, no allocation, file creation, mount operation, or process launch.
    strict_record(specification, {"root", "device", "marker", "capacity_min_bytes", "capacity_max_bytes", "reserve_bytes", "retained_growth_bytes"}, "ClosedArtifactVolumeRequired")
    root = canonical(Path(specification["root"]), directory=True)
    if root == Path("/") or not root.is_mount() or root.stat().st_dev == root.parent.stat().st_dev or any(root.is_relative_to(item) or item.is_relative_to(root) for item in protected):
        raise ValueError("DedicatedExecutionVolumeRequired")
    if not integer(specification["device"], 0, 2**64 - 1) or root.stat().st_dev != specification["device"]:
        raise ValueError("ExecutionVolumeDeviceMismatch")
    marker = bound_json(specification["marker"], 4096)
    if Path(specification["marker"]["path"]).parent != root:
        raise ValueError("ExecutionMarkerOutsideVolume")
    strict_record(marker, {"schema", "exclusive", "purpose"}, "ClosedVolumeMarkerRequired")
    if marker != {"schema": "cigar.owned-pressure-volume.v1", "exclusive": True, "purpose": "durable-acceptance"} or marker["exclusive"] is not True:
        raise ValueError("ExecutionVolumeOwnershipRequired")
    for key in ("capacity_min_bytes", "capacity_max_bytes", "reserve_bytes", "retained_growth_bytes"):
        if not integer(specification[key], 1, 2**63 - 1):
            raise ValueError("PlainExecutionVolumeBoundsRequired")
    data = os.statvfs(root)
    capacity, available = data.f_blocks * data.f_frsize, data.f_bavail * data.f_frsize
    if not specification["capacity_min_bytes"] <= capacity <= specification["capacity_max_bytes"] or available < specification["reserve_bytes"] + specification["retained_growth_bytes"]:
        raise ValueError("ExecutionVolumeCapacityOrReserve")
    return root


def admit_execution(path: Path, *, authentication: Callable[[dict[str, Any], dict[str, Any]], bool] | None = None, fresh_paths: bool = True) -> dict[str, Any]:
    manifest = decode(canonical(path).read_bytes(), maximum=4 * 1024 * 1024)
    compact = manifest.get("schema") in (COMPACT_EXECUTION_SCHEMA, COMBINED_EXECUTION_SCHEMA)
    checkpoint = manifest.get("schema") in (CHECKPOINT_EXECUTION_SCHEMA, COMBINED_EXECUTION_SCHEMA)
    strict_record(manifest, {"schema", "mode", "schedule_profile", "prepared", "bindings", "inventory", "sources", "host_evidence", "artifact_evidence",
                             "observer", "pressure", "artifact_volume", "store_max_database_bytes", "environment", "cases", "actor_timeout_seconds", "guardian_timeout_seconds", "analysis_rules", "analysis_rules_identity"} | ({"compactor"} if compact else set()) | ({"store_max_checkpoint_bytes"} if checkpoint else set()), "ClosedExecutionRegistrationRequired")
    if manifest["schema"] not in (SCHEMA, COMPACT_EXECUTION_SCHEMA, CHECKPOINT_EXECUTION_SCHEMA, COMBINED_EXECUTION_SCHEMA) or manifest["mode"] not in ("development", "acceptance") or manifest["schedule_profile"] != (COMPACT_SCHEDULE if compact else SCHEDULE):
        raise ValueError("VersionedExecutionProfileRequired")
    manifest_storage_contract(manifest)
    if compact:
        from durable_acceptance_compaction import admit_compactor
        admit_compactor(manifest["compactor"], manifest["store_max_database_bytes"])
    if manifest["actor_timeout_seconds"] != 300 or type(manifest["actor_timeout_seconds"]) is not int or manifest["guardian_timeout_seconds"] != 310 or type(manifest["guardian_timeout_seconds"]) is not int:
        raise ValueError("RegisteredGuardianBoundsRequired")
    prepared = bound_json(manifest["prepared"], 4 * 1024 * 1024)
    validate_rules(manifest, prepared)
    if encoded(verify_registration(Path(manifest["prepared"]["path"]).parent)) != encoded(prepared):
        raise ValueError("PreparedRegistrationChanged")
    selected = bound_json(manifest["bindings"], 1024 * 1024)
    if encoded(inventory(selected)) != encoded(manifest["inventory"]) or encoded(prepared["sdk_runtime_inventory"]) != encoded(manifest["inventory"]):
        raise ValueError("ExecutionSdkMembershipChanged")
    if compact and encoded(manifest["compactor"]["worker"]) != encoded(manifest["inventory"]["variants"]["candidate"]["worker"]):
        raise ValueError("MatchedCandidateCompactorRequired")
    if type(manifest["sources"]) is not list or not 3 <= len(manifest["sources"]) <= 128:
        raise ValueError("BoundedExecutionSourcesRequired")
    names = set()
    for record in manifest["sources"]:
        strict_binding(record)
        if binding(Path(record["path"])) != record or Path(record["path"]).name in names:
            raise ValueError("ExecutionSourceChanged")
        names.add(Path(record["path"]).name)
    if [item["path"] for item in manifest["sources"]] != [str(item) for item in runtime_sources()]:
        raise ValueError("ExecutionSourceClosureMissing")
    authenticated = lease_evidence(manifest, authentication)
    protected = [Path(__file__).resolve().parents[1], Path(manifest["prepared"]["path"]).parent]
    protected.extend(Path(item[runtime]["root"]) for item in manifest["inventory"]["variants"].values() for runtime in ("python", "node"))
    protected.extend(Path(item["worker"]["path"]) for item in manifest["inventory"]["variants"].values())
    if compact:
        protected.append(Path(manifest["compactor"]["worker"]["path"]))
    artifact_root = validate_volume(manifest["artifact_volume"], protected=protected)
    execution_environment(manifest["environment"], artifact_root, actual=True)
    pressure = manifest["pressure"]
    strict_record(pressure, {"specification", "volume_evidence"}, "ClosedPressureRegistrationRequired")
    evidence = bound_json(pressure["volume_evidence"], 64 * 1024)
    # Evidence remains externally reviewable, not authenticated by its hash.
    if evidence.get("schema") != "cigar.dedicated-volume-observation.v1":
        raise ValueError("DedicatedVolumeObservationRequired")
    from durable_acceptance_phases import PressureVolume
    spec = pressure["specification"]
    volume = PressureVolume(spec, Path(spec["root"]) / "admission-only-never-created")
    if volume.root.stat().st_dev == artifact_root.stat().st_dev or any(volume.root.is_relative_to(item) or item.is_relative_to(volume.root) for item in protected):
        raise ValueError("IndependentArtifactAndPressureVolumesRequired")
    if not integer(manifest["store_max_database_bytes"], 4096, 1024**3):
        raise ValueError("BoundedLiveDatabaseRequired")
    # New-profile admission reserves auxiliary evidence as well as full DB copies.
    # Expectations retain the decoder's maximum, not a guessed typical fixture size.
    verify_growth(manifest, manifest["schedule_profile"])
    observer = manifest["observer"]
    strict_record(observer, {"interval_ns", "max_gap_ns", "max_records", "max_bytes"}, "ClosedObserverRegistrationRequired")
    if not integer(observer["interval_ns"], 1_000_000, 1_000_000_000) or not integer(observer["max_gap_ns"], observer["interval_ns"], 5_000_000_000) or not integer(observer["max_records"], 1, 100000) or not integer(observer["max_bytes"], 1024, 32 * 1024 * 1024):
        raise ValueError("BoundedObserverRegistrationRequired")
    allocation_samples = (spec["allocation_bytes"] + spec["chunk_bytes"] - 1) // spec["chunk_bytes"]
    cadence_samples = (310_000_000_000 + observer["interval_ns"] - 1) // observer["interval_ns"]
    if observer["max_records"] < cadence_samples + allocation_samples + 1024 or spec["max_samples"] < cadence_samples + allocation_samples + 128:
        raise ValueError("RegisteredObservationBudgetTooSmall")
    if type(manifest["cases"]) is not list or len(manifest["cases"]) != 256:
        raise ValueError("CompleteExecutionCaseMatrixRequired")
    for index, (case, original) in enumerate(zip(manifest["cases"], prepared["cases"], strict=True)):
        strict_record(case, {"prepared_config", "output", "store_directory", "pressure_output"} | ({"compacted_store_directory"} if compact else set()), "ClosedExecutionCaseRequired")
        strict_binding(case["prepared_config"])
        if encoded(case["prepared_config"]) != encoded(original["config"]):
            raise ValueError("ExecutionCaseOrderMismatch")
        for key, parent in (("output", artifact_root), ("store_directory", volume.root), ("pressure_output", volume.root)):
            expected = parent / (f"case-{index:03d}" if key != "pressure_output" else f"pressure-{index:03d}")
            if type(case[key]) is not str or Path(case[key]) != expected or expected.is_symlink() or (fresh_paths and expected.exists()):
                raise ValueError("FreshFiniteExecutionPathsRequired")
        if compact and (type(case["compacted_store_directory"]) is not str or Path(case["compacted_store_directory"]) != volume.root / f"compacted-{index:03d}" or Path(case["compacted_store_directory"]).is_symlink() or (fresh_paths and Path(case["compacted_store_directory"]).exists())):
            raise ValueError("FreshFiniteCompactedStoreRequired")
    return {**manifest, "authentication_verified": authenticated, "acceptance_eligible": manifest["mode"] == "acceptance" and authenticated}


def execution_case(path: Path, case_binding: dict[str, Any]) -> dict[str, Any]:
    # Protocol children must not require every *other* already-created case path fresh.
    manifest = admit_execution(path, fresh_paths=False)
    candidates = [item for item in manifest["cases"] if encoded(item["prepared_config"]) == encoded(case_binding)]
    if len(candidates) != 1 or manifest["schema"] not in (SCHEMA, COMPACT_EXECUTION_SCHEMA, CHECKPOINT_EXECUTION_SCHEMA, COMBINED_EXECUTION_SCHEMA) or manifest["schedule_profile"] not in (SCHEDULE, COMPACT_SCHEDULE):
        raise ValueError("RegisteredExecutionCaseRequired")
    config = bound_json(case_binding, 16 * 1024)
    selected = manifest["inventory"]["variants"][config["variant"]]
    return {**candidates[0], "schedule_profile": manifest["schedule_profile"], **({"compactor": manifest["compactor"]} if manifest["schema"] in (COMPACT_EXECUTION_SCHEMA, COMBINED_EXECUTION_SCHEMA) else {}), "execution_registration": binding(path), "observer": manifest["observer"], "pressure": manifest["pressure"], "store_max_database_bytes": manifest["store_max_database_bytes"], **({"schema": manifest["schema"], "store_max_checkpoint_bytes": manifest["store_max_checkpoint_bytes"]} if manifest["schema"] in (CHECKPOINT_EXECUTION_SCHEMA, COMBINED_EXECUTION_SCHEMA) else {}),
            "runtime_bindings": {runtime: manifest["inventory"]["runtimes"][runtime]["resolved"] for runtime in ("python", "node")},
            "sdk_roots": {runtime: selected[runtime]["root"] for runtime in ("python", "node")}}


def run_execution(path: Path, output: Path, *, authentication: Callable[[dict[str, Any], dict[str, Any]], bool] | None = None,
                  actor_gate: Any = None, resource_gate: Any = None, protocol_gate: Any = None,
                  native_gate: Any = None, study_session: Any = None) -> dict[str, Any]:
    if study_session is not None:
        from provider_study_resource import RootAuthenticatedStudySession, RootStudySession
        if type(study_session) not in (RootStudySession, RootAuthenticatedStudySession) or any(route is not None for route in (actor_gate, resource_gate, protocol_gate, native_gate)):
            raise ValueError("RootStudyExclusiveSessionRequired")
    if native_gate is not None:
        if resource_gate is not None or protocol_gate is not None:
            raise ValueError("OneDiagnosticRoleRouteRequired")
        if actor_gate is None:
            raise ValueError("PreviouslyRootAdmittedActorRouteRequired")
        return run_native_diagnostic(path, output, actor_gate=actor_gate, native_gate=native_gate)
    if protocol_gate is not None and actor_gate is None:
        raise ValueError("PreviouslyRootAdmittedActorRouteRequired")
    if resource_gate is not None:
        if actor_gate is not None:
            raise ValueError("OneDiagnosticRoleRouteRequired")
        return run_resource_diagnostic(path, output, resource_gate=resource_gate)
    if actor_gate is not None:
        from provider_actor_gate import ActorGateLedger
        if type(actor_gate) is not ActorGateLedger:
            raise ValueError("RootOwnedActorGateLedgerRequired")
        gate: ActorGateLedger = actor_gate
        registered = bound_json(gate.registration, 64 * 1024)
        if canonical(path) != Path(gate.registration["path"]):
            raise ValueError("RootActorDiagnosticRegistrationMismatch")
        strict_record(registered, {"schema", "command", "payload", "case", "inventories"}, "ClosedActorDiagnosticRequired")
        if protocol_gate is not None:
            from provider_protocol_exchange import RootProtocolRoute
            from provider_node_protocol_route import RootNodeProtocolRoute
            if type(protocol_gate) not in (RootProtocolRoute, RootNodeProtocolRoute) or protocol_gate.ledger is not gate:
                raise ValueError("RootOwnedProtocolRouteRequired")
        if registered["schema"] != ("cigar.signed-protocol-diagnostic.v1" if protocol_gate is not None else "cigar.signed-actor-diagnostic.v1"):
            raise ValueError("ActorOnlyDiagnosticProfileRequired")
        if output.exists() or output.is_symlink() or output.parent.resolve(strict=True) != output.parent:
            raise ValueError("FreshActorDiagnosticOutputRequired")
        output.mkdir(mode=0o700)
        def before_work(birth: dict[str, Any], end: float) -> dict[str, Any]:
            return gate.authorize_actor(birth, case=registered["case"], inventories=registered["inventories"], end=end)
        protocol_error = None
        payload = registered["payload"]
        if protocol_gate is not None and type(protocol_gate).__name__ == "RootNodeProtocolRoute":
            if "root_registration" in payload:
                raise ValueError("ActorSuppliedRootRegistrationRefused")
            payload = {**payload, "root_registration": gate.registration}
        try:
            owned = run_actor(registered["command"], encoded(payload), output,
                timeout=300, stdout_limit=4 * 1024 * 1024, stderr_limit=1024 * 1024, before_work=before_work,
                on_reserved=None if protocol_gate is None else protocol_gate.reserve)
        finally:
            if protocol_gate is not None:
                try:
                    protocol_gate.finish()
                except Exception as error:
                    protocol_error = type(error).__name__ + ":" + str(error)[:256]
        result = {"schema": "cigar.signed-protocol-diagnostic-result.v1" if protocol_gate is not None else "cigar.signed-actor-diagnostic-result.v1", "registration": gate.registration,
            "ownership": binding(output / "actor-ownership.json"), "completed": owned["complete"] and protocol_error is None and (protocol_gate is None or not protocol_gate.errors),
            "acceptance_authenticated": False, "numeric_acceptance": False, "release_qualified": False}
        if protocol_gate is not None:
            result["protocol_finish_error"] = protocol_error
            try:
                result["protocol_evidence"] = protocol_gate.retain(output)
            except Exception as error:
                result["protocol_evidence_error"] = type(error).__name__ + ":" + str(error)[:256]
                result["completed"] = False
        write(output / "diagnostic-result.json", result)
        return result
    manifest = admit_execution(path, authentication=authentication)
    if study_session is not None:
        study_session.bind_execution(path, manifest)
    if manifest["mode"] == "acceptance":
        # Parent callbacks cannot authenticate independent child processes.
        raise ValueError("AcceptanceChildAuthenticationUnavailable")
    if output != Path(manifest["artifact_volume"]["root"]) / "controller-receipts" or output.exists() or output.is_symlink() or not output.is_absolute() or output.parent.resolve(strict=True) != output.parent:
        raise ValueError("FreshControllerOutputRequired")
    output.mkdir(mode=0o700)
    _, policy_hash = analysis_policy(manifest["schedule_profile"])
    raw: dict[str, Any] = {"schema": "cigar.acceptance-controller-result.v5" if manifest["schema"] in (COMPACT_EXECUTION_SCHEMA, COMBINED_EXECUTION_SCHEMA) else "cigar.acceptance-controller-result.v3", "analysis_rules_sha256": policy_hash, "analysis_rules": manifest["analysis_rules"], "cases": [], "status": "error", "release_qualified": False,
                           "performance_qualified": False, "acceptance_eligible": manifest["acceptance_eligible"], "authentication_verified": manifest["authentication_verified"]}
    primary = None
    study_primary: BaseException | None = None
    try:
        for case_index, case in enumerate(manifest["cases"]):
            validate_rules(manifest, bound_json(manifest["prepared"], 4 * 1024 * 1024))
            lease_evidence(manifest, authentication)
            protected = [Path(__file__).resolve().parents[1], Path(manifest["prepared"]["path"]).parent]
            protected.extend(Path(item[runtime]["root"]) for item in manifest["inventory"]["variants"].values() for runtime in ("python", "node"))
            validate_volume(manifest["artifact_volume"], protected=protected)
            from durable_acceptance_phases import PressureVolume
            PressureVolume(manifest["pressure"]["specification"], Path(case["pressure_output"]))
            # Membership and source identities are freshly recomputed, not cached lists.
            if encoded(inventory(bound_json(manifest["bindings"], 1024 * 1024))) != encoded(manifest["inventory"]):
                raise ValueError("ExecutionInputMembershipDrift")
            for record in manifest["sources"]:
                if binding(Path(record["path"])) != record:
                    raise ValueError("ExecutionSourceDrift")
            config = bound_json(case["prepared_config"], 16 * 1024)
            runtime = config["runtime"]
            directory = Path(case["output"])
            directory.mkdir(mode=0o700)
            source_name = "durable_acceptance_actor.py" if runtime == "python" else "durable_acceptance_actor.mjs"
            source = next(item for item in manifest["sources"] if Path(item["path"]).name == source_name)
            protocol = next(item for item in manifest["sources"] if Path(item["path"]).name == "durable_acceptance_protocol.py")
            argv = [manifest["inventory"]["runtimes"][runtime]["resolved"]["path"]]
            if runtime == "python":
                argv += ["-I", "-B"]
            argv.append(source["path"])
            if runtime == "node":
                bootstrap = manifest["inventory"]["runtimes"]["python"]["resolved"]
                argv += ["--snapshot-bootstrap", bootstrap["path"], bootstrap["sha256"], str(bootstrap["bytes"])]
            envelope = {"schema": "cigar.acceptance-actor-envelope.v2", "registered_case": case["prepared_config"]["path"], "registered_case_binding": case["prepared_config"], "output": case["output"],
                        "snapshot_python": manifest["inventory"]["runtimes"]["python"]["resolved"]["path"], "protocol_sha256": protocol["sha256"], "execution_registration": binding(path)}
            row: dict[str, Any] = {"case": case["prepared_config"], "status": "pending"}
            raw["cases"].append(row)
            study_case = None
            if study_session is not None:
                study_case = study_session.prepare_case(index=case_index, case=case, command=argv,
                    python=manifest["inventory"]["runtimes"]["python"]["resolved"],
                    source_pins=manifest["sources"], runtime=runtime)
                if runtime == "node":
                    assert study_case.bootstrap_binding is not None
                    envelope = {**envelope, "schema": "cigar.acceptance-actor-envelope.v4", "study_resource_binding": study_case.bootstrap_binding}
                else:
                    envelope = {**envelope, "schema": "cigar.acceptance-actor-envelope.v3", "study_resource": study_case.bootstrap}
            case_primary: BaseException | None = None
            study_owned: dict[str, Any] | None = None
            try:
                study_owned = run_actor(argv, encoded(envelope), directory, timeout=300,
                    stdout_limit=4 * 1024 * 1024, stderr_limit=1024 * 1024,
                    before_work=None if study_case is None else study_case.authorize_actor,
                    on_reserved=None if study_case is None else study_case.reserve,
                    cancellation_event=None if study_case is None else study_case.actor_cancellation)
            except BaseException as error:
                case_primary = error
                raise
            finally:
                if study_case is not None:
                    secondary: list[str] = []
                    # Bind genuine original artifacts even when admission/cleanup failed.
                    try:
                        ownership_path = directory / "actor-ownership.json"
                        if ownership_path.exists():
                            row["ownership"] = binding(ownership_path)
                        raw_path = directory / "raw.json"
                        if raw_path.exists():
                            row["actor"] = binding(raw_path)
                        if study_owned is not None:
                            row.update(status="terminal", cleanup_complete=study_owned["cleanup_complete"],
                                       actor_returncode=study_owned["actor_returncode"])
                    except BaseException as error:
                        secondary.append(type(error).__name__ + ":" + str(error)[:128])
                    try:
                        study_case.finish()
                    except BaseException as error:
                        secondary.append(type(error).__name__ + ":" + str(error)[:128])
                    try:
                        row["study_role_evidence"] = study_case.retain(directory)
                    except BaseException as error:
                        secondary.append(type(error).__name__ + ":" + str(error)[:128])
                    row["study_secondary_errors"] = secondary
                    if case_primary is not None:
                        row["study_primary_error"] = type(case_primary).__name__ + ":" + str(case_primary)[:128]
                    if secondary and case_primary is None:
                        raise ValueError("RootStudyCaseRetentionOrCleanupFailure")
                    if study_case.errors and case_primary is None:
                        raise ValueError("RootStudyMonitorAdmissionFailed")
            if study_owned is None:
                raise ValueError("OriginalActorOwnershipResultRequired")
            row.update(status="terminal", ownership=binding(directory / "actor-ownership.json"), cleanup_complete=study_owned["cleanup_complete"], actor_returncode=study_owned["actor_returncode"])
            if not study_owned["cleanup_complete"] or not study_owned["complete"]:
                raise ValueError("ActorOrCleanupFailure")
            actor = decode((directory / "raw.json").read_bytes(), maximum=4 * 1024 * 1024)
            row["actor"] = binding(directory / "raw.json")
            row["resources"] = join_resource_terminals(directory, actor, study_owned, manifest["inventory"]["runtimes"][runtime]["resolved"])
            row["summary"] = execution_summary(actor)
            if actor["status"] != "ok":
                raise ValueError("ActorEvidenceFailure")
        raw["status"] = "requires-independent-reduction"
        raw["development_execution_completed"] = True
    except BaseException as error:
        if study_session is None and not isinstance(error, Exception):
            raise
        if study_session is not None:
            study_primary = error
        primary = type(error).__name__
        raw["primary_error_class"] = primary
    finally:
        try:
            stable = encoded(inventory(bound_json(manifest["bindings"], 1024 * 1024))) == encoded(manifest["inventory"]) and all(binding(Path(item["path"])) == item for item in manifest["sources"])
            raw["inputs_stable"] = stable
            if study_session is not None:
                raw["study_roles"] = study_session.disposition()
                raw["acceptance_eligible"] = False
                raw["authentication_verified"] = False
                raw["numeric_acceptance"] = False
                if study_session.ledger.paging is not None:
                    raw["role_ledger"] = study_session.ledger.snapshot(output / "study-role-ledger.json",
                        original_deadline=time.monotonic() + 5)
                else:
                    raw["role_ledger"] = write(output / "study-role-ledger.json", {"schema": "cigar.controller-role-ledger.v1",
                        "registration": study_session.ledger.registration, "windows": study_session.ledger.record_pins},
                        maximum=4 * 1024 * 1024)
            if not stable:
                raw.update(status="error", acceptance_eligible=False)
        except BaseException as error:
            raw.update(status="error", acceptance_eligible=False, inputs_stable=False, finalizer_error_class=type(error).__name__)
            if study_session is None:
                if not isinstance(error, Exception):
                    raise
            elif study_primary is None:
                study_primary = error
        try:
            write(output / "result.json", raw, maximum=4 * 1024 * 1024)
        except BaseException as error:
            if study_session is None:
                raise
            raw["result_publication_error_class"] = type(error).__name__
            if study_primary is None:
                study_primary = error
        if study_primary is not None:
            setattr(study_primary, "study_controller_diagnostic", raw)
            raise study_primary
    return raw


def execution_summary(actor: dict[str, Any]) -> dict[str, Any]:
    updates, reads, snapshots = actor.get("updates"), actor.get("reads"), actor.get("snapshots")
    if type(updates) is not list or len(updates) != 38 or type(reads) is not list or len(reads) != 144 or type(snapshots) is not list or len(snapshots) != 40:
        raise ValueError("CompleteActorWitnessCountsRequired")
    admitted_updates: dict[int, dict[str, Any]] = {}
    for index, item in enumerate(updates):
        if type(item) is not dict or type(item.get("index")) is not int or item["index"] != index or item.get("outcome") != "ok":
            raise ValueError("CompleteKnownAcknowledgmentsRequired")
        admitted_updates[index] = item
    overlapping = {"steady": 0, "maintenance": 0, "pressure": 0}
    supplemental = 0
    counts = {index: 0 for index in range(2, 38)}
    for item in reads:
        if type(item) is not dict or type(item.get("update_index")) is not int or item["update_index"] not in counts or item.get("status") != "ok":
            raise ValueError("EveryStartedReaderMustSucceed")
        index = item["update_index"]
        counts[index] += 1
        update = admitted_updates[index]
        timestamps = [item.get("started_ns"), item.get("finished_ns"), update.get("started_ns"), update.get("finished_ns")]
        if any(type(stamp) is not str or not stamp.isdecimal() for stamp in timestamps):
            raise ValueError("ActualReadWriteChronologyRequired")
        read_start, read_end, write_start, write_end = (int(cast(str, stamp)) for stamp in timestamps)
        if read_end < read_start or write_end < write_start:
            raise ValueError("ActualReadWriteChronologyRequired")
        overlaps = read_start < write_end and read_end > write_start
        if type(item.get("overlaps_primary")) is not bool or item["overlaps_primary"] is not overlaps or item.get("sampling_class") != ("measured-overlap" if overlaps else "nonoverlap-supplemental"):
            raise ValueError("ReadInclusionWitnessMismatch")
        phase = "steady" if index < 14 else "maintenance" if index < 26 else "pressure"
        if update.get("phase") != phase:
            raise ValueError("RegisteredReadWritePhaseMismatch")
        if overlaps:
            overlapping[phase] += 1
        else:
            supplemental += 1
    if any(count != 4 for count in counts.values()) or any(count < 32 for count in overlapping.values()):
        raise ValueError("PhaseOverlappingReadMinimumRequired")
    return {"status": actor["status"], "updates": 38, "started_reads": 144, "overlapping_reads": overlapping,
            "nonoverlap_supplemental_reads": supplemental, "snapshots_in_raw": 40,
            "retained_copy_count": 45 if any(item.get("operation") == "compact-copy-and-resume" for item in actor.get("phase_actions", [])) else 42, "reducer_rows_available": False}



def native_ordinary_receipt(path: Path, end: float) -> tuple[dict[str, Any], dict[str, Any]]:
    """Read a small ordinary receipt; never admits signed proof or renews work."""
    import stat
    import provider_inventory as provider_inventory

    provider_inventory.deadline(end)
    parent = path.parent
    parent_before = parent.lstat()
    if (not path.is_absolute() or parent.resolve(strict=True) != parent
            or not stat.S_ISDIR(parent_before.st_mode)
            or parent_before.st_uid != os.getuid()
            or stat.S_IMODE(parent_before.st_mode) != 0o700):
        raise ValueError("NativeReceiptPrivateParentRequired")
    directory_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        if provider_inventory.identity(os.fstat(directory_fd)) != provider_inventory.identity(parent_before):
            raise ValueError("NativeReceiptParentDrift")
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory_fd)
        try:
            original = os.fstat(fd)
            if (not stat.S_ISREG(original.st_mode) or original.st_uid != os.getuid()
                    or stat.S_IMODE(original.st_mode) not in (0o600, 0o644)
                    or original.st_size > 64 * 1024):
                raise ValueError("NativeOrdinaryReceiptRequired")
            body = bytearray()
            while True:
                provider_inventory.deadline(end)
                chunk = os.read(fd, min(8192, 64 * 1024 + 1 - len(body)))
                if not chunk:
                    break
                body.extend(chunk)
                if len(body) > 64 * 1024:
                    raise ValueError("NativeReceiptSizeBound")
            after = os.fstat(fd)
            named = os.stat(path.name, dir_fd=directory_fd, follow_symlinks=False)
            absolute = path.lstat()
            if (provider_inventory.identity(original) != provider_inventory.identity(after)
                    or provider_inventory.identity(original) != provider_inventory.identity(named)
                    or provider_inventory.identity(original) != provider_inventory.identity(absolute)
                    or any(item.st_uid != os.getuid() for item in (after, named, absolute))
                    or len(body) != original.st_size):
                raise ValueError("NativeReceiptReadDrift")
        finally:
            os.close(fd)
        parent_after = parent.lstat()
        if (provider_inventory.identity(parent_before) != provider_inventory.identity(os.fstat(directory_fd))
                or provider_inventory.identity(parent_before) != provider_inventory.identity(parent_after)
                or parent_after.st_uid != os.getuid()):
            raise ValueError("NativeReceiptParentDrift")
    finally:
        os.close(directory_fd)
    provider_inventory.deadline(end)
    raw = bytes(body)
    descriptor = {"path": str(path), "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
    value = decode(raw, maximum=64 * 1024)
    provider_inventory.deadline(end)
    return descriptor, value


def run_native_diagnostic(path: Path, output: Path, *, actor_gate: Any,
                          native_gate: Any) -> dict[str, Any]:
    """Connect the ROOT native-initial route to original controller execution.

    This explicit diagnostic consumes a ROOT actor admission and real SDK child
    work route. It does not enter the registered 256-case acceptance scheduler.
    Neither a completed actor nor a cancellation establishes native work.
    """
    from provider_actor_gate import ActorGateLedger, publish
    from provider_native_relay import RootNativeRoute

    if sys.platform not in ("darwin", "linux"):
        raise ValueError("NativeControllerPlatformUnsupported")
    if type(actor_gate) is not ActorGateLedger or type(native_gate) is not RootNativeRoute:
        raise ValueError("RootOwnedNativeControllerRouteRequired")
    gate: ActorGateLedger = actor_gate
    route: RootNativeRoute = native_gate
    if route.relay.ledger is not gate:
        raise ValueError("RootNativeControllerLedgerMismatch")
    if canonical(path) != Path(gate.registration["path"]):
        raise ValueError("RootActorDiagnosticRegistrationMismatch")
    registered = bound_json(gate.registration, 64 * 1024)
    strict_record(registered, {"schema", "command", "payload", "case", "inventories"},
                  "ClosedNativeControllerDiagnosticRequired")
    if registered["schema"] != "cigar.signed-native-relay-diagnostic.v1":
        raise ValueError("NativeOnlyDiagnosticProfileRequired")
    if registered["payload"].get("window_path") != str(route.bootstrap_path):
        raise ValueError("RootNativeWindowDestinationRequired")
    if output.exists() or output.is_symlink() or output.parent.resolve(strict=True) != output.parent:
        raise ValueError("FreshActorDiagnosticOutputRequired")
    records = canonical(Path(registered["payload"]["records"]), directory=True)
    records_stat = records.stat()
    if records_stat.st_uid != os.getuid() or records_stat.st_mode & 0o777 != 0o700:
        raise ValueError("RootPrivateNativeRecordsRequired")
    output.mkdir(mode=0o700)

    def before_work(birth: dict[str, Any], end: float) -> dict[str, Any]:
        return gate.authorize_actor(birth, case=registered["case"],
                                    inventories=registered["inventories"], end=end)

    owned: dict[str, Any] | None = None
    primary: BaseException | None = None
    finish_error = None
    try:
        owned = run_actor(registered["command"], encoded(registered["payload"]), output,
                          timeout=300, stdout_limit=4 * 1024 * 1024, stderr_limit=1024 * 1024,
                          before_work=before_work, on_reserved=route.reserve)
    except BaseException as error:
        primary = error
    finally:
        try:
            # The route owns its original sticky cleanup budget; no new admission
            # deadline or independent issuer-disposal window is opened here.
            route.finish()
        except BaseException as error:
            finish_error = type(error).__name__ + ":" + str(error)[:256]
    try:
        bootstrap = route.relay.bootstrap
        native_nonce = None if bootstrap is None else bootstrap["nonce"]
        role_released = bootstrap is not None and len(route.relay.exchanges) == 1 and any(
            record.get("role") == "native-initial" and record.get("case") == registered["case"]
            and record.get("released") is True and record.get("nonce") == native_nonce
            for record in gate.records)
        result: dict[str, Any] = {
            "schema": "cigar.signed-native-controller-diagnostic-result.v1",
            "registration": gate.registration,
            "ownership": None,
            "completed": owned is not None and owned["complete"] and primary is None
                and finish_error is None and role_released and not route.relay.errors
                and not route.relay.cleanup_errors and route.relay.issuer.receipt.get("cleanup_complete") is True,
            "native_role_released": role_released,
            "native_finish_error": finish_error,
            "controller_primary_error": None if primary is None else type(primary).__name__ + ":" + str(primary)[:256],
            "acceptance_authenticated": False, "numeric_acceptance": False, "release_qualified": False,
        }
        # Read-only postmortem scope. No previous admission clock is renewed and
        # these SDK attempts establish reported buffer acceptance, not physical Init.
        diagnostic_end = time.monotonic() + 5
        try:
            result["ownership"], _ = native_ordinary_receipt(output / "actor-ownership.json", diagnostic_end)
        except Exception as error:
            result["ownership_error"] = type(error).__name__
            result["completed"] = False
        try:
            result["native_ledger"] = publish(output / "controller-native-ledger.json",
                {"schema": "cigar.controller-role-ledger.v1", "registration": gate.registration,
                 "windows": gate.record_pins}, original_deadline=diagnostic_end)
        except BaseException as error:
            result["native_ledger_error"] = type(error).__name__ + ":" + str(error)[:128]
            result["completed"] = False
        result["native_first_init"] = None
        initial_path = records / "first-init-attempt.json"
        if initial_path.exists() or initial_path.is_symlink():
            try:
                initial_pin, initial = native_ordinary_receipt(initial_path, diagnostic_end)
                python_record = "flushed" in initial
                strict_record(initial, {"sdk_init", "bytes", "sha256", "started_ns", "finished_ns", "accepted_bytes"}
                              | ({"flushed"} if python_record else {"error_class"}), "ClosedSdkNativeInitialAttempt")
                if (bootstrap is None or initial["sdk_init"] is not True
                        or type(initial["bytes"]) is not int or not 0 < initial["bytes"] <= 64 * 1024
                        or type(initial["accepted_bytes"]) is not int or initial["accepted_bytes"] != initial["bytes"]
                        or type(initial["sha256"]) is not str or len(initial["sha256"]) != 64
                        or any(character not in "0123456789abcdef" for character in initial["sha256"])
                        or any(type(initial[field]) is not str or not initial[field].isdecimal()
                               for field in ("started_ns", "finished_ns"))
                        or not int(bootstrap["framework_started_ns"]) <= int(initial["started_ns"])
                            <= int(initial["finished_ns"]) < int(bootstrap["framework_deadline_ns"])
                        or (initial["flushed"] is not True if python_record else initial["error_class"] is not None)):
                    raise ValueError("OriginalSdkNativeInitialAttemptRequired")
                result["native_first_init"] = initial_pin
            except Exception as error:
                result["native_first_init_error"] = type(error).__name__ + ":" + str(error)[:128]
        if result["native_first_init"] is None:
            result["completed"] = False
        try:
            result["native_evidence"] = route.retain(output)
        except BaseException as error:
            result["native_evidence_error"] = type(error).__name__ + ":" + str(error)[:256]
            result["completed"] = False
        try:
            write(output / "diagnostic-result.json", result)
        except BaseException as error:
            if primary is None:
                raise
            setattr(primary, "native_controller_publication_error", type(error).__name__)
        if primary is not None:
            setattr(primary, "native_controller_diagnostic", result)
            raise primary
        return result
    except BaseException as postmortem_error:
        if primary is None or postmortem_error is primary:
            raise
        fallback = {"schema": "cigar.signed-native-controller-diagnostic-result.v1",
            "registration": gate.registration, "completed": False,
            "acceptance_authenticated": False, "numeric_acceptance": False, "release_qualified": False,
            "controller_primary_error": type(primary).__name__,
            "postmortem_error": type(postmortem_error).__name__}
        setattr(primary, "native_controller_diagnostic", fallback)
        try:
            write(output / "diagnostic-result.json", fallback)
        except BaseException as publication_error:
            setattr(primary, "native_controller_publication_error", type(publication_error).__name__)
        raise primary


def join_resource_terminals(directory: Path, actor: dict[str, Any], owned: dict[str, Any], executable: dict[str, Any]) -> dict[str, Any]:
    """Join live OS observations to retained original-handle terminal evidence."""
    resources = actor.get("resources")
    if type(resources) is not dict or resources.get("observations_complete") is not True:
        raise ValueError("ResourceObservationsIncomplete")
    ready = resources.get("ready")
    if type(ready) is not dict or type(ready.get("actor")) is not dict or type(ready.get("monitor")) is not dict:
        raise ValueError("ResourceBirthRecordsRequired")
    identity, monitor = ready["actor"], ready["monitor"]
    command = owned.get("command")
    if type(command) is not list or not all(type(item) is str for item in command) or type(owned.get("supervisor_pid")) is not int:
        raise ValueError("GuardianCommandIdentityRequired")
    command_digest = hashlib.sha256(control_encoded({"command": command})).hexdigest()
    guardian_path = directory / "guardian-birth.json"
    guardian = validate_birth(read_control(guardian_path), owned["supervisor_pid"], command_digest)
    if guardian["actor_pid"] != owned.get("actor_pid"):
        raise ValueError("GuardianActorIdentityMismatch")
    if type(identity.get("pid")) is not int or identity["pid"] != owned.get("actor_pid") or not isinstance(identity.get("birth_id"), str) or not identity["birth_id"]:
        raise ValueError("GuardianActorObservationMismatch")
    if encoded(identity.get("executable")) != encoded(executable):
        raise ValueError("ActorExecutableObservationMismatch")
    start, finish = identity.get("observation_started_ns"), identity.get("observation_finished_ns")
    if type(start) is not str or type(finish) is not str or not start.isdecimal() or not finish.isdecimal() or int(start) > int(finish):
        raise ValueError("ActorObservationChronologyRequired")
    terminal = resources.get("monitor_terminal")
    if type(terminal) is not dict or type(terminal.get("pid")) is not int or terminal["pid"] != monitor.get("pid"):
        raise ValueError("OriginalMonitorTerminalMismatch")
    if "returncode" in terminal:
        successful = type(terminal["returncode"]) is int and terminal["returncode"] == 0
    else:
        successful = type(terminal.get("code")) is int and terminal["code"] == 0 and terminal.get("signal") is None
    if not successful or owned.get("cleanup_complete") is not True or type(owned.get("actor_returncode")) is not int or owned["actor_returncode"] != 0:
        raise ValueError("ResourceTerminalProofIncomplete")
    monitor_path = directory / "resources" / "monitor-result.json"
    result = decode(monitor_path.read_bytes(), maximum=16 * 1024)
    if result.get("complete") is not True or result.get("failure") is not None or result.get("primary_error_class") is not None:
        raise ValueError("ResourceMonitorEvidenceFailure")
    journal_path = directory / "resources" / "samples.jsonl"
    if journal_path.stat().st_size > 32 * 1024 * 1024:
        raise ValueError("ResourceJournalBound")
    journal_binding = binding(journal_path)
    if journal_binding["sha256"] != result.get("journal_sha256"):
        raise ValueError("ResourceJournalDigestMismatch")
    starts: dict[str, dict[str, Any]] = {}
    previous = -1
    for index, line in enumerate(journal_path.read_bytes().splitlines()):
        record = decode(line, maximum=16 * 1024)
        if type(record.get("sequence")) is not int or record["sequence"] != index:
            raise ValueError("ResourceJournalSequenceMismatch")
        stamp = record.get("monotonic_ns")
        if type(stamp) is not str or not stamp.isdecimal() or int(stamp) < previous:
            raise ValueError("ResourceJournalChronologyMismatch")
        previous = int(stamp)
        if record.get("kind") == "start" and record.get("role") in ("actor", "resource-monitor"):
            role = record["role"]
            if role in starts:
                raise ValueError("DuplicateResourceStart")
            starts[role] = record
    for role, observed in (("actor", identity), ("resource-monitor", monitor)):
        entry = starts.get(role)
        if entry is None or any(encoded(entry.get(key)) != encoded(value) for key, value in observed.items()):
            raise ValueError("ResourceStartObservationMismatch")
    return {"complete": True, "actor_identity": identity, "actor_returncode": owned["actor_returncode"], "monitor_terminal": terminal,
            "guardian_birth": binding(guardian_path),
            "monitor_result": binding(monitor_path), "samples": journal_binding}


def wait_protocol_gate(path: Path, *, development_observer: bool = False) -> dict[str, Any]:
    deadline = time.monotonic() + 5
    while not path.exists():
        if time.monotonic() >= deadline:
            raise ValueError("ProtocolSpawnObservationDeadline")
        time.sleep(0.005)
    gate: dict[str, Any] = decode(path.read_bytes(), maximum=4096 if development_observer else 1024)
    strict_record(gate, {"pid", "parent_pid", "identity", "monitor_directory", "role"} | ({"completion_profile"} if "completion_profile" in gate else set()) | ({"transport_profile", "config", "config_sha256"} if development_observer else set()), "ClosedProtocolSpawnGateRequired")
    if development_observer:
        from compact_workflow_observer import PROFILE
        if gate["transport_profile"] != PROFILE:
            raise ValueError("ExplicitDevelopmentObserverGateRequired")
    if "transport_profile" in gate and (gate["transport_profile"] != "cigar.development-independent-observer.v1" or gate["role"] != "protocol-512" or gate.get("completion_profile") != COMPACT_SCHEDULE):
        raise ValueError("ExplicitDevelopmentObserverGateRequired")
    if "transport_profile" in gate:
        if type(gate["config"]) is not str or type(gate["config_sha256"]) is not str or len(gate["config_sha256"]) != 64 or any(c not in "0123456789abcdef" for c in gate["config_sha256"]):
            raise ValueError("DevelopmentObserverConfigBindingRequired")
        path = Path(gate["config"])
        if len(gate["config"]) > 512 or not path.is_absolute() or path.resolve(strict=True) != path or path.is_symlink() or not path.is_file():
            raise ValueError("DevelopmentObserverCanonicalConfigRequired")
    if "completion_profile" in gate and gate["completion_profile"] != COMPACT_SCHEDULE:
        raise ValueError("RegisteredProtocolCompletionProfileRequired")
    if gate["pid"] != os.getpid() or type(gate["pid"]) is not int or gate["parent_pid"] != os.getppid() or type(gate["parent_pid"]) is not int:
        raise ValueError("ProtocolSpawnObservationMismatch")
    from durable_acceptance_resources import ExecutableObserver, role_allowed
    identity = gate["identity"]
    if not role_allowed(gate["role"]) or not gate["role"].startswith("protocol-") or ExecutableObserver().identify(os.getpid(), identity["executable"])["birth_id"] != identity["birth_id"]:
        raise ValueError("ProtocolObservedBirthMismatch")
    return gate


def finish_protocol_gate(gate: dict[str, Any]) -> None:
    """New compact helpers remain alive until the monitor records closing."""
    from durable_acceptance_resources import publish
    directory = Path(gate["monitor_directory"])
    ending: dict[str, Any] = {"pid": os.getpid(), "role": gate["role"]}
    if gate.get("completion_profile") == COMPACT_SCHEDULE:
        ending.update(birth_id=gate["identity"]["birth_id"], completion_profile=COMPACT_SCHEDULE)
    publish(directory / (gate["role"] + ".ending.json"), ending)
    if gate.get("completion_profile") != COMPACT_SCHEDULE:
        return
    deadline = time.monotonic() + 5
    acknowledgement = directory / (gate["role"] + ".ending-observed.json")
    while not acknowledgement.exists():
        if time.monotonic() >= deadline:
            raise ValueError("ProtocolClosingAcknowledgementDeadline")
        time.sleep(0.005)
    acknowledged = decode(acknowledgement.read_bytes(), maximum=1024)
    if encoded(acknowledged) != encoded({**ending, "closing_recorded": True}):
        raise ValueError("ProtocolClosingAcknowledgementIdentity")


def python_maintenance(owner: Any, sdk: Any, domain: str, options: dict[str, Any], value: dict[str, Any], capture: Any, witness: dict[str, Any]) -> Any:
    """Private owner/connection handoff; only bounded witnesses are serialized."""
    from durable_acceptance_phases import checkpoint_maintenance
    from durable_acceptance_protocol import mutation
    target = value["target_source"]
    old_revision = owner.source_revision(target)
    old = owner.grant({"id": "maintenance-old", "allowed_sources": ["small", "corpus"], "policy_revision": "acceptance-v1"}, limits={"max_proposal_documents": 8})
    client = sdk.LocalContextClient(old, timeout=120)
    # Unchanged independent reader document; export remains private local memory.
    node = "doc-" + str(value["documents"] - 1).zfill(5)
    context = client.compile({"query": "", "required": [node], "max_tokens": 512, "max_blocks": 1})
    private_config = old.export()

    def authority(_old: Any, fresh: Any) -> dict[str, Any]:
        revision = fresh.source_revision(target)
        if revision["version"] != old_revision["version"] or revision["epoch"] == old_revision["epoch"]:
            raise ValueError("MaintenanceFreshEqualVersionEpochRequired")
        actual = sdk.LocalContextClient(fresh.grant({"id": "maintenance-fresh", "allowed_sources": ["small", "corpus"], "policy_revision": "acceptance-v1"}, limits={"max_proposal_documents": 8}), timeout=120)
        retired = sdk.LocalContextClient(sdk.LocalBrokerConnection.from_config({**private_config, "port": fresh.capabilities()["port"]}), timeout=5)
        def refuse(code: str, dispatched: bool, callback: Callable[[], Any]) -> dict[str, Any]:
            try:
                callback()
            except sdk.LocalBrokerError as error:
                if error.code != code or error.dispatched is not dispatched:
                    raise ValueError("MaintenanceRetiredAuthorityDisposition") from error
                return {"code": code, "dispatched": dispatched}
            raise ValueError("MaintenanceRetiredAuthorityAccepted")
        # LocalContextClient owns one scoped socket per operation and has no close API.
        planned = mutation(value, domain, 13)
        result = {"old_revision": old_revision, "revision": revision,
                  "old_cas": refuse("Conflict", True, lambda: fresh.replace_source(target, old_revision, planned["replacement"], planned["provenance"])),
                  "old_grant": refuse("Transport", False, lambda: retired.compile({"query": "", "max_tokens": 512})),
                  "old_ticket": refuse("AccessDenied", True, lambda: actual.explain(context["ticket"]))}
        return result
    # Broker owner cleanup is performed by the maintenance handoff itself.
    if capture.admitted.get("schedule_profile") == COMPACT_SCHEDULE:
        from durable_acceptance_phases import compact_copy_maintenance
        def reopen_compacted() -> Any:
            witness["activation_check"] = capture.activation_check()
            options["storage"]["directory"] = capture.admitted["execution"]["compacted_store_directory"]
            options["storage"]["create_directory"] = False
            return sdk.LocalContextBroker(domain, **options)
        handoff = compact_copy_maintenance(owner, reopen_compacted,
            source_closed=lambda: capture(owner, "source-closed", 14, None),
            compact=lambda: capture.compact(options, value, domain),
            compacted_closed=lambda: capture(None, "compacted-closed", 14, None),
            after=lambda current: capture(current, "maintenance-after", 14, current.storage_diagnostics()["last_commit"]["application_bytes"] if capture.admitted["config"]["variant"] == "candidate" else None),
            authority=authority, witness=witness)
    else:
        handoff = checkpoint_maintenance(owner, lambda: sdk.LocalContextBroker(domain, **options),
                                  before=lambda current: capture(current, "maintenance-before", 14, None),
                                  after=lambda current: capture(current, "maintenance-after", 14, current.storage_diagnostics()["last_commit"]["application_bytes"] if capture.admitted["config"]["variant"] == "candidate" else None),
                                  authority=authority, witness=witness)
    return handoff


def stop_original_child(handle: Any, *, deadline: float | None = None) -> None:
    """No group signal; original child reservation checked before individual kill."""
    if handle.returncode is None:
        state = os.waitid(os.P_PID, handle.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        if state is None:
            handle.kill()
        elif state.si_pid != handle.pid:
            raise ValueError("OriginalChildReservationMismatch")
        handle.wait(timeout=5 if deadline is None else max(0, deadline - time.monotonic()))



def run_resource_diagnostic(path: Path, output: Path, *, resource_gate: Any) -> dict[str, Any]:
    """ROOT directly owns the original monitor; no actor callback grants authority."""
    from provider_actor_gate import ActorGateLedger
    from durable_acceptance_resources import ResourceClient, ResourceStartFailure
    import provider_process
    if type(resource_gate) is not ActorGateLedger:
        raise ValueError("RootOwnedResourceGateLedgerRequired")
    gate: ActorGateLedger = resource_gate
    registered = bound_json(gate.registration, 64 * 1024)
    strict_record(registered, {"schema", "python", "case", "inventories", "monitor_specification"},
                  "ClosedResourceDiagnosticRequired")
    if registered["schema"] != "cigar.signed-resource-diagnostic.v1" or canonical(path) != Path(gate.registration["path"]):
        raise ValueError("ResourceOnlyDiagnosticProfileRequired")
    if output.exists() or output.is_symlink() or output.parent.resolve(strict=True) != output.parent:
        raise ValueError("FreshResourceDiagnosticOutputRequired")
    python = registered["python"]
    actual = provider_process.observe(os.getpid())
    if actual["executable"] != python:
        raise ValueError("RootActualMonitorInterpreterRequired")
    specification = registered["monitor_specification"]
    strict_record(specification, {"interval_ns", "max_gap_ns", "max_records", "max_bytes", "deadline_ns", "pressure"},
                  "ClosedResourceDiagnosticSpecificationRequired")
    output.mkdir(mode=0o700)
    resources: ResourceClient | None = None
    owned: dict[str, Any] = {"complete": False, "cleanup_complete": False}
    def before_work(child_pid: int, parent_pid: int, end: float) -> dict[str, Any]:
        return gate.authorize_role(child_pid, parent_pid, case=registered["case"], role="resource-monitor",
                                   ordinal=0, inventories=registered["inventories"], end=end)
    final: dict[str, Any] = {}
    diagnostic_started_ns = str(time.monotonic_ns())
    failed_cause: BaseException | None = None
    try:
        records_before = len(gate.records)
        resources = ResourceClient(output / "resources", {**specification, "actor_pid": os.getpid(),
            "actor_executable": python}, python=python["path"], private_controls=True, before_work=before_work)
        final = resources.close()
    except ResourceStartFailure as error:
        failed_cause = error.__cause__ if error.__cause__ is not None else error
        owned.update(primary_error=type(failed_cause).__name__, startup_failure=error.witness,
                     cleanup_complete=error.witness["cleanup_complete"])
    except BaseException as error:
        failed_cause = error
        owned["primary_error"] = type(error).__name__
    finally:
        if resources is not None:
            cleanup: dict[str, Any] = {"pid": resources.process.pid, "cleanup_complete": False}
            try:
                if resources.process.returncode is None:
                    state = os.waitid(os.P_PID, resources.process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                    if state is not None and state.si_pid != resources.process.pid:
                        raise ValueError("OriginalMonitorReservationLost")
                    if state is None or state.si_code not in (os.CLD_EXITED, os.CLD_KILLED, os.CLD_DUMPED):
                        resources.process.kill()
                    resources.process.wait(timeout=5)
                cleanup.update(returncode=resources.process.returncode, cleanup_complete=True)
            except BaseException as cleanup_error:
                cleanup["error_class"] = type(cleanup_error).__name__
            stream_errors = []
            for name, stream in (("stdin", resources.process.stdin), ("stdout", resources.stdout),
                                 ("stderr", resources.stderr)):
                if stream is not None:
                    try:
                        stream.close()
                    except BaseException as stream_error:
                        stream_errors.append({"stream": name, "error_class": type(stream_error).__name__})
            cleanup["stream_errors"] = stream_errors
            cleanup["cleanup_complete"] = cleanup["cleanup_complete"] is True and not stream_errors
            owned.update(original_monitor_cleanup=cleanup, command=resources.command,
                actor_pid=resources.process.pid, supervisor_pid=os.getpid(),
                actor_returncode=resources.process.returncode, work_admission=resources.work_admission,
                work_released_ns=resources.work_released_ns, ready=resources.ready,
                cleanup_complete=cleanup["cleanup_complete"], complete=False)
            try:
                owned.update(monitor_result=binding(output / "resources/monitor-result.json"),
                             monitor_config=binding(output / "resources/monitor-config.json"))
            except BaseException as receipt_error:
                owned["evidence_error_class"] = type(receipt_error).__name__
            owned["complete"] = ("primary_error" not in owned and "evidence_error_class" not in owned
                and final.get("observations_complete") is True and final.get("error_class") is None
                and resources.process.returncode == 0 and cleanup["cleanup_complete"] is True)
    if failed_cause is not None:
        # Postmortem scope only: never a role proof, gate renewal or input release.
        import provider_signed_bridge as signed_bridge
        import provider_inventory
        from durable_acceptance_compaction import private_bytes
        diagnostic_end = time.monotonic() + 5
        owned["primary_error_detail"] = str(failed_cause)[:256]
        try:
            diagnostic_finished_ns = time.monotonic_ns()
            summary: dict[str, Any] = {"schema": "cigar.resource-failed-window-diagnostic.v1",
                "acceptance_enabled": False, "work_admission_renewed": False,
                "started_ns": diagnostic_started_ns, "finished_ns": str(diagnostic_finished_ns),
                "elapsed_ns": str(diagnostic_finished_ns - int(diagnostic_started_ns)),
                "cause_class": type(failed_cause).__name__, "cause": str(failed_cause)[:256],
                "attempted_count": len(gate.attempted),
                "attempted_roles": [list(item) for item in sorted(gate.attempted)
                    if item[0] == registered["case"] and item[1] == "resource-monitor"], "failed_window": None}
            if len(gate.records) > records_before:
                record = gate.records[-1]
                summary["failed_window"] = {key: record[key] for key in
                    ("case", "role", "role_ordinal", "ordinal", "nonce", "released", "primary", "publication_failure",
                     "final_issuer_receipt") if key in record}
            cause: BaseException | None = failed_cause
            for _ in range(4):
                if isinstance(cause, signed_bridge.OwnedFailure):
                    streams = {}
                    for name, body in (("stdout", cause.stdout), ("stderr", cause.stderr)):
                        provider_inventory.deadline(diagnostic_end)
                        destination = output / ("failed-original-verifier." + name)
                        private_bytes(destination, body, signed_bridge.LIMIT)
                        streams[name] = binding(destination)
                    summary["owned_failure"] = {"receipt": cause.receipt, "streams": streams}
                    break
                if cause is None:
                    break
                cause = cause.__cause__
            provider_inventory.deadline(diagnostic_end)
            destination = output / "failed-window-diagnostic.json"
            private_bytes(destination, encoded(summary), signed_bridge.LIMIT)
            provider_inventory.deadline(diagnostic_end)
            owned["failed_window_diagnostic"] = binding(destination)
        except BaseException as diagnostic_error:
            owned["diagnostic_write_error_class"] = type(diagnostic_error).__name__
    write(output / "resource-ownership.json", owned)
    result = {"schema": "cigar.signed-resource-diagnostic-result.v1", "registration": gate.registration,
        "ownership": binding(output / "resource-ownership.json"), "completed": owned["complete"],
        "acceptance_authenticated": False, "numeric_acceptance": False, "release_qualified": False}
    write(output / "diagnostic-result.json", result)
    return result


def run_python_actor(admitted: dict[str, Any]) -> dict[str, Any]:
    from durable_acceptance_actor import Capture, run_case
    from durable_acceptance_resources import ResourceClient, publish
    execution, case = admitted["execution"], admitted["config"]
    first_init: Any = None
    if admitted.get("study_resource", {}).get("first_init") is not None:
        import provider_study_first_init as first_init
    python = binding(Path(sys.executable).resolve(), maximum=MAX_RUNTIME_FILE)
    if python != execution["runtime_bindings"]["python"]:
        raise ValueError("ActualActorInterpreterMismatch")
    specification = {"interval_ns": execution["observer"]["interval_ns"], "max_gap_ns": execution["observer"]["max_gap_ns"], "max_records": execution["observer"]["max_records"], "max_bytes": execution["observer"]["max_bytes"], "deadline_ns": 310_000_000_000,
                     "pressure": {"specification": execution["pressure"]["specification"], "output": execution["pressure_output"]}, "actor_pid": os.getpid(), "actor_executable": python, "execution_registration": execution["execution_registration"]}
    try:
        resources = ResourceClient(Path(admitted["output"]) / "resources", specification, python=admitted["snapshot_python"],
                                   study_bootstrap=admitted.get("study_resource"),
                                   private_controls=admitted.get("study_resource") is not None)
    except Exception as error:
        return {"status": "error", "failed_stage": "resource-bootstrap", "error_class": type(error).__name__, "resource_start_failure": getattr(error, "witness", None), "release_qualified": False, "performance_qualified": False}
    original = subprocess.Popen
    handles: list[Any] = []
    first_init_streams: list[Any] = []
    roles = ("native-initial", "native-maintenance", "native-final")

    def observed_spawn(*args: Any, **kwargs: Any) -> Any:
        command = args[0] if args else kwargs.get("args")
        selected_first = admitted.get("study_resource", {}).get("first_init") if not handles else None
        if handles and len(handles) < len(roles):
            selected_first = admitted.get("study_resource", {}).get("first_init_reopens", {}).get({"native-maintenance": "maintenance", "native-final": "final"}[roles[len(handles)]])
        opened = None
        if selected_first is not None and type(command) in (list, tuple) and command and str(command[0]) == case["worker"]["path"]:
            if first_init.selected_role(selected_first) != roles[len(handles)]:
                raise ValueError("FirstInitFrameOriginalRoleRequired")
            if (list(command) != selected_first["worker_command"] or selected_first["worker"] != case["worker"]
                    or kwargs.get("stdin") != subprocess.PIPE):
                raise ValueError("FirstInitFrameOriginalWorkerCommandRequired")
            opened = first_init.open_window(selected_first)
        handle = original(*args, **kwargs)
        if type(command) in (list, tuple) and command and str(command[0]) == case["worker"]["path"]:
            # Record actual returned handle before any fallible observation.
            handles.append(handle)
            try:
                if len(handles) > 3:
                    raise ValueError("UnexpectedNativeOwnerSpawn")
                if opened is None:
                    resources.register(roles[len(handles) - 1], handle, case["worker"])
                else:
                    end = min(int(opened["original_deadline_ns"]), int(opened["root_original_deadline_ns"])) / 10**9
                    resources.register(roles[len(handles) - 1], handle, case["worker"], deadline=end)
                    try:
                        first_init.admit_before_init(selected_first, handle, opened, resources.directory)
                    finally:
                        if isinstance(handle.stdin, first_init.FirstInitStream):
                            # Capture the actual wrapper before the SDK can translate
                            # its exchange-thread error or close the original pipe.
                            first_init_streams.append(handle.stdin)
            except BaseException as primary:
                if opened is None:
                    stop_original_child(handle)
                    raise
                cleanup_end = time.monotonic() + 5
                try:
                    stop_original_child(handle, deadline=cleanup_end)
                    role = roles[len(handles) - 1]
                    if role in resources.identities:
                        resources.terminal(role, handle, deadline=cleanup_end)
                except BaseException as cleanup:
                    setattr(primary, "first_init_owned_cleanup_error_class", type(cleanup).__name__)
                raise
        return handle

    class ObservedOwner:
        def __init__(self, owner: Any, handle: Any, role: str) -> None:
            self.owner, self.handle, self.role, self.closed = owner, handle, role, False
        def __getattr__(self, name: str) -> Any:
            return getattr(self.owner, name)
        def close(self) -> None:
            if not self.closed:
                record: dict[str, Any] = {"role": self.role, "outcome": "pending"}
                lifecycle.append(record)
                primary = None
                try:
                    resources.begin_terminal(self.role, self.handle)
                except Exception as error:
                    primary = error
                    record["begin_observation_error_class"] = type(error).__name__
                try:
                    self.owner.close()
                    self.closed = True
                    record["outcome"] = "ok"
                except Exception as error:
                    record["close_error_class"] = type(error).__name__
                    raise
                try:
                    resources.terminal(self.role, self.handle)
                    record["owned_terminal"] = True
                except Exception as error:
                    record["terminal_observation_error_class"] = type(error).__name__
                    primary = primary or error
                if primary is not None:
                    raise primary

    class ControlledCapture(Capture):
        def activation_check(self) -> dict[str, Any]:
            from durable_acceptance_compaction import private_bytes
            request = {"schema": "cigar.acceptance-compact-control.v1", "registered_case": admitted["registered_case"],
                "registered_case_binding": admitted["registered_case_binding"], "execution_registration": execution["execution_registration"],
                "operation": "activation-check"}
            prefix = Path(admitted["output"]) / "compaction/protocol-activation"
            body = encoded(request)
            private_bytes(prefix.with_suffix(".request.json"), body, 65536)
            with prefix.with_suffix(".stdout").open("xb") as stdout, prefix.with_suffix(".stderr").open("xb") as stderr:
                terminal = self.run_protocol(body, stdout, stderr, prefix)
            if terminal.returncode != 0:
                raise ValueError("OriginalCompactionActivationCheckFailed")
            return decode(prefix.with_suffix(".stdout").read_bytes(), maximum=65536)

        def compact(self, options: dict[str, Any], value: dict[str, Any], domain: str) -> dict[str, Any]:
            from durable_acceptance_compaction import compact_closed
            from durable_acceptance_fixture import expected_state
            registered = manifest_storage_contract(execution)
            if execution.get("schema") == COMBINED_EXECUTION_SCHEMA:
                if registered is None:
                    raise ValueError("RegisteredSdkCompactorStorageJoinRequired")
                if any(options["storage"].get(key) != registered[key] for key in ("max_checkpoint_bytes", "max_database_bytes")):
                    raise ValueError("RegisteredSdkCompactorStorageJoinRequired")
            deadline = time.monotonic() + execution["compactor"]["timeout_seconds"]
            def independently(request: dict[str, Any], directory: Path) -> dict[str, Any]:
                body = encoded({"schema": "cigar.acceptance-compact-verification.v1",
                    "registered_case": admitted["registered_case"], "registered_case_binding": admitted["registered_case_binding"],
                    "execution_registration": execution["execution_registration"], "verification_request": request})
                prefix = directory / "protocol-verification"
                from durable_acceptance_compaction import private_bytes
                private_bytes(prefix.with_suffix(".request.json"), body, 65536)
                with prefix.with_suffix(".stdout").open("xb") as stdout, prefix.with_suffix(".stderr").open("xb") as stderr:
                    terminal = self.run_protocol(body, stdout, stderr, prefix, deadline=deadline)
                if terminal.returncode != 0:
                    raise ValueError("SeparateCompactionVerificationFailed")
                return decode(prefix.with_suffix(".stdout").read_bytes(), maximum=4 * 1024 * 1024)
            compactor_admission: Callable[[str, Any, dict[str, Any], float], dict[str, Any]] | None = None
            routes = admitted.get("study_resource", {}).get("compactor_routes")
            if routes is not None:
                from provider_study_compactor import admit_original
                from provider_actor_gate import publish as publish_admission
                def authorize_compactor(role: str, handle: Any, worker: dict[str, Any], until: float) -> dict[str, Any]:
                    selected = routes[{"compactor-preflight": "preflight", "compactor-copy": "copy"}[role]]
                    proof = admit_original(selected, handle, worker, until)
                    proof_end = int(proof["original_end_ns"]) / 10**9
                    publish_admission(Path(admitted["output"]) / "compaction" / (role + "-root-admission.json"),
                                      proof, original_deadline=proof_end)
                    return proof
                compactor_admission = authorize_compactor
            return compact_closed(execution["compactor"], Path(execution["store_directory"]),
                Path(execution["compacted_store_directory"]), Path(admitted["output"]) / "compaction",
                expected_state(value, domain, 14), domain,
                "sqlite-rows.v1" if admitted["config"]["variant"] == "candidate" else "sqlite-checkpoint.v1",
                execution["store_max_database_bytes"], resources, independently, spawn=original,
                graph=options.get("graph"), retention=options.get("retention"), deadline=deadline, admission=compactor_admission,
                registered_checkpoint_bytes=None if execution.get("schema") != COMBINED_EXECUTION_SCHEMA else execution["store_max_checkpoint_bytes"])

        serial = 0
        def run_protocol(self, body: bytes, stdout: Any, stderr: Any, prefix: Path, *, deadline: float | None = None) -> Any:
            if deadline is not None and time.monotonic() >= deadline:
                raise ValueError("SeparateObservationDeadline")
            ordinal = self.serial
            role = f"protocol-{ordinal}"
            self.serial += 1
            if admitted.get("study_resource", {}).get("protocol") is not None:
                import provider_study_protocol_client as study_protocol
                directory = Path(str(prefix) + ".study")
                directory.mkdir(mode=0o700)
                return study_protocol.run_protocol(admitted["study_resource"], ordinal=ordinal,
                    mode="--observe", body=body, stdout=stdout, stderr=stderr, directory=directory,
                    operation_deadline=deadline, resources=resources, role=role)
            gate = prefix.with_suffix(".spawn-gate.json")
            protocol = Path(__file__).with_name("durable_acceptance_protocol.py")
            child = original([admitted["snapshot_python"], "-I", "-B", str(Path(__file__).resolve()), "--protocol-gated", str(gate), str(protocol), "--observe"], stdin=subprocess.PIPE, stdout=stdout, stderr=stderr)
            primary = None
            try:
                identity = resources.register(role, child, python)
                gate_body: dict[str, Any] = {"pid": child.pid, "parent_pid": os.getpid(), "identity": identity, "monitor_directory": str(resources.directory), "role": role}
                if admitted["schedule_profile"] == COMPACT_SCHEDULE:
                    gate_body["completion_profile"] = COMPACT_SCHEDULE
                publish(gate, gate_body)
                timeout = 120 if deadline is None else deadline - time.monotonic()
                if timeout <= 0:
                    raise ValueError("SeparateObservationDeadline")
                child.communicate(input=body, timeout=timeout)
                return subprocess.CompletedProcess(child.args, child.returncode)
            except BaseException as error:
                primary = error
                raise
            finally:
                try:
                    if child.returncode is None:
                        stop_original_child(child)
                    if role in resources.identities:
                        resources.terminal(role, child)
                except Exception:
                    if primary is None:
                        raise

    lifecycle: list[dict[str, Any]] = []
    raw: dict[str, Any] = {"status": "error", "release_qualified": False, "performance_qualified": False}
    try:
        setattr(subprocess, "Popen", observed_spawn)  # Test-support bootstrap, no SDK byte mutation.
        sdk_root = Path(execution["sdk_roots"]["python"])
        sys.path.insert(0, str(sdk_root))
        sdk: Any = importlib.import_module("cigar_sdk")
        if not Path(sdk.__file__).resolve().is_relative_to(sdk_root):
            raise ValueError("ActualInstalledSdkOriginRequired")
        original_factory = sdk.LocalContextBroker
        class Factory:
            def __new__(cls, domain: str, **options: Any) -> Any:
                before = len(handles)
                owner = None
                try:
                    owner = original_factory(domain, **options)
                    if len(handles) != before + 1:
                        raise ValueError("ExactlyOneOriginalNativeSpawnRequired")
                    return ObservedOwner(owner, handles[-1], roles[len(handles) - 1])
                except BaseException as primary:
                    failed_handle = handles[-1] if len(handles) > before else None
                    streams = [stream for stream in first_init_streams if stream.child is failed_handle]
                    # This one end precedes owner cleanup and is never renewed for
                    # stop, terminal observation, or diagnostic publication.
                    cleanup_end = time.monotonic() + 5 if streams else None
                    if cleanup_end is not None:
                        lifecycle.append({"role": "factory", "original_cleanup_end_ns": str(int(cleanup_end * 10**9)),
                                          "owner_close_called": owner is not None, "owner_close_hard_preempted": False})
                    if owner is not None:
                        try:
                            # The unchanged SDK close has no deadline parameter.
                            # Keep its semantics; do not claim hard preemption.
                            owner.close()
                        except Exception as cleanup:
                            lifecycle.append({"role": "factory", "error_class": type(primary).__name__, "cleanup_error_class": type(cleanup).__name__})
                    if len(handles) > before:
                        handle = handles[-1]
                        try:
                            if cleanup_end is None:
                                stop_original_child(handle)
                            else:
                                stop_original_child(handle, deadline=cleanup_end)
                            role = roles[len(handles) - 1]
                            if role in resources.identities:
                                if cleanup_end is None:
                                    resources.terminal(role, handle)
                                else:
                                    resources.terminal(role, handle, deadline=cleanup_end)
                        except Exception as cleanup:
                            lifecycle.append({"role": "factory", "error_class": type(primary).__name__, "owned_cleanup_error_class": type(cleanup).__name__})
                        finally:
                            if cleanup_end is not None:
                                for stream in streams:
                                    try:
                                        stream.retain_failure(original_cleanup_end=cleanup_end)
                                    except BaseException as retention_error:
                                        lifecycle.append({"role": "factory", "error_class": type(primary).__name__,
                                                          "first_init_retention_error_class": type(retention_error).__name__})
                    raise
        wrapped = SimpleNamespace(**{name: getattr(sdk, name) for name in ("LocalContextClient", "LocalBrokerConnection", "LocalBrokerError")}, LocalContextBroker=Factory)
        def phase(name: str, _owner: Any) -> dict[str, Any]:
            if name == "pressure":
                action: dict[str, Any] = resources.request({"operation": "pressure-start"})["action"]
                return action
            if name == "pressure-check":
                return resources.request({"operation": "pressure-check"})
            if name == "steady":
                return {"status": "verified", "phase": "steady", "operation": "none"}
            raise ValueError("RegisteredPhaseAdapterRequired")
        raw = run_case(admitted, wrapped, ControlledCapture(admitted), {"phase": phase, "process_observation": lambda _owner: resources.identities["native-initial"]})
        raw["sdk_origin"] = str(Path(sdk.__file__).resolve())
    except Exception as error:
        from durable_acceptance_actor import error_witness
        raw.update(failed_stage="bootstrap", **error_witness(error))
    finally:
        setattr(subprocess, "Popen", original)
        if first_init is not None:
            # Preserve both successful pins and failed publication's actual
            # in-memory rows, before any later monitor-close diagnostic.
            raw["first_init_failed_diagnostics"] = [stream.failure_diagnostic for stream in first_init_streams
                                                      if stream.failure_diagnostic is not None]
        raw["resources"] = resources.close()
        raw["owner_lifecycle"] = lifecycle
        if not raw["resources"].get("observations_complete"):
            raw["status"] = "error"
            raw["resource_failure"] = True
    return raw


if __name__ == "__main__":
    if sys.argv[1:2] == ["--protocol-gated"] and len(sys.argv) == 5:
        gate = wait_protocol_gate(Path(sys.argv[2]))
        import durable_acceptance_protocol as protocol
        sys.argv = [sys.argv[3], sys.argv[4]]
        try:
            protocol.main()
        finally:
            finish_protocol_gate(gate)
    elif sys.argv[1:2] == ["--execute-development"] and len(sys.argv) == 4:
        execute_development_cli(Path(sys.argv[2]), Path(sys.argv[3]))
    elif sys.argv[1:2] == ["--prepare-execution"] and len(sys.argv) == 4:
        prepare_execution(Path(sys.argv[2]), Path(sys.argv[3]))
    elif sys.argv[1:2] == ["--prepare-host-observation"] and len(sys.argv) == 4:
        prepare_host_observation(Path(sys.argv[2]), Path(sys.argv[3]))
    else:
        raise ValueError("RegisteredControllerModeRequired")


def admit_original_execution_role(path: Path, *, admission: Any, envelope: dict[str, Any],
                                  request: dict[str, Any]) -> dict[str, Any]:
    """Explicit ROOT-owned role boundary; no old acceptance-default bypass.

    Returns retained signed and independent admission evidence, not an authentication
    boolean. Original role launch sites must call this before releasing their work gate.
    """
    from provider_role_admission import RootRoleAdmission
    if type(admission) is not RootRoleAdmission:
        raise ValueError("RootPinnedOriginalRoleAdmissionRequired")
    if binding(canonical(path)) != admission.registration:
        raise ValueError("RootRoleExecutionRegistrationMismatch")
    # Read actual registered case identity before accepting a signed role request.
    value = bound_json(admission.registration, 4 * 1024 * 1024)
    if value.get("schema") not in (SCHEMA, COMPACT_EXECUTION_SCHEMA, CHECKPOINT_EXECUTION_SCHEMA, COMBINED_EXECUTION_SCHEMA):
        raise ValueError("RegisteredExecutionProfileRequired")
    if type(value.get("cases")) is not list or len(value["cases"]) != 256:
        raise ValueError("All256RegisteredExecutionCasesRequired")
    prepared = [case["prepared_config"]["sha256"] for case in value["cases"]]
    if request.get("case") not in prepared:
        raise ValueError("RootRegisteredExecutionCaseRequired")
    proof = admission.admit_role(envelope, request)
    return {"schema": "cigar.controller-original-role-admission.v1", "registration": admission.registration,
            "retained_role_proof": proof, "release_qualified": False, "execution_enabled": False}


def admit_registered_execution_role(path: Path, *, admission: Any, envelope: dict[str, Any],
                                    request: dict[str, Any], deadline: float) -> dict[str, Any]:
    """Versioned live admission with actual workload coverage and original end.

    ROOT supplies the real pinned verifier/prerequisites; neither a callback nor
    a boolean supplies child authority. The signed proof precedes work release.
    Child terminals are a later independent obligation, not a pre-launch fact.
    This adapter does not enable the legacy acceptance CLI or qualify a release.
    """
    from provider_role_admission import RootRoleAdmission
    from provider_study_ledger import derive_actual_role_plan, read, registered_role_case
    if type(admission) is not RootRoleAdmission:
        raise ValueError("RootPinnedOriginalRoleAdmissionRequired")
    if binding(canonical(path)) != admission.registration:
        raise ValueError("RootRoleExecutionRegistrationMismatch")
    value = read(admission.registration, deadline, maximum=4 * 1024 * 1024, ordinary=True)
    plan = derive_actual_role_plan(admission.registration, value, deadline)
    selected = registered_role_case(plan, request)
    proof = admission.admit_role(envelope, request, deadline=deadline)
    return {"schema": "cigar.controller-original-role-admission.v2",
            "registration": admission.registration, "case_index": selected["index"],
            "required_roles": [{"role": role, "count": count}
                               for role, count in selected["roles"].items()], "retained_role_proof": proof,
            "child_terminal_observed": False, "release_qualified": False, "execution_enabled": False}


def run_root_authenticated_execution(path: Path, output: Path, *, session: Any) -> dict[str, Any]:
    """Run all original256 cases through genuine ROOT-local live child gates.

    This versioned API deliberately uses the original descriptive registration
    as workload metadata, not the disabled legacy acceptance CLI. It provides
    authenticated launch evidence for independent public-only replay followed
    by terminal/physical/numerical reduction; it confers no distribution trust.
    """
    from provider_study_resource import RootAuthenticatedStudySession
    if type(session) is not RootAuthenticatedStudySession:
        raise ValueError("ConcreteRootAuthenticatedStudySessionRequired")
    return run_execution(path, output, study_session=session)
