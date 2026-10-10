"""Prepare an exclusive 256-case acceptance registration; execution is unavailable."""

from __future__ import annotations

import hashlib
import json
import ast
from pathlib import Path
from typing import Any, cast

from durable_acceptance_fixture import (
    COUNTS,
    WORKLOADS,
    corpus,
    encoded,
    intents,
    recipe,
)

MAX_CONFIG = 16 * 1024
MAX_INPUT = 1024 * 1024
MAX_FILE = 128 * 1024 * 1024
MAX_RUNTIME_FILE = 512 * 1024 * 1024
MAX_SDK_FILES = 10000
MAX_SDK_BYTES = 1024 * 1024 * 1024
SOURCES: tuple[str, ...] = (
    "durable_acceptance.py",
    "durable_acceptance_fixture.py",
    "durable_update_evidence.py",
    "durable_update_producer.py",
    "durable_acceptance_protocol.py",
    "durable_acceptance_actor.py",
    "durable_acceptance_actor.mjs",
    "durable_logical_write_evidence.py",
    "durable_update_snapshot.py",
    "store_state_evidence.py",
    "durable_update_ownership.py",
    "durable_acceptance_controller.py",
    "durable_acceptance_resources.py",
    "durable_acceptance_phases.py",
    "broker_endurance.py",  # Retain the historical complete producer closure.
)


def source_names(initial: tuple[str, ...]) -> tuple[str, ...]:
    """Freeze all checkout-peer imports, including the unchanged OS observer."""
    root = Path(__file__).resolve().parent
    pending, seen = list(initial), set()
    while pending:
        name = pending.pop()
        if name in seen:
            continue
        path = root / name
        if path.is_symlink() or not path.is_file() or path.stat().st_size > 1024 * 1024:
            raise ValueError("BoundedPreparationSourceRequired")
        seen.add(name)
        if len(seen) > 128:
            raise ValueError("PreparationSourceClosureBound")
        if path.suffix != ".py":
            continue
        for node in ast.walk(ast.parse(path.read_bytes())):
            if isinstance(node, ast.Import):
                candidates = [alias.name.split(".")[0] + ".py" for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                candidates = [node.module.split(".")[0] + ".py"]
            elif isinstance(node, ast.Constant) and type(node.value) is str and node.value.endswith((".py", ".mjs")) and Path(node.value).name == node.value:
                candidates = [node.value]
            else:
                continue
            pending.extend(candidate for candidate in candidates if (root / candidate).exists())
    return tuple(sorted(seen))


def preparation_sources() -> tuple[str, ...]:
    """Discover the full source closure freshly at explicit admission boundaries."""
    return source_names(SOURCES)

MISSING = (
    "paired-actors",
    "per-ACK-copy-ledger-integration",
    "native-process-birth-and-RSS-collector",
    "registered-pressure-controller",
    "isolated-host-admission",
    "exact-final-candidate-artifact-admission",
)


def canonical(path: Path, *, directory: bool = False) -> Path:
    if (
        not path.is_absolute()
        or path.resolve(strict=True) != path
        or any(part.is_symlink() for part in (path, *path.parents))
    ):
        raise ValueError("CanonicalInputRequired")
    if not (path.is_dir() if directory else path.is_file()):
        raise ValueError("InputKindRequired")
    return path


def binding(path: Path, *, maximum: int | None = None) -> dict[str, Any]:
    admitted_maximum = MAX_FILE if maximum is None else maximum
    if type(admitted_maximum) is not int or admitted_maximum not in (
        MAX_FILE,
        MAX_RUNTIME_FILE,
    ):
        raise ValueError("BindingMaximumRequired")
    canonical(path)
    before = path.stat()
    if before.st_size > admitted_maximum:
        raise ValueError("InputSizeBound")
    with path.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    after = path.stat()
    if (
        before.st_dev,
        before.st_ino,
        before.st_size,
        before.st_mtime_ns,
        before.st_ctime_ns,
    ) != (
        after.st_dev,
        after.st_ino,
        after.st_size,
        after.st_mtime_ns,
        after.st_ctime_ns,
    ):
        raise ValueError("InputChangedDuringBinding")
    return {"path": str(path), "bytes": before.st_size, "sha256": digest}


def decode(data: bytes, maximum: int = MAX_INPUT) -> dict[str, Any]:
    if len(data) > maximum:
        raise ValueError("BindingsSizeBound")

    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise ValueError("DuplicateBindingField")
            result[key] = value
        return result

    value = json.loads(
        data,
        object_pairs_hook=pairs,
        parse_constant=lambda _: (_ for _ in ()).throw(ValueError("NonfiniteBinding")),
    )
    if type(value) is not dict:
        raise ValueError("BindingObjectRequired")
    return cast(dict[str, Any], value)


def inventory(bindings: dict[str, Any]) -> dict[str, Any]:
    if (
        set(bindings) != {"python", "node", "variants"}
        or type(bindings["variants"]) is not dict
        or set(bindings["variants"]) != {"reference", "candidate"}
    ):
        raise ValueError("ClosedBindingsRequired")
    result: dict[str, Any] = {"runtimes": {}, "variants": {}}
    for runtime in ("python", "node"):
        selector = bindings[runtime]
        if type(selector) is not str or not Path(selector).is_absolute():
            raise ValueError("RuntimeSelectorRequired")
        resolved = Path(selector).resolve(strict=True)
        result["runtimes"][runtime] = {
            "selector": selector,
            "resolved": binding(resolved, maximum=MAX_RUNTIME_FILE),
        }
    for variant, selected in bindings["variants"].items():
        if (
            type(selected) is not dict
            or set(selected) != {"worker", "python_sdk", "node_sdk"}
            or any(type(value) is not str for value in selected.values())
        ):
            raise ValueError("ClosedVariantBindingRequired")
        item: dict[str, Any] = {"worker": binding(Path(selected["worker"]))}
        for runtime in ("python", "node"):
            root = canonical(Path(selected[runtime + "_sdk"]), directory=True)
            files: list[dict[str, Any]] = []
            total_bytes = 0
            entries = 0
            for path in root.rglob("*"):
                entries += 1
                if entries > 20000:
                    raise ValueError("SdkInventoryBound")
                if path.is_symlink():
                    raise ValueError("SdkSymlinkRefused")
                if path.is_file():
                    total_bytes += path.stat().st_size
                    if len(files) >= MAX_SDK_FILES or total_bytes > MAX_SDK_BYTES:
                        raise ValueError("SdkInventoryBound")
                    files.append(binding(path))
            if not files:
                raise ValueError("EmptySdkInventory")
            files.sort(key=lambda value: value["path"])
            item[runtime] = {
                "root": str(root),
                "files": files,
                "sha256": hashlib.sha256(encoded(files)).hexdigest(),
            }
        result["variants"][variant] = item
    if (
        result["variants"]["reference"]["worker"]["sha256"]
        == result["variants"]["candidate"]["worker"]["sha256"]
    ):
        raise ValueError("DistinctWorkersRequired")
    return result


def admit_output(output: Path, bindings: dict[str, Any], checkout: Path) -> None:
    if output.exists() or output.is_symlink():
        raise ValueError("FreshOutputRequired")
    if (
        not output.is_absolute()
        or output.parent.resolve(strict=True) != output.parent
        or any(part.is_symlink() for part in output.parents)
    ):
        raise ValueError("CanonicalFreshOutputParentRequired")
    if output.is_relative_to(checkout.resolve()):
        raise ValueError("OutputInsideSourceCheckout")
    for selected in bindings["variants"].values():
        for runtime in ("python", "node"):
            if output.is_relative_to(
                Path(selected[runtime + "_sdk"]).resolve(strict=True)
            ):
                raise ValueError("OutputInsideSelectedSdk")


def write(path: Path, value: Any, *, maximum: int = MAX_FILE) -> dict[str, Any]:
    data = encoded(value)
    if len(data) > maximum:
        raise ValueError("GeneratedFileSizeBound")
    with path.open("xb") as stream:
        stream.write(data)
    return binding(path)


def prepare(bindings_path: Path, output: Path, seed: int = 1500) -> dict[str, Any]:
    from durable_update_evidence import DURABILITY, first_variant, schedule, validate_plan
    if type(seed) is not int or not 0 <= seed <= 2**32 - 1:
        raise ValueError("PlainSeedRequired")
    canonical(bindings_path)
    if bindings_path.stat().st_size > MAX_INPUT:
        raise ValueError("BindingsSizeBound")
    bindings = decode(bindings_path.read_bytes())
    before = inventory(bindings)
    admit_output(output, bindings, Path(__file__).resolve().parents[1])
    source = Path(__file__).resolve().parent
    sources = preparation_sources()
    inputs = [binding(bindings_path), *[binding(source / name) for name in sources]]
    output.mkdir()
    result: dict[str, Any] = {
        "preparation_complete": False,
        "execution_performed": False,
        "execution_available": False,
        "release_qualified": False,
        "performance_qualified": False,
        "missing_execution_components": list(MISSING),
    }
    try:
        frozen = output / "harness"
        frozen.mkdir()
        for name in sources:
            with (frozen / name).open("xb") as stream:
                stream.write((source / name).read_bytes())
        fixtures = output / "fixtures"
        fixtures.mkdir()
        recipes: dict[tuple[int, str], dict[str, Any]] = {}
        for count in COUNTS:
            for workload in WORKLOADS:
                prefix = fixtures / f"{count}-{workload}"
                value = recipe(count, workload)
                recipe_binding = write(
                    prefix.with_suffix(".recipe.json"), value, maximum=MAX_CONFIG
                )
                corpus_path = prefix.with_suffix(".corpus.jsonl")
                with corpus_path.open("xb") as stream:
                    for document in corpus(value):
                        stream.write(encoded(document))
                recipes[count, workload] = {
                    "recipe": recipe_binding,
                    "corpus": binding(corpus_path),
                    "intents": write(
                        prefix.with_suffix(".intents.json"),
                        intents(value),
                        maximum=64 * 1024,
                    ),
                }
        reducer = {
            "schema": "cigar.durable-update-plan.v1",
            "id": "durable-acceptance-preparation",
            "purpose": "acceptance",
            "seed": seed,
            "cohorts": 8,
            "document_counts": list(COUNTS),
            "runtimes": ["python", "node"],
            "workloads": list(WORKLOADS),
            "updates_per_phase": 12,
            "warmup_updates": 2,
            "min_reads_per_phase": 32,
            "variants": {
                variant: {
                    "worker_sha256": value["worker"]["sha256"],
                    "sdk_sha256": {
                        runtime: value[runtime]["sha256"]
                        for runtime in ("python", "node")
                    },
                    "store_mode": "sqlite-checkpoint.v1"
                    if variant == "reference"
                    else "sqlite-rows.v1",
                }
                for variant, value in before["variants"].items()
            },
            "fixtures": {
                str(count): hashlib.sha256(
                    encoded([recipes[count, workload] for workload in WORKLOADS])
                ).hexdigest()
                for count in COUNTS
            },
            "durability": dict(DURABILITY),
            "environment_sha256": hashlib.sha256(encoded(before)).hexdigest(),
        }
        validate_plan(reducer)
        cases = []
        cases_dir = output / "cases"
        cases_dir.mkdir()
        for position, cell in enumerate(schedule(reducer)):
            count, runtime, workload, cohort = cell
            first = first_variant(reducer, cell)
            for variant in (
                first,
                "candidate" if first == "reference" else "reference",
            ):
                name = f"{position:03d}-{count}-{runtime}-{workload}-{cohort}-{variant}"
                domain = f"durable-acceptance-{count}-{runtime}-{workload}-{cohort}"
                expectation = {
                    "schema": "cigar.acceptance-expectation-recipe.v1",
                    "domain": domain,
                    "fixture_inputs": recipes[count, workload],
                    "applied_indices": list(range(39)),
                    "resume_permanent_state_index": 38,
                    "expectation_authority": "original deterministic recipe and normalized intents, never SDK output",
                }
                expected_binding = write(
                    cases_dir / (name + ".expected-recipe.json"),
                    expectation,
                    maximum=MAX_CONFIG,
                )
                config = {
                    "schema": "cigar.acceptance-case.v1",
                    "name": name,
                    "pair_position": position,
                    "documents": count,
                    "runtime": runtime,
                    "workload": workload,
                    "cohort": cohort,
                    "variant": variant,
                    "domain": domain,
                    "fixture_inputs": recipes[count, workload],
                    "expected_recipe": expected_binding,
                    "sdk_root": before["variants"][variant][runtime]["root"],
                    "worker": before["variants"][variant]["worker"],
                    "journal_limit": 3,
                    "durability": dict(DURABILITY),
                    "execution_available": False,
                }
                cases.append(
                    {
                        "name": name,
                        "pair_position": position,
                        "variant": variant,
                        "config": write(
                            cases_dir / (name + ".config.json"),
                            config,
                            maximum=MAX_CONFIG,
                        ),
                    }
                )
        if (
            len(cases) != 256
            or inventory(bindings) != before
            or any(binding(Path(item["path"])) != item for item in inputs)
        ):
            raise ValueError("PreparationInputDrift")
        files = [binding(path) for path in sorted(output.rglob("*")) if path.is_file()]
        manifest = {
            "schema": "cigar.durable-acceptance-registration.v1",
            "preparation_only": True,
            "execution_available": False,
            "release_qualified": False,
            "performance_qualified": False,
            "environment_binding_kind": "planned-input-inventory.v1; isolated hardware not observed",
            "reducer_plan": reducer,
            "case_count": 256,
            "paired_cohorts": 128,
            "cases": cases,
            "inputs": inputs,
            "sdk_runtime_inventory": before,
            "generated_files": files,
            "missing_execution_components": list(MISSING),
        }
        write(output / "registration.json", manifest, maximum=4 * 1024 * 1024)
        result.update(preparation_complete=True, case_count=256, paired_cohorts=128)
    except Exception as error:
        result["error_class"] = type(error).__name__
        raise
    finally:
        write(output / "preparation-result.json", result)
    return result


def execute(_: Path, __: Path, seed: int = 1500) -> None:
    raise ValueError("AcceptanceExecutionUnavailable:" + ",".join(MISSING))


def strict_record(value: Any, keys: set[str], code: str) -> dict[str, Any]:
    if type(value) is not dict or set(value) != keys:
        raise ValueError(code)
    return cast(dict[str, Any], value)


def strict_binding(value: Any) -> dict[str, Any]:
    item = strict_record(
        value, {"path", "bytes", "sha256"}, "StrictFileBindingRequired"
    )
    if (
        type(item["path"]) is not str
        or len(item["path"]) > 4096
        or not Path(item["path"]).is_absolute()
        or type(item["bytes"]) is not int
        or not 0 <= item["bytes"] <= MAX_FILE
        or type(item["sha256"]) is not str
        or len(item["sha256"]) != 64
        or any(c not in "0123456789abcdef" for c in item["sha256"])
    ):
        raise ValueError("StrictFileBindingRequired")
    return item


def verify_registration(output: Path) -> dict[str, Any]:
    """Check complete prepared semantics; an editable manifest is not authentication."""
    from durable_update_evidence import DURABILITY, first_variant, schedule, validate_plan
    sources = preparation_sources()
    canonical(output, directory=True)
    manifest_path = canonical(output / "registration.json")
    if manifest_path.stat().st_size > 4 * 1024 * 1024:
        raise ValueError("RegistrationSizeBound")
    manifest = strict_record(
        decode(manifest_path.read_bytes(), maximum=4 * 1024 * 1024),
        {
            "schema",
            "preparation_only",
            "execution_available",
            "release_qualified",
            "performance_qualified",
            "environment_binding_kind",
            "reducer_plan",
            "case_count",
            "paired_cohorts",
            "cases",
            "inputs",
            "sdk_runtime_inventory",
            "generated_files",
            "missing_execution_components",
        },
        "ClosedRegistrationRequired",
    )
    if (
        manifest["schema"] != "cigar.durable-acceptance-registration.v1"
        or manifest["preparation_only"] is not True
        or manifest["execution_available"] is not False
        or manifest["release_qualified"] is not False
        or manifest["performance_qualified"] is not False
        or manifest["environment_binding_kind"]
        != "planned-input-inventory.v1; isolated hardware not observed"
        or manifest["missing_execution_components"] != list(MISSING)
    ):
        raise ValueError("PreparationOnlyRegistrationRequired")
    if (
        type(manifest["case_count"]) is not int
        or manifest["case_count"] != 256
        or type(manifest["paired_cohorts"]) is not int
        or manifest["paired_cohorts"] != 128
        or type(manifest["cases"]) is not list
        or len(manifest["cases"]) != 256
        or type(manifest["generated_files"]) is not list
        or not 1 <= len(manifest["generated_files"]) <= 2000
        or type(manifest["inputs"]) is not list
        or len(manifest["inputs"]) != 1 + len(sources)
    ):
        raise ValueError("CompleteAcceptanceMatrixRequired")
    reducer = validate_plan(manifest["reducer_plan"])
    if (
        reducer["purpose"] != "acceptance"
        or reducer["cohorts"] != 8
        or reducer["updates_per_phase"] != 12
        or reducer["min_reads_per_phase"] != 32
    ):
        raise ValueError("CompleteAcceptanceMatrixRequired")
    recorded = [strict_binding(item) for item in manifest["generated_files"]]
    inputs = [strict_binding(item) for item in manifest["inputs"]]
    generated = {item["path"]: item for item in recorded}
    if (
        len(generated) != len(recorded)
        or sum(item["bytes"] for item in recorded) > 64 * 1024 * 1024
    ):
        raise ValueError("GeneratedMembershipChanged")
    for item in recorded:
        if not Path(item["path"]).is_relative_to(output):
            raise ValueError("GeneratedPathOutsideRegistration")
    actual_members = set()
    for index, path in enumerate(output.rglob("*")):
        if index >= 2000:
            raise ValueError("GeneratedMembershipChanged")
        if path.is_file() or path.is_symlink():
            actual_members.add(path)
    expected_members = {Path(name) for name in generated} | {
        manifest_path,
        output / "preparation-result.json",
    }
    if actual_members != expected_members:
        raise ValueError("GeneratedMembershipChanged")
    for item in [*recorded, *inputs]:
        if binding(Path(item["path"])) != item:
            raise ValueError("RegisteredFileChanged")
    source = Path(__file__).resolve().parent
    if [item["path"] for item in inputs[1:]] != [
        str(source / name) for name in sources
    ]:
        raise ValueError("RegisteredSourceMembershipRequired")
    for name, item in zip(sources, inputs[1:], strict=True):
        frozen = generated.get(str(output / "harness" / name))
        if frozen is None or (frozen["bytes"], frozen["sha256"]) != (
            item["bytes"],
            item["sha256"],
        ):
            raise ValueError("FrozenSourceBindingRequired")
    original = decode(Path(inputs[0]["path"]).read_bytes())
    observed_inventory = inventory(original)
    if encoded(observed_inventory) != encoded(manifest["sdk_runtime_inventory"]):
        raise ValueError("SdkRuntimeMembershipChanged")
    if (
        reducer["environment_sha256"]
        != hashlib.sha256(encoded(observed_inventory)).hexdigest()
    ):
        raise ValueError("PlannedEnvironmentBindingRequired")
    expected_variants = {
        variant: {
            "worker_sha256": value["worker"]["sha256"],
            "sdk_sha256": {
                runtime: value[runtime]["sha256"] for runtime in ("python", "node")
            },
            "store_mode": "sqlite-checkpoint.v1"
            if variant == "reference"
            else "sqlite-rows.v1",
        }
        for variant, value in observed_inventory["variants"].items()
    }
    if encoded(reducer["variants"]) != encoded(expected_variants):
        raise ValueError("ReducerArtifactBindingRequired")
    fixtures: dict[tuple[int, str], dict[str, Any]] = {}
    for count in COUNTS:
        for workload in WORKLOADS:
            prefix = output / "fixtures" / f"{count}-{workload}"
            paths = {
                "recipe": prefix.with_suffix(".recipe.json"),
                "corpus": prefix.with_suffix(".corpus.jsonl"),
                "intents": prefix.with_suffix(".intents.json"),
            }
            if any(str(path) not in generated for path in paths.values()):
                raise ValueError("RegisteredFixtureMembershipRequired")
            value = recipe(count, workload)
            if (
                paths["recipe"].read_bytes() != encoded(value)
                or paths["corpus"].read_bytes()
                != b"".join(encoded(doc) for doc in corpus(value))
                or paths["intents"].read_bytes() != encoded(intents(value))
            ):
                raise ValueError("CanonicalFixtureFilesRequired")
            fixtures[count, workload] = {
                key: generated[str(path)] for key, path in paths.items()
            }
    for count in COUNTS:
        if (
            reducer["fixtures"][str(count)]
            != hashlib.sha256(
                encoded([fixtures[count, workload] for workload in WORKLOADS])
            ).hexdigest()
        ):
            raise ValueError("ReducerFixtureBindingRequired")
    position_in_cases = 0
    for position, cell in enumerate(schedule(reducer)):
        count, runtime, workload, cohort = cell
        first = first_variant(reducer, cell)
        for variant in (first, "candidate" if first == "reference" else "reference"):
            name = f"{position:03d}-{count}-{runtime}-{workload}-{cohort}-{variant}"
            config_path = output / "cases" / (name + ".config.json")
            expected_path = output / "cases" / (name + ".expected-recipe.json")
            if str(config_path) not in generated or str(expected_path) not in generated:
                raise ValueError("RegisteredCaseMembershipRequired")
            expected_case = {
                "name": name,
                "pair_position": position,
                "variant": variant,
                "config": generated[str(config_path)],
            }
            case = strict_record(
                manifest["cases"][position_in_cases],
                set(expected_case),
                "ClosedCaseRecordRequired",
            )
            strict_binding(case["config"])
            if encoded(case) != encoded(expected_case):
                raise ValueError("OrderedPairedCaseRequired")
            if (
                generated[str(config_path)]["bytes"] > MAX_CONFIG
                or generated[str(expected_path)]["bytes"] > MAX_CONFIG
            ):
                raise ValueError("CompactCaseConfigurationRequired")
            domain = f"durable-acceptance-{count}-{runtime}-{workload}-{cohort}"
            expectation = {
                "schema": "cigar.acceptance-expectation-recipe.v1",
                "domain": domain,
                "fixture_inputs": fixtures[count, workload],
                "applied_indices": list(range(39)),
                "resume_permanent_state_index": 38,
                "expectation_authority": "original deterministic recipe and normalized intents, never SDK output",
            }
            expected_config = {
                "schema": "cigar.acceptance-case.v1",
                "name": name,
                "pair_position": position,
                "documents": count,
                "runtime": runtime,
                "workload": workload,
                "cohort": cohort,
                "variant": variant,
                "domain": domain,
                "fixture_inputs": fixtures[count, workload],
                "expected_recipe": generated[str(expected_path)],
                "sdk_root": observed_inventory["variants"][variant][runtime]["root"],
                "worker": observed_inventory["variants"][variant]["worker"],
                "journal_limit": 3,
                "durability": dict(DURABILITY),
                "execution_available": False,
            }
            if decode(
                config_path.read_bytes()
            ) != expected_config or config_path.read_bytes() != encoded(
                expected_config
            ):
                raise ValueError("CanonicalCaseConfigurationRequired")
            if expected_path.read_bytes() != encoded(expectation):
                raise ValueError("CanonicalExpectedRecipeRequired")
            position_in_cases += 1
    return manifest
