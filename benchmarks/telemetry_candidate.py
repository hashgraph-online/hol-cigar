"""Freeze a fresh telemetry plan from the installed candidate and registered inputs."""

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from broker_endurance import bind_archive, check_candidate, host_profile
from telemetry_overhead import pin, prepare, validate_registration
from telemetry_overhead_support import authenticate, publish, read_json, require

# Freeze the approved order, seed, fixture and all twelve pre-treatment rendering digests.
REGISTERED = "8de9428a00594a8499b242df2ee6724dbff91cbe9bdb581ad4d7f8a8809a4395"


def check_registration(registration):
    validate_registration(registration)
    payload = json.dumps(registration, sort_keys=True, separators=(",", ":")).encode()
    require(hashlib.sha256(payload).hexdigest() == REGISTERED, "UnregisteredCandidateStudy")


def register(args):
    inputs = {}

    def include(path, expected=None):
        record = pin(path)
        if expected is not None:
            require(record["sha256"] == expected, "InputDigestMismatch")
        inputs[record["path"]] = record
        return record

    def inventory(root):
        for path in root.rglob("*"):
            require(not path.is_symlink(), "LinkedInput")
            if path.is_file() and "__pycache__" not in path.parts:
                yield path

    install = args.installed
    receipt = read_json(install / "result.json")
    actual = read_json(install / "plan.json")
    require(receipt["passed"] is True and receipt["kind"] == actual["kind"] == "candidate")
    require(receipt["declared_source_commit"] == args.commit == actual["source_commit"])
    require(actual["platform"] == "darwin-arm64" and host_profile() == "aarch64-apple-darwin")
    candidate = read_json(args.candidate)
    native = candidate["workers"][actual["platform"]]
    probes = receipt["probes"]
    paths = {lang: Path(probes[lang]["package_root"]) for lang in ("python", "node")}
    paths.update(worker=Path(probes["python"]["worker_path"]),
                 python_archive=Path(actual["wheel"]["path"]), node_archive=Path(actual["npm"]["path"]))
    bindings = {lang: bind_archive(paths[lang + "_archive"], paths[lang], lang) for lang in ("python", "node")}
    check_candidate(candidate, native, host_profile(), args.commit, paths, bindings)
    workers = []
    for lang in ("python", "node"):
        workers.append(include(probes[lang]["worker_path"], native["worker"]["sha256"]))
        for path in inventory(paths[lang]):
            include(path, bindings[lang][path.relative_to(paths[lang]).as_posix()])
    launcher = install / "python/bin/python"
    require(launcher.is_symlink() and str(launcher.resolve()) == actual["python"]["path"])
    for name in ("python", "node"):
        include(actual[name]["path"], actual[name]["sha256"])
    for dep in actual["python_dependencies"] + actual["node_dependencies"]:
        include(dep["path"], dep["sha256"])
    for root in (paths["python"].parent / "google", paths["node"].parents[1] / "@bufbuild"):
        require(root.is_dir(), "MissingProtobuf")
        for path in inventory(root):
            include(path)
    archives = [include(actual[k]["path"], actual[k]["sha256"]) for k in ("wheel", "npm")]
    protocols = Path(__file__).parents[1] / "docs/proposals"
    for path in (args.candidate, install / "plan.json", install / "result.json", args.order,
                 args.providers, Path(__file__), protocols / "context-sdk-0.15.0-telemetry-overhead-protocol.md"):
        include(path)

    order = read_json(args.order)
    registration = order["registration"]
    check_registration(registration)
    reference = order["independent_expected_rendering"]
    authenticate(reference)
    include(reference["path"], reference["sha256"])
    oracle = read_json(reference["path"])
    require(oracle["fixture"]["sha256"] == registration["fixture_sha256"]
            and oracle["expected_rendered_sha256"] == registration["expected_rendered_sha256"],
            "RenderingReferenceMismatch")

    # Take only the provider closure from the earlier catalog. Its SDKs, workers,
    # runtimes and measurement permissions are deliberately never carried over.
    source = read_json(args.providers)
    previous = {row["path"]: row["sha256"] for row in source["pins"]}
    py_provider = Path(source["python"]["provider_root"])
    node_provider = Path(source["node"]["provider_package"])
    for root in (py_provider, node_provider.parent):
        files = {str(path) for path in inventory(root)}
        require(files and files - {str(node_provider)} == {
            p for p in previous if Path(p).is_relative_to(root) and p != str(node_provider)
            and "__pycache__" not in Path(p).parts
        }, "ProviderInventoryMismatch")
        for path in files:
            include(path, previous.get(path))
    for dist in ("api", "sdk"):
        require((py_provider / f"opentelemetry_{dist}-1.45.2.dist-info/METADATA").is_file())
    for dist in ("sdk-metrics", "resources"):
        pkg = node_provider.parent / "node_modules/@opentelemetry" / dist / "package.json"
        require(read_json(pkg)["version"] == "2.11.0")
    node = paths["node"]
    output = args.output
    output.mkdir(mode=0o700)
    catalog = {
        "schema": "cigar.telemetry-overhead.integration-input-catalog.v1",
        "candidate": inputs[str(args.candidate)],
        "source_commit": args.commit,
        "installation": inputs[str(install / "result.json")],
        "order": inputs[str(args.order)],
        "providers": inputs[str(args.providers)],
        "python": {"launcher": str(launcher), "sdk_root": str(paths["python"]),
                   "canonical_target": str(launcher.resolve()), "provider_root": str(py_provider),
                   "runtime_version": probes["python"]["runtime_version"]},
        "node": {"executable": actual["node"]["path"], "sdk_root": str(node),
                 "context_entry": str(node / "dist/context-api.js"),
                 "telemetry_entry": str(node / "dist/telemetry.js"),
                 "isolation_entry": str(node / "dist/telemetry-isolation.js"),
                 "provider_package": str(node_provider), "runtime_version": probes["node"]["runtime_version"]},
        "launcher_symlink": {"path": str(launcher), "target": os.readlink(launcher),
                             "resolved": str(launcher.resolve())},
        "pins": sorted(inputs.values(), key=lambda row: row["path"]),
        "workers": workers, "archives": archives, "current_worker_sha256": workers[0]["sha256"],
        "execution_admitted": False, "release_qualified": False,
    }
    catalog_pin = publish(output / "catalog.json", catalog)
    config = {
        "input_catalog": catalog_pin, "registration": registration,
        "study_root": str(args.volume / (output.name + "-study")),
        "feasibility_root": str(args.volume / (output.name + "-baseline")),
        "host_admission": str(output / "host-admission.json"),
        "feasibility_admission": str(output / "baseline-review.json"),
    }
    publish(output / "config.json", config)
    prepare(output / "config.json", output / "plan.json")
    return pin(output / "plan.json")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("installed", "candidate", "order", "providers", "volume", "output"):
        parser.add_argument("--" + name, required=True, type=Path)
    parser.add_argument("--commit", required=True)
    print(json.dumps(register(parser.parse_args())))
