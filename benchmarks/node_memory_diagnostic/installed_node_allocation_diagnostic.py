"""Reproduce a pinned accelerated Node allocation diagnostic; never endurance.

The plan digest is selected by the controller before executing any plan helpers.
No SDK edits, network/downloads, VM actions, or storage images are performed.
"""
from __future__ import annotations

import argparse
import hashlib
from importlib.abc import ExecutionLoader
from types import ModuleType
import json
import os
import signal
import stat
import sys
from pathlib import Path
from typing import Any, cast

HELPERS = {"citation_oracle.mjs", "allocation-actor.mjs", "bounded.py", "collect.py", "node_resources.mjs", "run.py", "npm-global.conf", "npm-user.conf", "harness/broker_load.py", "harness/broker_load.v1.json", "harness/broker_storage.py", "harness/shared_views.py"}

def require(ok: bool, code: str) -> None:
    if not ok:
        raise ValueError(code)

def read_pin(row: dict[str, object], maximum: int = 256 * 1024 * 1024) -> bytes:
    require(set(row) == {"path", "bytes", "sha256"}, "ClosedDiagnosticPinRequired")
    path = Path(str(row["path"]))
    require(path.is_absolute() and path.resolve(strict=True) == path and not path.is_symlink(), "CanonicalDiagnosticPinRequired")
    expected = row["bytes"]
    require(type(expected) is int and 0 <= expected <= maximum, "DiagnosticPinBound")
    expected = cast(int, expected)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode), "RegularDiagnosticPinRequired")
        value = bytearray()
        digest = hashlib.sha256()
        size = 0
        while True:
            block = os.read(fd, 65536)
            if not block:
                break
            size += len(block)
            require(size <= expected, "DiagnosticPinDrift")
            digest.update(block)
            if maximum <= 1024 * 1024:
                value.extend(block)
        def stable(r: os.stat_result) -> tuple[int, ...]:
            return (r.st_dev, r.st_ino, r.st_mode, r.st_uid, r.st_gid, r.st_size, r.st_mtime_ns, r.st_ctime_ns)
        require(stable(before) == stable(os.fstat(fd)) == stable(path.lstat()) and path.resolve(strict=True) == path and size == expected and digest.hexdigest() == row["sha256"], "DiagnosticPinDrift")
        return bytes(value)
    finally:
        os.close(fd)

def shutdown_contract(*, platform: str, returncode: int | None, cleanup_complete: bool,
                      thread_alive: bool, pipes: dict[str, bool | None], started_ns: int,
                      original_end_ns: int, finished_ns: int) -> dict[str, object]:
    require(platform == "darwin" and type(returncode) is int and returncode == -9, "ExpectedForcedWorkerTerminationRequired")
    require(cleanup_complete is True and thread_alive is False and set(pipes) == {"stdin", "stdout", "stderr"} and all(x is None or x is True for x in pipes.values()), "OwnedWorkerCleanupIncomplete")
    require(all(type(x) is int for x in (started_ns, original_end_ns, finished_ns)) and started_ns <= finished_ns <= original_end_ns and original_end_ns - started_ns == 5_000_000_000, "OriginalWorkerCleanupDeadline")
    return {"forced_termination": "SIGKILL", "graceful_exit_claimed": False, "cleanup_complete": True}

def strict_json(raw: bytes) -> dict[str, Any]:
    require(len(raw) <= 1024 * 1024, 'DiagnosticJsonBound')
    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            require(key not in result, 'DuplicateDiagnosticKey')
            result[key] = value
        return result
    value = json.loads(raw, object_pairs_hook=pairs)
    require(type(value) is dict, 'DiagnosticObjectRequired')
    return cast(dict[str, Any], value)

def pin(path: Path) -> dict[str, Any]:
    require(path.is_absolute() and path.resolve(strict=True) == path and not path.is_symlink(), 'CanonicalArtifactRequired')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_size <= 256 * 1024 * 1024, 'ArtifactBound')
        digest = hashlib.sha256()
        size = 0
        while block := os.read(fd, 65536):
            size += len(block)
            require(size <= before.st_size, 'ArtifactDrift')
            digest.update(block)
        def fields(s: os.stat_result) -> tuple[int, ...]:
            return (s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
        require(fields(before) == fields(os.fstat(fd)) == fields(path.lstat()) and size == before.st_size and path.resolve(strict=True) == path, 'ArtifactDrift')
        row = {'path': str(path), 'bytes': size, 'sha256': digest.hexdigest()}
    finally:
        os.close(fd)
    read_pin(row)
    return row

def inventory(root: Path) -> list[dict[str, Any]]:
    require(root.is_absolute() and root.resolve(strict=True) == root and root.is_dir(), 'CanonicalArtifactRootRequired')
    rows: list[dict[str, Any]] = []
    for directory, directories, files in os.walk(root, followlinks=False):
        for name in directories:
            require(not (Path(directory) / name).is_symlink(), 'ArtifactDirectorySymlink')
        for name in sorted(files):
            rows.append(pin(Path(directory) / name))
            require(len(rows) <= 8192 and sum(row['bytes'] for row in rows) <= 512 * 1024 * 1024, 'ArtifactInventoryBound')
    require(bool(rows), 'EmptyArtifactInventory')
    return rows

def prepare(*, output: Path, node: Path, python_sdk: Path, reference_sdk: Path,
            candidate_sdk: Path, worker: Path, phase_cycles: list[int], sample_every: int,
            driver_seconds: int, outer_seconds: int) -> dict[str, Any]:
    require(sys.platform == 'darwin', 'RegisteredDarwinProfileRequired')
    require(output.is_absolute() and output.parent.resolve(strict=True) == output.parent and not output.exists() and not output.is_symlink(), 'ExclusiveDiagnosticOutputRequired')
    require(1 <= len(phase_cycles) <= 8 and all(type(x) is int and 1 <= x <= 86400 for x in phase_cycles) and sum(phase_cycles) <= 86400, 'DiagnosticCyclesBound')
    require(type(sample_every) is int and 1 <= sample_every <= sum(phase_cycles), 'DiagnosticSamplingBound')
    require(type(driver_seconds) is int and type(outer_seconds) is int and 1 <= driver_seconds <= 870 and driver_seconds + 10 <= outer_seconds <= 900, 'DiagnosticDeadlineBound')
    source = Path(__file__).resolve().parent
    manifest = strict_json((source / 'helpers.json').read_bytes())
    require(set(manifest) == HELPERS, 'CompleteDiagnosticHelperClosureRequired')
    require(all(set(row) == {'bytes', 'sha256'} for row in manifest.values()), 'ClosedHelperManifestRequired')
    copied = {name: read_pin({'path': str(source / 'helpers' / name), **row}, 1024 * 1024) for name, row in manifest.items()}
    rows = [pin(node), pin(Path(sys.executable).resolve()), pin(worker)]
    for root in (python_sdk, reference_sdk.parent, candidate_sdk.parent):
        rows.extend(inventory(root))
    rows.extend([pin(reference_sdk), pin(candidate_sdk)])
    rows = list({row['path']: row for row in rows}.values())
    require(len(rows) + len(HELPERS) <= 8192 and sum(row['bytes'] for row in rows) + sum(len(body) for body in copied.values()) <= 768 * 1024 * 1024, 'GlobalArtifactInventoryBound')
    for row in rows:
        read_pin(row)
    rows.extend({'path': str(output / name), 'bytes': len(body), 'sha256': hashlib.sha256(body).hexdigest()} for name, body in copied.items())
    plan = {'schema': 'cigar.public-node-memory-diagnostic.v1', 'python': str(Path(sys.executable).resolve()),
            'node': str(node), 'python_sdk': str(python_sdk), 'worker': str(worker),
            'sdks': {'reference': str(reference_sdk), 'candidate': str(candidate_sdk)},
            'order': ['reference', 'candidate'], 'phase_cycles': phase_cycles, 'sample_every': sample_every,
            'driver_alarm_seconds': driver_seconds, 'outer_child_deadline_seconds': outer_seconds,
            'cleanup_seconds': 5, 'forced_gc': False, 'profiler': False, 'release_qualified': False,
            'platform_profile': 'darwin/v24.19.0/forced-worker-SIGKILL-v1',
            'root_cause_confirmed': False, 'inputs': rows, 'corpus_documents': 1284,
            'citation_oracle': 'cigar.document.v1/ascii-single-line-fixture/v1',
            'limitations': ['Accelerated single-client diagnosis, not endurance acceptance',
                            'Sequential arms cannot establish a throughput ratio',
                            'Operation-spaced samples can miss transient peaks',
                            'Harness allocation counters are synthetic and not retention evidence']}
    payload = json.dumps(plan, indent=2).encode()
    require(len(payload) <= 1024 * 1024, 'DiagnosticJsonBound')
    output.mkdir(mode=0o700)
    for name, body in copied.items():
        path = output / name
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with path.open('xb') as stream:
            stream.write(body)
        path.chmod(0o600)
    (output / 'tmp').mkdir(mode=0o700)
    with (output / 'plan.json').open('xb') as stream:
        stream.write(payload)
    (output / 'plan.json').chmod(0o600)
    return pin(output / 'plan.json')

class _BundledCollector(ExecutionLoader):
    """Keep the exact verified bytes in memory, independent of the staged file."""

    def __init__(self, directory: Path, helpers: dict[str, bytes]) -> None:
        manifest = strict_json(Path(__file__).with_name("helpers.json").read_bytes())
        observed = {name: {"bytes": len(body), "sha256": hashlib.sha256(body).hexdigest()}
                    for name, body in helpers.items()}
        require(observed == manifest, "BundledDiagnosticHelpersRequired")
        self.path = str(directory / "collect.py")
        self.source = helpers["collect.py"].decode("utf-8")

    def get_filename(self, fullname: str) -> str:
        return self.path

    def get_source(self, fullname: str) -> str:
        return self.source


def execute(plan_path: Path, plan_sha256: str) -> int:
    plan = strict_json(read_pin({'path': str(plan_path), 'bytes': plan_path.stat().st_size, 'sha256': plan_sha256}, 1024 * 1024))
    require(plan['schema'] == 'cigar.public-node-memory-diagnostic.v1' and plan['cleanup_seconds'] == 5 and plan['forced_gc'] is False and plan['profiler'] is False and plan['release_qualified'] is False, 'RegisteredDiagnosticScopeRequired')
    require(plan['python'] == str(Path(sys.executable).resolve()), 'PinnedPythonRequired')
    require(sys.platform == 'darwin' and plan['platform_profile'] == 'darwin/v24.19.0/forced-worker-SIGKILL-v1', 'RegisteredDarwinProfileRequired')
    require(len(plan['inputs']) <= 8192 and sum(row['bytes'] for row in plan['inputs']) <= 768 * 1024 * 1024, 'GlobalArtifactInventoryBound')
    require(plan['order'] == ['reference', 'candidate'] and plan['corpus_documents'] == 1284 and plan['citation_oracle'] == 'cigar.document.v1/ascii-single-line-fixture/v1', 'OriginalFixtureRequired')
    require(type(plan['driver_alarm_seconds']) is int and type(plan['outer_child_deadline_seconds']) is int and 1 <= plan['driver_alarm_seconds'] <= 870 and plan['driver_alarm_seconds'] + 10 <= plan['outer_child_deadline_seconds'] <= 900, 'DiagnosticDeadlineBound')
    require(1 <= len(plan['phase_cycles']) <= 8 and all(type(x) is int and 1 <= x <= 86400 for x in plan['phase_cycles']) and sum(plan['phase_cycles']) <= 86400 and type(plan['sample_every']) is int and 1 <= plan['sample_every'] <= sum(plan['phase_cycles']), 'DiagnosticCyclesBound')
    source = plan_path.parent
    helpers: dict[str, bytes] = {}
    for row in plan['inputs']:
        path = Path(row['path'])
        name = str(path.relative_to(source)) if path.is_relative_to(source) else None
        body = read_pin(row, 1024 * 1024 if name in HELPERS else 256 * 1024 * 1024)
        if name in HELPERS:
            require(name not in helpers, 'DuplicateDiagnosticHelper')
            helpers[name] = body
    require(set(helpers) == HELPERS and not (source / 'outer-result.json').exists() and not (source / 'result.json').exists(), 'UnconsumedDiagnosticRequired')
    loader = _BundledCollector(source, helpers)
    collector = ModuleType("__main__")
    collector.__file__ = loader.path
    signal.alarm(0)
    loader.exec_module(collector)
    signal.alarm(30)
    result = strict_json((source / 'result.json').read_bytes())
    require(result['passed'] is True and len(result['arms']) == 2, 'DiagnosticFailed')
    for arm in result['arms']:
        shutdown_contract(platform=sys.platform, returncode=arm['worker_returncode'],
                          cleanup_complete=arm['broker_cleanup_complete'], thread_alive=arm['worker_io_thread_alive'],
                          pipes=arm['worker_owned_pipe_closed'], started_ns=arm['worker_cleanup_started_ns'],
                          original_end_ns=arm['worker_cleanup_original_end_ns'], finished_ns=arm['worker_cleanup_finished_ns'])
    for row in plan['inputs']:
        read_pin(row)
    return 0

def main() -> int:
    def expire(*_: object) -> None:
        raise TimeoutError('DiagnosticPrerequisiteDeadline')
    signal.signal(signal.SIGALRM, expire)
    signal.alarm(30)
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    p = commands.add_parser('prepare')
    for name in ('output', 'node', 'python-sdk', 'reference-sdk', 'candidate-sdk', 'worker'):
        p.add_argument('--' + name, type=Path, required=True)
    p.add_argument('--phase-cycles', nargs='+', type=int, default=[21600] * 4)
    p.add_argument('--sample-every', type=int, default=1000)
    p.add_argument('--driver-seconds', type=int, default=870)
    p.add_argument('--outer-seconds', type=int, default=900)
    p = commands.add_parser('run')
    p.add_argument('--plan', type=Path, required=True)
    p.add_argument('--plan-sha256', required=True)
    args = vars(parser.parse_args())
    command = args.pop('command')
    try:
        if command == 'prepare':
            print(json.dumps(prepare(**args)))
            return 0
        return execute(args['plan'], args['plan_sha256'])
    finally:
        signal.alarm(0)

if __name__ == '__main__':
    raise SystemExit(main())
