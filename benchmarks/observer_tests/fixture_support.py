"""Actual synthetic config and original OS/resource helpers; no SDK/native authority."""
from __future__ import annotations
import json
import os
from pathlib import Path
import subprocess
import sys
from typing import Any
SOURCE_ROOT = Path(os.environ.get('CIGAR_OBSERVER_SOURCE_ROOT', str(Path(__file__).resolve().parents[2] / 'tools')))
HARNESS_ROOT = Path(os.environ.get('CIGAR_OBSERVER_HARNESS_ROOT', str(Path(__file__).resolve().parents[1])))

def _load_dependencies():
    sys.path.insert(0, str(HARNESS_ROOT))
    sys.path.insert(0, str(SOURCE_ROOT))
    from durable_acceptance import MAX_RUNTIME_FILE, binding, preparation_sources
    from durable_acceptance_fixture import encoded, recipe
    from durable_acceptance_resources import ExecutableObserver, ResourceClient
    return (MAX_RUNTIME_FILE, binding, preparation_sources, encoded, recipe, ExecutableObserver, ResourceClient)
(MAX_RUNTIME_FILE, binding, preparation_sources, encoded, recipe, ExecutableObserver, ResourceClient) = _load_dependencies()

def write_private(path: Path, body: bytes) -> None:
    """Create an exclusive private fixture without changing the process umask."""
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(body)

def fixture(directory: Path, *, control: Path | None=None, start_resources: bool=True) -> tuple[dict[str, Any], Path, str, ResourceClient | None]:
    directory.mkdir(mode=448)
    sdk = directory / 'synthetic-sdk'
    sdk.mkdir(mode=448)
    (sdk / 'entry.txt').write_text('synthetic-not-sdk')
    archive = directory / 'synthetic-archive.txt'
    archive.write_text('synthetic-not-distribution')
    executable = binding(Path(ExecutableObserver().executable(os.getpid())), maximum=MAX_RUNTIME_FILE)
    sentinel = directory / 'synthetic-source.txt'
    sentinel.write_text('synthetic source closure member')
    workflow = ('compact_workflow.py', 'compact_workflow_control.py', 'compact_workflow_python.py', 'compact_workflow_node.mjs', 'compact_workflow_authority.py', 'compact_workflow_authority.mjs', 'compact_workflow_observer.mjs', 'installed_sdk_qualification.py')
    peers = sorted(set(preparation_sources()) | {'compact_workflow_observer.py'})
    sources = [binding(sentinel)] + [binding((SOURCE_ROOT / name).resolve()) for name in workflow] + [binding((HARNESS_ROOT / name).resolve()) for name in peers]
    value: dict[str, Any] = {'schema': 'cigar.compact-workflow-development-case.v1', 'runtime_name': 'python', 'runtime': executable, 'snapshot_runtime': executable, 'snapshot_python': executable['path'], 'worker': executable, 'compactor': {'worker': executable, 'completion_protocol': 'owned-stdio-release-byte.v2', 'preflight_flag': '--broker-compact-capabilities-stdio-v2', 'copy_flag': '--broker-compact-copy-stdio-v2', 'timeout_seconds': 60, 'max_checkpoint_bytes': 1048576, 'max_cells': 4000000, 'max_proof_bytes': 4294967296}, 'recipe': recipe(100, 'small-source'), 'domain': 'durable-acceptance-development-observer', 'mode': 'sqlite-checkpoint.v1', 'output': str(directory), 'sdk': str(sdk), 'sdk_package': str(sdk), 'sdk_entry': str(sdk / 'entry.txt'), 'sdk_cli': str(sdk / 'entry.txt'), 'storage_bounds': {'max_checkpoint_bytes': 1048576, 'max_database_bytes': 8388608, 'max_journal_records': 3}, 'graph': {'max_documents': 101}, 'retention': {}, 'control': str(SOURCE_ROOT / 'compact_workflow_control.py'), 'sources': sources, 'sdk_inventory': [binding(sdk / 'entry.txt')], 'artifact': binding(archive), 'observer_profile': 'cigar.development-independent-observer.v1'}
    path = directory / 'case-config.json'
    write_private(path, encoded(value))
    digest = binding(path)['sha256']
    specification = {'interval_ns': 100000000, 'max_gap_ns': 5000000000, 'max_records': 10000, 'max_bytes': 33554432, 'deadline_ns': 310000000000, 'actor_pid': os.getpid(), 'actor_executable': executable, 'pressure': {'specification': {'timeout_ns': 1000000000}, 'output': str(directory / 'unused-pressure')}}
    resources = ResourceClient(directory / 'resources', specification, python=executable['path'], private_controls=True) if start_resources else None
    if control is not None:
        value = {**value, 'control': str(control)}
    return (value, path, digest, resources)

def records(resources: ResourceClient) -> list[dict[str, Any]]:
    return [json.loads(line) for line in (resources.directory / 'samples.jsonl').read_bytes().splitlines()]

def spawn_mode(mode: str) -> Any:

    def spawn(*args: Any, **kwargs: Any) -> Any:
        return subprocess.Popen(*args, **kwargs, env={'PATH': '/usr/bin:/bin', 'CIGAR_SYNTHETIC_OBSERVER_MODE': mode, 'CIGAR_OBSERVER_SOURCE_ROOT': str(SOURCE_ROOT), 'CIGAR_OBSERVER_HARNESS_ROOT': str(HARNESS_ROOT)})
    return spawn

def close_resources(resources: ResourceClient) -> None:
    result = resources.close()
    try:
        if resources.process.returncode is None:
            resources.process.kill()
            resources.process.wait(timeout=5)
            result['test_original_cleanup_kill'] = True
        result['test_original_returncode'] = resources.process.returncode
    finally:
        (resources.directory / 'test-monitor-terminal.json').write_bytes(encoded(result))
