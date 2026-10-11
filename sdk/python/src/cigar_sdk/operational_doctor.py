"""Optional file-only operational diagnostics. Never imports or starts CIGAR."""
from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import stat
import sys
from functools import wraps

_TARGETS = {
    'darwin-arm64': 'aarch64-apple-darwin', 'darwin-x64': 'x86_64-apple-darwin',
    'linux-x64-gnu': 'x86_64-unknown-linux-gnu', 'linux-arm64-gnu': 'aarch64-unknown-linux-gnu',
    'linux-x64-musl': 'x86_64-unknown-linux-musl', 'linux-arm64-musl': 'aarch64-unknown-linux-musl',
    'win32-x64': 'x86_64-pc-windows-msvc',
}
_MAX_FILE = 512 * 1024 * 1024  # Explicit inspection ceiling, not a native payload guarantee.
_DEFAULTS = {'max_checkpoint_bytes': 64 * 1024 * 1024,
             'max_database_bytes': 256 * 1024 * 1024, 'max_journal_records': 1024}
__all__ = ['InspectionError', 'inspect_operational', 'inspect_directory', 'inspect_settings',
           'inspect_adapter', 'operational_main']


class InspectionError(Exception):
    """Only fixed public codes may cross the CLI boundary."""


def _fail(code: str) -> None:
    raise InspectionError(code)


def _public(function):
    @wraps(function)
    def checked(*args, **kwargs):
        try:
            return function(*args, **kwargs)
        except InspectionError as error:
            raise InspectionError(str(error)) from None
        except Exception:
            raise InspectionError('DoctorInspection') from None
    return checked


def _path(value: object) -> str:
    if type(value) is not str or not value or len(value.encode('utf-8')) > 4096 or '\x00' in value:
        _fail('DoctorPath')
    if not os.path.isabs(value) or any(x in ('.', '..', '') for x in value.split(os.sep)[1:]):
        _fail('DoctorPath')
    if len(value.split(os.sep)) > 65:
        _fail('DoctorPath')
    return value


def _directory_fd(path: str) -> int:
    if os.name != 'posix' or not all(hasattr(os, x) for x in ('O_NOFOLLOW', 'O_DIRECTORY', 'O_NONBLOCK')):
        _fail('DoctorOwnershipUnsupported')
    fd = os.open(os.sep, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for part in ([] if path == os.sep else path.split(os.sep)[1:]):
            if stat.S_ISLNK(os.stat(part, dir_fd=fd, follow_symlinks=False).st_mode):
                _fail('DoctorAliasUnsupported')
            new = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
            old, fd = fd, new
            os.close(old)
        return fd
    except BaseException:
        os.close(fd)
        raise


def _file_bytes(path: str, maximum: int, *, digest_only: bool = False) -> bytes | str:
    path = _path(path)
    parent, name = os.path.split(path)
    directory = _directory_fd(parent)
    fd = None
    try:
        if stat.S_ISLNK(os.stat(name, dir_fd=directory, follow_symlinks=False).st_mode):
            _fail('DoctorAliasUnsupported')
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_size > maximum:
            _fail('DoctorFileBound')
        result = bytearray()
        digest = hashlib.sha256()
        total = 0
        while True:
            chunk = os.read(fd, min(1048576, maximum + 1 - total))
            if not chunk:
                break
            total += len(chunk)
            if digest_only:
                digest.update(chunk)
            else:
                result.extend(chunk)
            if total > maximum:
                _fail('DoctorFileBound')
        after = os.fstat(fd)
        if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (
                after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns) or total != before.st_size:
            _fail('DoctorFileChanged')
        return digest.hexdigest() if digest_only else bytes(result)
    finally:
        if fd is not None:
            os.close(fd)
        os.close(directory)


def _pairs(items: list[tuple[str, object]]) -> dict[str, object]:
    result = {}
    for key, value in items:
        if key in result:
            _fail('DoctorMetadata')
        result[key] = value
    return result


def _json(path: str) -> dict[str, object]:
    try:
        value = json.loads(_file_bytes(path, 65536).decode('utf-8'), object_pairs_hook=_pairs,
                           parse_constant=lambda _: _fail('DoctorMetadata'))
    except InspectionError:
        raise
    except (ValueError, UnicodeError, RecursionError):
        _fail('DoctorMetadata')
    if type(value) is not dict or len(value) > 32:
        _fail('DoctorMetadata')
    return value


@_public
def inspect_settings(value: object = None) -> dict[str, object]:
    source = 'source-default' if value is None else 'caller-declared'
    if value is None:
        value = dict(_DEFAULTS)
    if type(value) is not dict or len(value) > 3:
        _fail('DoctorSettings')
    owned = value.copy()
    if len(owned) != 3 or any(type(k) is not str for k in owned):
        _fail('DoctorSettings')
    if set(owned) != set(_DEFAULTS) or any(type(x) is not int for x in owned.values()):
        _fail('DoctorSettings')
    checkpoint, database, journal = (owned[k] for k in _DEFAULTS)
    if not (1024 <= checkpoint <= 512 * 1024 * 1024 and
            2 * checkpoint + 65536 <= database <= 2 * 1024 * 1024 * 1024 and 1 <= journal <= 4096):
        _fail('DoctorSettings')
    return {'source': source, 'native_applied': False, **owned}


@_public
def inspect_directory(path: str, *, ownership_profile: str = 'posix-no-alias-v1') -> dict[str, object]:
    path = _path(path)
    if type(ownership_profile) is not str:
        _fail('DoctorOwnershipUnsupported')
    if ownership_profile != 'posix-no-alias-v1' or os.name != 'posix':
        return {'profile': 'unsupported', 'private_directory': None, 'trusted_ancestry': None,
                'database_inspected': False}
    fd = os.open(os.sep, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        euid = os.geteuid()
        for part in path.split(os.sep)[1:]:
            parent = os.fstat(fd)
            if (parent.st_uid not in (0, euid) or
                    ((parent.st_mode & 0o022) and not parent.st_mode & stat.S_ISVTX)):
                _fail('DoctorAncestry')
            if stat.S_ISLNK(os.stat(part, dir_fd=fd, follow_symlinks=False).st_mode):
                _fail('DoctorAliasUnsupported')
            new = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
            old, fd = fd, new
            os.close(old)
        metadata = os.fstat(fd)
        if not (metadata.st_uid == euid and metadata.st_mode & 0o7777 == 0o700):
            _fail('DoctorDirectoryPrivate')
        return {'profile': ownership_profile, 'private_directory': True,
                'trusted_ancestry': True, 'database_inspected': False}
    finally:
        os.close(fd)


@_public
def inspect_adapter(path: str | None) -> dict[str, object]:
    """Check explicit public npm package metadata only; never resolve/import its code."""
    if path is None:
        return {'metadata_checked': False, 'provider_importability': 'unverified', 'version': None}
    value = _json(path)
    version = value.get('version')
    if value.get('name') != '@opentelemetry/sdk-metrics' or type(version) is not str or not re.fullmatch(
            r'[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}(?:-[A-Za-z0-9.-]{1,64})?', version):
        _fail('DoctorAdapterMetadata')
    return {'metadata_checked': True, 'provider_importability': 'unverified', 'version': version}


@_public
def inspect_operational(*, worker: str, manifest: str, platform_key: str,
                        store: str | None = None, storage_mode: str = 'memory',
                        settings: object = None, adapter_metadata: str | None = None,
                        ownership_profile: str = 'posix-no-alias-v1') -> dict[str, object]:
    """Caller selects explicit public files; report never includes a path or credential."""
    if type(platform_key) is not str or platform_key not in _TARGETS:
        _fail('DoctorPlatform')
    if type(storage_mode) is not str or storage_mode not in ('memory', 'checkpoint', 'rows'):
        _fail('DoctorStorageProfile')
    if (storage_mode == 'memory') != (store is None):
        _fail('DoctorStorageProfile')
    value = _json(manifest)
    required = {'protocol', 'core_version', 'sdk_release', 'target', 'sha256'}
    allowed = required | {'source_archive_sha256', 'source_archives_sha256', 'source_commit',
                          'development_native_build_commit', 'development_only'}
    if not required <= value.keys() or not value.keys() <= allowed:
        _fail('DoctorManifest')
    if (value['protocol'] != 'cigar.context-worker.v1' or value['target'] != _TARGETS[platform_key] or
            any(type(value[k]) is not str or not re.fullmatch(r'[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}', value[k])
                for k in ('core_version', 'sdk_release')) or
            type(value['sha256']) is not str or not re.fullmatch('[0-9a-f]{64}', value['sha256'])):
        _fail('DoctorManifest')
    for key in ('source_archive_sha256', 'source_commit', 'development_native_build_commit'):
        if key in value and (type(value[key]) is not str or not re.fullmatch(
                '[0-9a-f]{64}' if key == 'source_archive_sha256' else '[0-9a-f]{40}', value[key])):
            _fail('DoctorManifest')
    if 'development_only' in value and type(value['development_only']) is not bool:
        _fail('DoctorManifest')
    if 'source_archives_sha256' in value:
        archives = value['source_archives_sha256']
        if (type(archives) is not dict or len(archives) > 128 or
                any(type(k) is not str or not 1 <= len(k.encode('utf-8')) <= 256 or
                    type(v) is not str or not re.fullmatch('[0-9a-f]{64}', v) for k, v in archives.items())):
            _fail('DoctorManifest')
    if _file_bytes(worker, _MAX_FILE, digest_only=True) != value['sha256']:
        _fail('DoctorWorkerDigest')
    directory = None if store is None else inspect_directory(store, ownership_profile=ownership_profile)
    compatible = value['core_version'] == value['sdk_release'] == '0.15.0'
    partial = directory is not None and directory['profile'] == 'unsupported'
    return {
        'schema': 'cigar.local-operational-diagnostics.v1',
        'status': 'incompatible' if not compatible else 'partial' if partial else 'inspected', 'mode': 'read-only',
        'runtime': {'kind': 'python', 'version': platform.python_version()},
        'worker': {'bytes_match_manifest': True, 'declared_core_version': value['core_version'],
                   'declared_sdk_release': value['sdk_release'], 'declared_protocol': value['protocol'],
                   'target_matches_declared_platform': True, 'platform_source': 'caller-declared',
                   'release_compatible': compatible, 'expected_release': '0.15.0', 'live_version_verified': False},
        'storage': {'requested_mode': storage_mode, 'native_support_verified': False, 'directory': directory,
                    'settings': inspect_settings(settings), 'physical_size': None},
        'adapter': inspect_adapter(adapter_metadata), 'live_capabilities': None,
        'worker_handshake_verified': False, 'compile_verified': False, 'storage_opened': False,
        'live_readiness': 'unverified', 'native_recovery': 'unverified',
    }


def operational_main(argv: list[str]) -> int:
    """Fixed-code parser: no argparse error can echo a supplied path/value."""
    try:
        values = {}
        flags = {'--operational', '--read-only', '--json'}
        resource_keys = {'--max-checkpoint-bytes': 'max_checkpoint_bytes',
                         '--max-database-bytes': 'max_database_bytes', '--max-journal-records': 'max_journal_records'}
        names = {'--worker', '--manifest', '--platform', '--store', '--storage-mode', '--adapter-metadata'} | resource_keys.keys()
        if type(argv) is not list or len(argv) > 32:
            _fail('DoctorArguments')
        args = argv.copy()
        if len(args) > 32 or any(type(v) is not str or len(v.encode('utf-8')) > 4096 for v in args):
            _fail('DoctorArguments')
        if not args or args.pop(0) != 'doctor':
            _fail('DoctorArguments')
        while args:
            key = args.pop(0)
            if key in values or key not in flags | names:
                _fail('DoctorArguments')
            if key in flags:
                values[key] = True
            elif not args:
                _fail('DoctorArguments')
            else:
                values[key] = args.pop(0)
        if not values.get('--operational') or not values.get('--read-only') or not all(
                key in values for key in ('--worker', '--manifest', '--platform')):
            _fail('DoctorArguments')
        settings = None
        if any(k in values for k in resource_keys):
            if not all(k in values and re.fullmatch('[0-9]{1,10}', values[k]) for k in resource_keys):
                _fail('DoctorArguments')
            settings = {field: int(values[key]) for key, field in resource_keys.items()}
        report = inspect_operational(worker=values['--worker'], manifest=values['--manifest'],
                                     platform_key=values['--platform'], store=values.get('--store'),
                                     storage_mode=values.get('--storage-mode', 'memory'),
                                     settings=settings,
                                     adapter_metadata=values.get('--adapter-metadata'))
        result = 0 if report['status'] == 'inspected' else 1
    except InspectionError as error:
        report, result = {'schema': 'cigar.local-operational-diagnostics.v1', 'status': 'unavailable',
                          'error_code': str(error)}, 1
    except Exception:
        report, result = {'schema': 'cigar.local-operational-diagnostics.v1', 'status': 'unavailable',
                          'error_code': 'DoctorInspection'}, 1
    print(json.dumps(report, separators=(',', ':')))
    return result


if __name__ == '__main__':
    raise SystemExit(operational_main(sys.argv[1:]))
