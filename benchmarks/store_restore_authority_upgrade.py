"""Actor-local SDK version isolation; no wire/version monkeypatch or authority."""
from __future__ import annotations

import importlib
from pathlib import Path
import sys
import subprocess
import threading
import time
from types import ModuleType
from typing import Any

SCHEMA = "cigar.store-authority-upgrade.v1"
EXPORTS = ("LocalContextBroker", "LocalContextClient", "LocalBrokerConnection")


def close_versioned_owner(owner: Any, version: str, end_ns: int) -> None:
    """Dispatch to the unchanged matching SDK close API, never a new window."""
    if type(end_ns) is not int or end_ns <= time.monotonic_ns():
        raise ValueError("AuthorityUpgradeOwnerCleanupDeadline")
    if version == "0.14.0":
        owner.close()
    elif version == "0.15.0":
        owner.close_gracefully(timeout_seconds=max(0.001, (end_ns - time.monotonic_ns()) / 1e9))
    else:
        raise ValueError("AuthorityUpgradeCoreIdentity")


def configuration(value: Any, target: Path) -> tuple[Path, str]:
    if (type(value) is not dict or set(value) != {"schema", "source_sdk", "source_core_version", "activation_core_version"}
            or value["schema"] != SCHEMA or type(value["source_sdk"]) is not str
            or value["source_core_version"] not in ("0.14.0", "0.15.0")
            or value["activation_core_version"] != "0.15.0"):
        raise ValueError("AuthorityUpgradeProfile")
    root = Path(value["source_sdk"])
    for directory in (root, target):
        if not directory.is_absolute() or directory.resolve(strict=True) != directory or not directory.is_dir():
            raise ValueError("AuthorityUpgradeCanonicalSdk")
    return root, value["source_core_version"]


def aliases() -> dict[str, ModuleType]:
    return {key: value for key, value in sys.modules.items()
            if key == "cigar_sdk" or key.startswith("cigar_sdk.")}


class SdkSwitch:
    """Only for an isolated benchmark actor after its prior owner closes.

    Prior module objects are retained, not altered. Their eagerly loaded broker
    exports and globals remain bound to the original core. No old SDK method is
    called after switching: genuine handle data remain local in that actor.
    """
    def __init__(self) -> None:
        if aliases():
            raise ValueError("AuthorityUpgradeOccupiedNamespace")
        self.original_path = list(sys.path)
        self.retained: list[dict[str, ModuleType]] = []
        self.current: ModuleType | None = None
        self.root: Path | None = None
        self.version: str | None = None
        self.captured: dict[str, ModuleType] = {}

    def checked_aliases(self) -> dict[str, ModuleType]:
        captured = aliases()
        if set(captured) != set(self.captured) or any(captured[key] is not value for key, value in self.captured.items()):
            raise ValueError("AuthorityUpgradeAliasDrift")
        if self.root is None:
            if captured:
                raise ValueError("AuthorityUpgradeForeignNamespace")
            return captured
        for module in captured.values():
            filename = getattr(module, "__file__", None)
            if not isinstance(filename, str) or not Path(filename).resolve(strict=True).is_relative_to(self.root / "cigar_sdk"):
                raise ValueError("AuthorityUpgradeForeignNamespace")
        return captured

    def closed_owner(self, owner: Any) -> None:
        if self.current is None or not isinstance(owner, self.current.LocalContextBroker):
            raise ValueError("AuthorityUpgradePriorOwner")
        process, reader = owner._process, owner._thread
        if (not isinstance(process, subprocess.Popen) or not isinstance(reader, threading.Thread)
                or process.returncode is None or process.poll() is None or reader.is_alive()
                or owner.cleanup_complete is not True
                or any(stream is not None and not stream.closed for stream in (process.stdin, process.stdout))):
            raise ValueError("AuthorityUpgradeLiveOwner")

    def load(self, root: Path, version: str, *, previous_owner: Any = None) -> ModuleType:
        if version not in ("0.14.0", "0.15.0") or not root.is_absolute() or root.resolve(strict=True) != root or not root.is_dir():
            raise ValueError("AuthorityUpgradeCanonicalSdk")
        old = self.checked_aliases()
        if self.current is not None:
            self.closed_owner(previous_owner)
        if root == self.root and version == self.version:
            assert self.current is not None
            return self.current
        previous_path = list(sys.path)
        for key in old:
            del sys.modules[key]
        sys.path[:] = [str(root)] + [entry for entry in self.original_path if entry != str(root)]
        try:
            sdk = importlib.import_module("cigar_sdk")
            if Path(str(sdk.__file__)).resolve(strict=True) != root / "cigar_sdk/__init__.py":
                raise ValueError("AuthorityUpgradeSdkImport")
            for name in EXPORTS:
                getattr(sdk, name)
            runtime = importlib.import_module("cigar_sdk.local_runtime")
            if runtime.LOCAL_CONTEXT_CORE_VERSION != version:
                raise ValueError("AuthorityUpgradeCoreIdentity")
            for module in aliases().values():
                filename = getattr(module, "__file__", None)
                if not isinstance(filename, str) or not Path(filename).resolve(strict=True).is_relative_to(root / "cigar_sdk"):
                    raise ValueError("AuthorityUpgradeForeignNamespace")
            if any(key.startswith("cigar_sdk.generated") or "protobuf" in key for key in aliases()):
                raise ValueError("AuthorityUpgradeProtobufClosure")
        except BaseException:
            for key in list(aliases()):
                del sys.modules[key]
            sys.modules.update(old)
            sys.path[:] = previous_path
            raise
        self.retained.append(old)
        self.current, self.root, self.version = sdk, root, version
        self.captured = aliases()
        return sdk

    def restore(self) -> None:
        self.checked_aliases()
        for key in list(aliases()):
            del sys.modules[key]
        sys.path[:] = self.original_path
