from __future__ import annotations

import copy
import importlib.util
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
from types import ModuleType, SimpleNamespace
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import check_context_version as versions  # noqa: E402
import check_python_coverage as coverage  # noqa: E402


class PolicyTests(unittest.TestCase):
    def test_statement_and_branch_gates_are_independent(self):
        row = {
            "num_statements": 100,
            "covered_lines": 100,
            "num_branches": 100,
            "covered_branches": 100,
        }
        document = {
            "totals": row.copy(),
            "files": {
                "cigar_sdk/" + name: {"summary": row.copy()}
                for name in (
                    "digest.py",
                    "context.py",
                    "broker.py",
                    "context_effects.py",
                    "local_runtime.py",
                    "transport.py",
                )
            },
        }
        self.assertEqual(coverage.validate(document)["status"], "passed")
        for field, value in (
            ("covered_lines", 89),
            ("covered_branches", 84),
            ("num_branches", 0),
        ):
            changed = copy.deepcopy(document)
            changed["totals"][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                coverage.validate(changed)
        del document["files"]["cigar_sdk/digest.py"]
        with self.assertRaises(ValueError):
            coverage.validate(document)

    def test_version_and_tool_drift_fail_before_native_build(self):
        identity = json.loads(
            (versions.ROOT / "sdk/local-context-release.v1.json").read_bytes()
        )
        current = identity["core_version"]
        self.assertEqual(versions.validate(expected=current)["status"], "passed")
        with self.assertRaises(AssertionError):
            versions.validate(expected="0.11.0")
        paths = [
            "package.json",
            "sdk/local-context-release.v1.json",
            "sdk/python/pyproject.toml",
            "sdk/python/uv.lock",
            "sdk/python/README.md",
            "sdk/typescript/package.json",
            "sdk/typescript/README.md",
            "crates/cigar-context/Cargo.toml",
            "Cargo.lock",
            "sdk/python/src/cigar_sdk/release.json",
            "sdk/typescript/release.json",
            "sdk/python/src/cigar_sdk/local_runtime.py",
            "sdk/typescript/src/local-runtime.ts",
            f"docs/release/context-sdk-{current}-notes.md",
            "sdk/context-toolchain.v1.json",
            "scripts/release/containers/context-consumer.Dockerfile",
        ]
        paths += [
            str(path.relative_to(versions.ROOT))
            for path in (versions.ROOT / ".github/workflows").glob("*.yml")
        ]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for path in paths:
                target = root / path
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(versions.ROOT / path, target)
            self.assertEqual(versions.validate(root)["status"], "passed")
            target = root / "sdk/python/uv.lock"
            original = target.read_text()
            changed = original.replace(
                'name = "hol-cigar"\nversion = "'
                + identity["versions"]["python"]
                + '"',
                'name = "hol-cigar"\nversion = "0.0.0"',
                1,
            )
            self.assertNotEqual(changed, original)
            target.write_text(changed)
            with self.assertRaisesRegex(
                AssertionError, "Python lock project version drift"
            ):
                versions.validate(root)
            target.write_text(original)
            for path, field in (
                ("sdk/typescript/package.json", "version"),
                ("sdk/context-toolchain.v1.json", "uv"),
            ):
                target = root / path
                original = target.read_bytes()
                value = json.loads(original)
                value[field] = "0.0.0"
                target.write_text(json.dumps(value))
                with self.subTest(path=path), self.assertRaises(AssertionError):
                    versions.validate(root)
                target.write_bytes(original)
            target = root / "sdk/python/uv.lock"
            original = target.read_text()
            # Version drift is exercised above. A different editable path must also fail.
            changed = original.replace(
                'source = { editable = "." }', 'source = { editable = "../other" }'
            )
            self.assertNotEqual(changed, original)
            target.write_text(changed)
            with self.assertRaisesRegex(AssertionError, "Python lock identity drift"):
                versions.validate(root)
            target.write_text(original)

            target = root / "sdk/typescript/package.json"
            original = target.read_bytes()
            value = json.loads(original)
            value["engines"]["node"] = ">=24.22.0 <25"
            target.write_text(json.dumps(value))
            with self.assertRaisesRegex(AssertionError, "Node engine policy drift"):
                versions.validate(root)
            target.write_bytes(original)
            if identity["channel"] == "stable":
                for name in (
                    "context-sdk-release.yml",
                    "context-registry-readback.yml",
                    "publish-hol-cigar.yml",
                    "stage-hol-cigar-npm.yml",
                ):
                    target = root / ".github/workflows" / name
                    original = target.read_text()
                    target.write_text(
                        original.replace(f"refs/tags/v{current}", "refs/tags/v0.0.0")
                    )
                    with (
                        self.subTest(workflow=name),
                        self.assertRaisesRegex(AssertionError, "version drift"),
                    ):
                        versions.validate(root)
                    target.write_text(original)

    def test_registry_readmes_reject_old_install_pins_and_release_headers(self):
        identity = json.loads(
            (versions.ROOT / "sdk/local-context-release.v1.json").read_bytes()
        )
        version = identity["core_version"]
        python_version = identity["versions"]["python"]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for relative in ("sdk/python/README.md", "sdk/typescript/README.md"):
                target = root / relative
                target.parent.mkdir(parents=True)
                shutil.copyfile(versions.ROOT / relative, target)
            versions.validate_registry_readmes(root, version, python_version)
            for relative, old, new, message in (
                (
                    "sdk/python/README.md",
                    "hol-cigar==" + python_version,
                    "hol-cigar==0.0.0",
                    "Python installation version drift",
                ),
                (
                    "sdk/typescript/README.md",
                    "@hol-org/cigar@" + version,
                    "@hol-org/cigar@0.0.0",
                    "npm installation version drift",
                ),
                (
                    "sdk/typescript/README.md",
                    f"## {version} local Context SDK",
                    "## 0.0.0 local Context SDK",
                    "npm README release identity drift",
                ),
            ):
                target = root / relative
                original = target.read_text()
                changed = original.replace(old, new)
                self.assertNotEqual(changed, original)
                target.write_text(changed)
                with self.subTest(relative=relative, message=message):
                    with self.assertRaisesRegex(AssertionError, message):
                        versions.validate_registry_readmes(
                            root, version, python_version
                        )
                target.write_text(original)

    def test_wheel_without_native_requires_explicit_source_build_opt_in(self):
        # Load the actual hook with only Hatch's base interface replaced. The
        # native build pipeline separately exercises the real backend on archives.
        name = "hatchling.builders.hooks.plugin.interface"
        interface = ModuleType(name)
        interface.BuildHookInterface = object
        spec = importlib.util.spec_from_file_location(
            "tested_hatch_hook", versions.ROOT / "sdk/python/hatch_build.py"
        )
        module = importlib.util.module_from_spec(spec)
        with mock.patch.dict(sys.modules, {name: interface}):
            spec.loader.exec_module(module)
        with (
            tempfile.TemporaryDirectory() as tmp,
            mock.patch.dict(os.environ, {}, clear=True),
        ):
            hook = SimpleNamespace(root=tmp, target_name="wheel")
            with self.assertRaisesRegex(ValueError, "CIGAR_ALLOW_PORTABLE_WHEEL"):
                module.CustomBuildHook.initialize(hook, "standard", {})
            with mock.patch.dict(os.environ, {"CIGAR_ALLOW_PORTABLE_WHEEL": "1"}):
                module.CustomBuildHook.initialize(hook, "standard", {})
            hook.target_name = "sdist"
            module.CustomBuildHook.initialize(hook, "standard", {})


if __name__ == "__main__":
    unittest.main()
