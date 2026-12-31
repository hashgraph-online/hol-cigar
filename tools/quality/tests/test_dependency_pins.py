"""Offline regressions for release and auxiliary package pins."""

import base64
from pathlib import Path
import unittest
from unittest.mock import patch

from tools.quality import dependency_pins as pins


class PinTests(unittest.TestCase):
    def test_remote_actions_require_commit_ids(self):
        self.assertEqual(pins.action_pins("- uses: ./local", "workflow"), 0)
        self.assertEqual(
            pins.action_pins("  uses: owner/name@" + "a" * 40, "workflow"), 1
        )
        for ref in ("main", "v1", "a" * 39):
            with self.subTest(ref=ref), self.assertRaises(ValueError):
                pins.action_pins(f"- uses: 'owner/name@{ref}'", "workflow")

    def test_registry_crate_needs_checksum(self):
        entry = f'[[package]]\nname="example"\nversion="1.0.0"\nsource="{pins.CARGO_REGISTRY}"\n'
        with self.assertRaises(ValueError):
            list(pins.cargo(entry, "Cargo.lock"))
        self.assertEqual(
            list(pins.cargo(entry + 'checksum="' + "a" * 64 + '"', "Cargo.lock")),
            [("crates.io", "example", "1.0.0")],
        )

    def test_zruntime_compatibility_is_limited_to_the_two_reviewed_edges(self):
        packages = [
            {"name": "zruntime", "version": "0.2.5"},
            {"name": "zruntime", "version": "0.3.0"},
            {"name": "secret-service", "dependencies": ["zruntime 0.2.5"]},
            {"name": "zbus", "dependencies": ["zruntime 0.3.0"]},
        ]
        pins.check_zruntime_split(packages, "Cargo.lock")
        for extra in (
            {"name": "zruntime", "version": "0.4.0"},
            {"name": "other", "dependencies": ["zruntime 0.2.5"]},
            {"name": "zbus", "dependencies": ["zruntime 0.2.5"]},
        ):
            with (
                self.subTest(extra=extra),
                self.assertRaisesRegex(ValueError, "zruntime"),
            ):
                pins.check_zruntime_split([*packages, extra], "Cargo.lock")

    def test_python_checks_every_distribution(self):
        entry = (
            '[[package]]\nname="example"\nversion="1.0"\n'
            'source={registry="https://pypi.org/simple"}\n'
            'wheels=[{url="https://files.pythonhosted.org/example.whl",hash="sha256:1234"}]'
        )
        with self.assertRaises(ValueError):
            list(pins.python_lock(entry, "uv.lock"))
        with self.assertRaises(ValueError):
            list(
                pins.python_manifest(
                    '[build-system]\nrequires=["tool>=1"]', Path("pyproject.toml")
                )
            )

    def test_go_requires_full_module_hash(self):
        checksum = base64.b64encode(bytes(32)).decode()
        with patch.object(
            Path, "read_text", return_value="require example.org/a v1.0.0"
        ):
            with self.assertRaises(ValueError):
                list(
                    pins.go(
                        f"example.org/a v1.0.0/go.mod h1:{checksum}", Path("go.sum")
                    )
                )
            self.assertEqual(
                list(pins.go(f"example.org/a v1.0.0 h1:{checksum}", Path("go.sum"))),
                [("Go", "example.org/a", "1.0.0")],
            )

    def test_scoped_npm_package_requires_full_integrity(self):
        lock = (
            "lockfileVersion: '9.0'\npackages:\n  '@scope/tool@1.0.0':\n"
            "    resolution: {integrity: sha512-HASH}\nsnapshots:\n"
        )
        with self.assertRaises(ValueError):
            list(pins.pnpm(lock, "pnpm-lock.yaml"))
        valid = lock.replace("HASH", base64.b64encode(bytes(64)).decode())
        self.assertEqual(
            list(pins.pnpm(valid, "pnpm-lock.yaml")), [("npm", "@scope/tool", "1.0.0")]
        )

    def test_osv_refuses_redirects(self):
        handler = pins.NoRedirect()
        self.assertIsNone(
            handler.redirect_request(None, None, 302, "", {}, "https://example.org")
        )

    @patch("builtins.print")
    def test_advisory_and_incomplete_batch_fail(self, _print):
        packages = {("npm", "example", "1.0.0"): {"pnpm-lock.yaml"}}
        for response in (
            [],
            [{}, {}],
            [{"next_page_token": "more"}],
            [{"vulns": [{"id": "example"}]}],
        ):
            with (
                self.subTest(response=response),
                patch.object(pins, "query", return_value=response),
            ):
                with self.assertRaises(ValueError):
                    pins.check_advisories(packages)
        with patch.object(pins, "query", return_value=[{}]):
            pins.check_advisories(packages)


if __name__ == "__main__":
    unittest.main()
