"""Fresh actual discovery equivalence; no source cache or timing assertion."""
from __future__ import annotations

import inspect
from pathlib import Path
import tempfile
from typing import Any, Callable, cast
import unittest

import durable_acceptance as acceptance
import durable_acceptance_controller as controller

NEW = 'type(node.value) is str and node.value.endswith((".py", ".mjs")) and Path(node.value).name == node.value'
OLD = 'type(node.value) is str and Path(node.value).name == node.value and node.value.endswith((".py", ".mjs"))'


def extracted(function: Callable[..., Any], *, historical: bool, root: Path | None = None,
              path_factory: Callable[..., Any] | None = None) -> Callable[..., Any]:
    source = inspect.getsource(function)
    if source.count(NEW) != 1:
        raise ValueError("ExactReviewedDiscoveryPredicateRequired")
    if historical:
        source = source.replace(NEW, OLD)
    namespace = dict(function.__globals__)
    if root is not None:
        namespace["__file__"] = str(root / "collector.py")
    if path_factory is not None:
        namespace["Path"] = path_factory
    exec(compile(source, inspect.getsourcefile(function) or "reviewed-discovery", "exec"), namespace)
    return cast(Callable[..., Any], namespace[function.__name__])


class SourceDiscoveryPredicateTests(unittest.TestCase):
    def test_actual_full_preparation_and_runtime_closures_equal(self) -> None:
        historical_names = extracted(acceptance.source_names, historical=True)
        self.assertEqual(acceptance.preparation_sources(), historical_names(acceptance.SOURCES))
        historical_runtime = extracted(controller.runtime_sources, historical=True)
        self.assertEqual(controller.runtime_sources(), historical_runtime())
        self.assertEqual(acceptance.preparation_sources(), historical_names(acceptance.SOURCES))

    def test_actual_files_imports_and_exact_names_preserved(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            (root / "entry.py").write_text('import peer\nfrom leaf import value\nvalue = ["named.mjs", "./ignored.py", "nested/ignored.py", "not-source", 5]\n')
            for name in ("peer.py", "leaf.py", "ignored.py"):
                (root / name).write_text('value = "ordinary-text"\n')
            (root / "named.mjs").write_text('// retained original source\n')
            current = extracted(acceptance.source_names, historical=False, root=root)
            historical = extracted(acceptance.source_names, historical=True, root=root)
            self.assertEqual(current(("entry.py",)), ("entry.py", "leaf.py", "named.mjs", "peer.py"))
            self.assertEqual(current(("entry.py",)), historical(("entry.py",)))
            (root / "entry.py").write_text('import new_peer\n')
            (root / "new_peer.py").write_text('value = 1\n')
            self.assertEqual(current(("entry.py",)), ("entry.py", "new_peer.py"))
            self.assertEqual(current(("entry.py",)), historical(("entry.py",)))

    def test_non_source_literals_do_not_construct_paths(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            token = "large ordinary non-source string " * 100
            (root / "entry.py").write_text("value = " + repr(token) + "\n")
            observed: list[str] = []
            def tracking_path(value: str) -> Path:
                observed.append(value)
                return Path(value)
            current = extracted(acceptance.source_names, historical=False, root=root, path_factory=tracking_path)
            self.assertEqual(current(("entry.py",)), ("entry.py",))
            self.assertNotIn(token, observed)
            observed.clear()
            historical = extracted(acceptance.source_names, historical=True, root=root, path_factory=tracking_path)
            self.assertEqual(historical(("entry.py",)), ("entry.py",))
            self.assertIn(token, observed)


if __name__ == "__main__":
    unittest.main()
