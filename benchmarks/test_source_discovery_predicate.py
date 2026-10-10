"""Fresh actual discovery equivalence; no source cache or timing assertion."""
from __future__ import annotations

import inspect
import ast
from pathlib import Path
import tempfile
from typing import Any, Callable, cast
import unittest
from unittest.mock import patch

import durable_acceptance as acceptance
import durable_acceptance_controller as controller

NEW = 'type(node.value) is str and node.value.endswith((".py", ".mjs")) and Path(node.value).name == node.value'
HISTORICAL_RUNTIME_SOURCE = 'def runtime_sources() -> list[Path]:\n    from durable_acceptance import preparation_sources\n    acceptance_sources = preparation_sources()\n    root = Path(__file__).resolve().parent\n    pending = [root / name for name in (*acceptance_sources, *SOURCES)]\n    seen: set[Path] = set()\n    while pending:\n        path = pending.pop()\n        if path in seen:\n            continue\n        canonical(path)\n        seen.add(path)\n        if len(seen) > 128:\n            raise ValueError("ExecutionSourceClosureBound")\n        if path.suffix != ".py":\n            continue\n        tree = ast.parse(path.read_bytes())\n        names: set[str] = set()\n        for node in ast.walk(tree):\n            if isinstance(node, ast.Import):\n                names.update(alias.name.split(".")[0] + ".py" for alias in node.names)\n            elif isinstance(node, ast.ImportFrom) and node.module:\n                names.add(node.module.split(".")[0] + ".py")\n            elif isinstance(node, ast.Constant) and type(node.value) is str and node.value.endswith((".py", ".mjs")) and Path(node.value).name == node.value:\n                names.add(node.value)\n        pending.extend(root / name for name in names if (root / name).exists())\n    return sorted(seen)\n'

OLD = 'type(node.value) is str and Path(node.value).name == node.value and node.value.endswith((".py", ".mjs"))'


def extracted(function: Callable[..., Any], *, historical: bool, root: Path | None = None,
              path_factory: Callable[..., Any] | None = None) -> Callable[..., Any]:
    source = HISTORICAL_RUNTIME_SOURCE if function is controller.runtime_sources else inspect.getsource(function)
    if source.count(NEW) != 1:
        raise ValueError("ExactReviewedDiscoveryPredicateRequired")
    if historical:
        source = source.replace(NEW, OLD)
    namespace = dict(function.__globals__)
    namespace["ast"] = ast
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

    def test_actual_runtime_parses_each_python_body_once(self) -> None:
        parse = ast.parse
        bodies: list[bytes] = []
        def observed(source: Any, *args: Any, **kwargs: Any) -> ast.AST:
            bodies.append(source)
            return cast(ast.AST, parse(source, *args, **kwargs))
        with patch.object(ast, "parse", observed):
            current = controller.runtime_sources()
        expected = [path.read_bytes() for path in current if path.suffix == ".py"]
        self.assertEqual(len(bodies), len(expected))
        self.assertCountEqual(bodies, expected)
        self.assertEqual(current, extracted(controller.runtime_sources, historical=True)())

    def test_extra_runtime_root_and_fresh_mutation_are_retained(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            (root / "preparation.py").write_text("import shared\n")
            (root / "shared.py").write_text("value = 1\n")
            (root / "runtime.py").write_text("import shared\nfrom extra import value\n")
            (root / "extra.py").write_text("value = 2\n")
            with patch.object(acceptance, "__file__", str(root / "collector.py")), \
                 patch.object(controller, "__file__", str(root / "collector.py")), \
                 patch.object(acceptance, "SOURCES", ("preparation.py",)), \
                 patch.object(controller, "SOURCES", ("runtime.py",)):
                historical = extracted(controller.runtime_sources, historical=True)
                self.assertEqual(controller.runtime_sources(), historical())
                self.assertEqual([path.name for path in controller.runtime_sources()],
                                 ["extra.py", "preparation.py", "runtime.py", "shared.py"])
                (root / "extra.py").write_text("import fresh\n")
                (root / "fresh.py").write_text("value = 3\n")
                self.assertEqual(controller.runtime_sources(), historical())
                self.assertIn(root / "fresh.py", controller.runtime_sources())
                (root / "runtime.py").write_text("value = 4\n")
                self.assertEqual(controller.runtime_sources(), historical())
                self.assertNotIn(root / "fresh.py", controller.runtime_sources())

    def test_extra_runtime_root_is_bounded_and_not_symlinked(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            (root / "preparation.py").write_text("value = 1\n")
            actual = root / "actual.py"
            actual.write_text("value = 2\n")
            selected = root / "runtime.py"
            selected.symlink_to(actual)
            with patch.object(acceptance, "__file__", str(root / "collector.py")), \
                 patch.object(controller, "__file__", str(root / "collector.py")), \
                 patch.object(acceptance, "SOURCES", ("preparation.py",)), \
                 patch.object(controller, "SOURCES", ("runtime.py",)):
                with self.assertRaisesRegex(ValueError, "^BoundedPreparationSourceRequired$"):
                    controller.runtime_sources()
                selected.unlink()
                selected.write_bytes(b"#" + b"x" * (1024 * 1024))
                with self.assertRaisesRegex(ValueError, "^BoundedPreparationSourceRequired$"):
                    controller.runtime_sources()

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


    def test_nested_imports_constants_cycles_and_fresh_removal(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            (root / "entry.py").write_text('def outer():\n    import peer\n    class Nested:\n        def inner(self):\n            from leaf import value\n            return ["hidden.py", "module.mjs", "./ignored.py"]\n')
            (root / "peer.py").write_text('def nested():\n    import entry\n')
            (root / "leaf.py").write_text('value = 1\n')
            (root / "hidden.py").write_text('value = "module.mjs"\n')
            (root / "module.mjs").write_text('// owned peer\n')
            (root / "ignored.py").write_text('value = 2\n')
            current = extracted(acceptance.source_names, historical=False, root=root)
            self.assertEqual(current(("entry.py",)), ("entry.py", "hidden.py", "leaf.py", "module.mjs", "peer.py"))
            (root / "entry.py").write_text('value = 3\n')
            self.assertEqual(current(("entry.py",)), ("entry.py",))

    def test_cyclic_closure_exact_limit_then_fresh_overflow_refuses(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            for index in range(128):
                (root / f"peer{index}.py").write_text(f"import peer{(index + 1) % 128}\n")
            current = extracted(acceptance.source_names, historical=False, root=root)
            expected = tuple(sorted(f"peer{index}.py" for index in range(128)))
            self.assertEqual(current(("peer0.py",)), expected)
            (root / "peer127.py").write_text('import peer0\nimport overflow\n')
            (root / "overflow.py").write_text('value = 1\n')
            with self.assertRaisesRegex(ValueError, '^PreparationSourceClosureBound$'):
                current(("peer0.py",))
            (root / "peer127.py").write_text('import peer0\n')
            self.assertEqual(current(("peer0.py",)), expected)

    def test_fresh_nested_literal_target_symlink_and_syntax_refuse(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            (root / "entry.py").write_text('def nested():\n    return "leaf.py"\n')
            leaf = root / "leaf.py"
            leaf.write_text('value = 1\n')
            current = extracted(acceptance.source_names, historical=False, root=root)
            self.assertEqual(current(("entry.py",)), ("entry.py", "leaf.py"))
            leaf.unlink()
            target = root / "target.py"
            target.write_text('value = 2\n')
            leaf.symlink_to(target)
            with self.assertRaisesRegex(ValueError, '^BoundedPreparationSourceRequired$'):
                current(("entry.py",))
            leaf.unlink()
            leaf.write_text('def broken(\n')
            with self.assertRaises(SyntaxError):
                current(("entry.py",))


if __name__ == "__main__":
    unittest.main()
