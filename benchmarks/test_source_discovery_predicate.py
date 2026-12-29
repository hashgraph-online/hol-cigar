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
# The historical control uses ordinary functions. Fixture contents are parsed as
# syntax trees only, including when a test provides a custom source directory.
def historical_runtime_sources() -> list[Path]:
    acceptance_sources = acceptance.preparation_sources()
    root = Path(controller.__file__).resolve().parent
    pending = [root / name for name in (*acceptance_sources, *controller.SOURCES)]
    seen: set[Path] = set()
    while pending:
        path = pending.pop()
        if path in seen:
            continue
        controller.canonical(path)
        seen.add(path)
        if len(seen) > 128:
            raise ValueError("ExecutionSourceClosureBound")
        if path.suffix != ".py":
            continue
        tree = ast.parse(path.read_bytes())
        names: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names.update(alias.name.split(".")[0] + ".py" for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                names.add(node.module.split(".")[0] + ".py")
            elif isinstance(node, ast.Constant) and type(node.value) is str and Path(node.value).name == node.value and node.value.endswith((".py", ".mjs")):
                names.add(node.value)
        pending.extend(root / name for name in names if (root / name).exists())
    return sorted(seen)

def historical_source_names(initial: tuple[str, ...]) -> tuple[str, ...]:
    root = acceptance.Path(acceptance.__file__).resolve().parent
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
            elif (isinstance(node, ast.Constant) and type(node.value) is str
                  and acceptance.Path(node.value).name == node.value
                  and node.value.endswith((".py", ".mjs"))):
                candidates = [node.value]
            else:
                continue
            pending.extend(candidate for candidate in candidates if (root / candidate).exists())
    return tuple(sorted(seen))


def extracted(function: Callable[..., Any], *, historical: bool, root: Path | None = None,
              path_factory: Callable[..., Any] | None = None) -> Callable[..., Any]:
    if function is controller.runtime_sources:
        return historical_runtime_sources if historical else controller.runtime_sources
    if function is not acceptance.source_names or inspect.getsource(function).count(NEW) != 1:
        raise ValueError("ExactReviewedDiscoveryPredicateRequired")
    selected = historical_source_names if historical else acceptance.source_names

    def discover(initial: tuple[str, ...]) -> tuple[str, ...]:
        filename = str(root / "collector.py") if root else acceptance.__file__
        with patch.object(acceptance, "__file__", filename), patch.object(
            acceptance, "Path", path_factory or Path
        ):
            return selected(initial)

    return discover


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
