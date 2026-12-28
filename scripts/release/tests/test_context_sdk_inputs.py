import copy
from pathlib import Path
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

RELEASE = Path(__file__).resolve().parents[1]
if str(RELEASE) not in sys.path:
    sys.path.insert(0, str(RELEASE))

import context_sdk_inputs as inputs  # noqa: E402
import product_version  # noqa: E402
from release_lib import ReleaseError  # noqa: E402


class SourceBindingTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="cigar-source-binding-test-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        (self.root / "Cargo.toml").write_text("fixture source\n")
        self.status = b""
        self.commit = b"1" * 40
        self.names = b"Cargo.toml\0"
        self.patch = mock.patch.object(inputs, "_git", side_effect=self.git)
        self.patch.start()
        self.addCleanup(self.patch.stop)
        self.paths = mock.patch.object(inputs, "EXACT_INPUTS", ("Cargo.toml",))
        self.paths.start()
        self.addCleanup(self.paths.stop)

    def git(self, root, *args):
        if args[0] == "status":
            return self.status
        if args[0] == "ls-files":
            return self.names
        if args[0] == "show":
            return b"1788739200"
        return self.commit

    def test_clean_revision_and_source_hash_are_bound(self):
        first = inputs.capture(self.root)
        self.assertTrue(first["clean"])
        self.assertEqual(first["commit"], "1" * 40)
        self.assertEqual(first["source_date_epoch"], 1788739200)
        inputs.require_unchanged(self.root, first)
        (self.root / "Cargo.toml").write_text("changed source\n")
        with self.assertRaisesRegex(ReleaseError, "source changed"):
            inputs.require_unchanged(self.root, first)

    def test_commit_change_is_rejected_even_with_identical_source(self):
        first = inputs.capture(self.root)
        self.commit = b"2" * 40
        with self.assertRaisesRegex(ReleaseError, "source changed"):
            inputs.require_unchanged(self.root, first)

    def test_windows_adapter_mutation_invalidates_the_source_binding(self):
        self.assertIn("crates/cigar-windows-ipc", inputs.SOURCE_DIRECTORIES)
        path = self.root / "crates/cigar-windows-ipc/src/storage.rs"
        path.parent.mkdir(parents=True)
        path.write_text("original storage boundary\n")
        self.names += b"crates/cigar-windows-ipc/src/storage.rs\0"
        first = inputs.capture(self.root)
        path.write_text("changed storage boundary\n")
        with self.assertRaisesRegex(ReleaseError, "source changed"):
            inputs.require_unchanged(self.root, first)

    def test_dirty_checkout_requires_explicit_diagnostic_opt_in(self):
        self.status = b" M Cargo.toml\n"
        with self.assertRaisesRegex(ReleaseError, "clean checkout"):
            inputs.capture(self.root)
        self.assertFalse(inputs.capture(self.root, allow_dirty=True)["clean"])

    def test_embedded_vocabulary_mutation_invalidates_the_source_binding(self):
        path = self.root / "crates/cigar-context/src/tokenizer/o200k_base.tiktoken"
        path.parent.mkdir(parents=True)
        path.write_text("YQ== 0\n")
        self.names += b"crates/cigar-context/src/tokenizer/o200k_base.tiktoken\0"
        first = inputs.capture(self.root)
        self.assertIn(str(path.relative_to(self.root)), first["files"])
        path.write_text("Yg== 0\n")
        with self.assertRaisesRegex(ReleaseError, "source changed"):
            inputs.require_unchanged(self.root, first)

    def test_missing_tracked_input_fails(self):
        self.names = b""
        with self.assertRaisesRegex(ReleaseError, "missing a tracked"):
            inputs.capture(self.root)

    def test_legacy_version_generator_cannot_partially_overwrite_sdk_release(self):
        (self.root / "sdk").mkdir()
        (self.root / "sdk/local-context-release.v1.json").write_text("{}")
        with mock.patch.object(product_version, "_update_toml_manifests") as mutation:
            with self.assertRaisesRegex(
                product_version.VersionError, "No files changed"
            ):
                product_version.generate(self.root)
            mutation.assert_not_called()
        self.assertEqual((self.root / "Cargo.toml").read_text(), "fixture source\n")

    def test_environment_and_generated_files_are_not_opened(self):
        self.names += (
            b"sdk/python/.env\0sdk/python/.venv/hidden.py\0sdk/python/private.pem\0"
        )
        self.assertEqual(set(inputs.capture(self.root)["files"]), {"Cargo.toml"})


class ReleaseNotesSourceBindingTests(unittest.TestCase):
    """Use a real tracked checkout to verify the release-claims source closure."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="cigar-release-notes-binding-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.git_program = shutil.which("git")
        self.assertIsNotNone(self.git_program)
        values = {
            "PATH": os.environ.get("PATH", os.defpath),
            "LANG": "C",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_SYSTEM": os.devnull,
            "GIT_AUTHOR_NAME": "Source fixture",
            "GIT_COMMITTER_NAME": "Source fixture",
            "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
            "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
            "GIT_TERMINAL_PROMPT": "0",
        }
        if os.name == "nt":
            values["SystemRoot"] = os.environ["SystemRoot"]
        environment = mock.patch.dict(os.environ, values, clear=True)
        environment.start()
        self.addCleanup(environment.stop)
        self.git("init")
        (self.root / "Cargo.toml").write_text("fixture source\n")
        self.identity = self.root / "sdk/local-context-release.v1.json"
        self.identity.parent.mkdir()
        self.identity.write_text(json.dumps({"core_version": "0.15.0"}) + "\n")
        self.notes = {}
        for version in ("0.14.0", "0.15.0", "0.15.0-alpha.1"):
            path = self.root / f"docs/release/context-sdk-{version}-notes.md"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(f"Authored claims for {version}\n")
            self.notes[version] = path
        self.git("add", "--", "Cargo.toml", "sdk", "docs")
        self.git("commit", "-m", "Synthetic release source fixture")
        required = mock.patch.object(
            inputs,
            "EXACT_INPUTS",
            (
                "Cargo.toml",
                "sdk/local-context-release.v1.json",
            ),
        )
        required.start()
        self.addCleanup(required.stop)

    def git(self, *arguments):
        return subprocess.run(
            [
                self.git_program,
                "-c",
                f"core.hooksPath={os.devnull}",
                "-c",
                "commit.gpgSign=false",
                "-c",
                "core.autocrlf=false",
                *arguments,
            ],
            cwd=self.root,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=10,
            check=True,
        ).stdout

    def test_stable_and_alpha_notes_are_bound_from_actual_git_tree(self):
        binding = inputs.capture(self.root)
        self.assertTrue(binding["clean"])
        for path in self.notes.values():
            name = path.relative_to(self.root).as_posix()
            self.assertEqual(
                binding["files"][name], hashlib.sha256(path.read_bytes()).hexdigest()
            )

    def test_check_002_replays_the_retained_tar_tree_and_contract(self):
        binding = inputs.capture(self.root)
        commit = self.git("rev-parse", "HEAD").decode().strip()
        archive = io.BytesIO()
        source = inputs.committed_source(self.root, commit, archive)
        self.assertEqual(
            archive.getvalue(),
            self.git("-c", "tar.umask=0002", "archive", "--format=tar", commit),
        )
        self.assertEqual(
            source["tree"], self.git("rev-parse", "HEAD^{tree}").decode().strip()
        )
        self.assertEqual(
            source["source_archive"],
            {
                "file": "source.tar",
                "bytes": len(archive.getvalue()),
                "sha256": hashlib.sha256(archive.getvalue()).hexdigest(),
            },
        )
        self.assertEqual(
            source["contract"],
            {
                "path": "sdk/local-context-release.v1.json",
                "sha256": hashlib.sha256(self.identity.read_bytes()).hexdigest(),
            },
        )
        self.assertEqual(
            inputs.verify_committed_source(self.root, binding, commit), source
        )
        for key in ("commit", "tree", "source_archive", "contract"):
            with self.subTest(key=key):
                changed = copy.deepcopy(binding)
                del changed[key]
                with self.assertRaisesRegex(ReleaseError, "CHECK-002 source binding"):
                    inputs.verify_committed_source(self.root, changed, commit)
        changed = copy.deepcopy(binding)
        changed["source_archive"]["sha256"] = "f" * 64
        with self.assertRaisesRegex(ReleaseError, "CHECK-002 source binding"):
            inputs.verify_committed_source(self.root, changed, commit)

    def test_candidate_verifier_reads_the_retained_source_archive(self):
        import context_distribution as distribution

        binding = inputs.capture(self.root)
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            candidate = {
                "schema": "cigar.context-distribution-candidate.v1",
                "release": distribution.VERSION,
                "diagnostic": False,
                "platforms": sorted(distribution.context_platforms.platforms()),
                "source_binding": binding,
            }
            (directory / "candidate.json").write_text(json.dumps(candidate))
            # Preserve the recorded length so only hashing the archived bytes detects this.
            (directory / "source.tar").write_bytes(
                b"x" * binding["source_archive"]["bytes"]
            )
            with mock.patch.object(distribution, "ROOT", self.root):
                with self.assertRaisesRegex(
                    ReleaseError, "retained Git source archive differs"
                ):
                    distribution.verify_candidate(directory)

    def test_new_commit_invalidates_a_receipt_even_if_the_tree_is_identical(self):
        before = inputs.capture(self.root)
        self.git(
            "commit", "--allow-empty", "-m", "Distinct candidate with the same files"
        )
        after = inputs.capture(self.root)
        self.assertEqual(before["tree"], after["tree"])
        self.assertEqual(before["contract"], after["contract"])
        self.assertNotEqual(before["source_archive"], after["source_archive"])
        with self.assertRaisesRegex(ReleaseError, "CHECK-002 source binding"):
            inputs.verify_committed_source(self.root, before, after["commit"])

    def test_notes_changes_are_rehashed_for_diagnostic_builds(self):
        first = inputs.capture(self.root)
        path = self.notes["0.15.0"]
        path.write_text("Changed claims must change the source binding\n")
        second = inputs.capture(self.root, allow_dirty=True)
        name = path.relative_to(self.root).as_posix()
        self.assertNotEqual(first["files"][name], second["files"][name])
        self.assertEqual(
            second["files"][name], hashlib.sha256(path.read_bytes()).hexdigest()
        )

    def test_ignored_untracked_current_notes_cannot_be_omitted(self):
        name = self.notes["0.15.0"].relative_to(self.root).as_posix()
        self.git("rm", "--cached", "--", name)
        (self.root / ".gitignore").write_text(name + "\n")
        with self.assertRaisesRegex(ReleaseError, "missing the declared release notes"):
            inputs.capture(self.root, allow_dirty=True)

    def test_invalid_version_never_selects_a_claims_path(self):
        for version in ("../outside", True, None, "0.15.0/extra", "0.15.0-alpha.0"):
            with self.subTest(version=version):
                self.identity.write_text(json.dumps({"core_version": version}) + "\n")
                with self.assertRaisesRegex(
                    ReleaseError, "invalid local SDK source release identity"
                ):
                    inputs.capture(self.root, allow_dirty=True)

    def test_identity_mutation_after_hashing_is_refused(self):
        original = inputs.digest_secure_file
        changed = False

        def mutate(path):
            nonlocal changed
            result = original(path)
            if path == self.identity:
                self.identity.write_text(json.dumps({"core_version": "0.14.0"}) + "\n")
                changed = True
            return result

        with mock.patch.object(inputs, "digest_secure_file", side_effect=mutate):
            with self.assertRaisesRegex(
                ReleaseError, "identity changed during source binding"
            ):
                inputs.capture(self.root)
        self.assertTrue(changed)


class DiagnosticEntrypointTests(unittest.TestCase):
    COMMANDS = (
        (
            "prepare_context_sdk_rc.py",
            "--output",
            "/tmp/not-created",
            "--cargo",
            "/unused/cargo",
            "--pnpm",
            "/unused/pnpm",
            "--npm",
            "/unused/npm",
            "--uv",
            "/unused/uv",
            "--target-dir",
            "/tmp/not-created-target",
        ),
        (
            "qualify_context_sdk_rc.py",
            "--release",
            "/unused/release",
            "--output",
            "/tmp/not-created",
            "--baseline",
            "/unused/baseline",
            "--uv",
            "/unused/uv",
            "--pnpm",
            "/unused/pnpm",
            "--npm",
            "/unused/npm",
            "--cli",
            "/unused/cli",
        ),
        (
            "finalize_context_sdk_rc.py",
            "--release",
            "/unused/release",
            "--qualification",
            "/unused/qualification",
            "--artifacts",
            "/tmp/not-created",
            "--evidence",
            "/tmp/not-created-evidence",
            "--uv",
            "/unused/uv",
            "--actionlint",
            "/unused/actionlint",
        ),
    )

    def test_diagnostic_producers_reject_release_evidence_selector(self):
        for command in self.COMMANDS:
            for via_environment in (False, True):
                with self.subTest(command=command[0], environment=via_environment):
                    environment = os.environ.copy()
                    environment.pop("CIGAR_EVIDENCE_DIR", None)
                    extra = ["--evidence-dir", "/tmp/not-created-evidence"]
                    if via_environment:
                        environment["CIGAR_EVIDENCE_DIR"] = extra[1]
                        extra = []
                    result = subprocess.run(
                        [
                            sys.executable,
                            str(RELEASE / command[0]),
                            *command[1:],
                            *extra,
                        ],
                        env=environment,
                        capture_output=True,
                        text=True,
                        timeout=15,
                    )
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("inapplicable", result.stderr)

    def test_optimized_python_cannot_disable_qualification(self):
        for command in self.COMMANDS:
            with self.subTest(command=command[0]):
                result = subprocess.run(
                    [sys.executable, "-O", str(RELEASE / command[0]), "--help"],
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("assertions enabled", result.stderr)


class BuildConfigSourceBindingTests(unittest.TestCase):
    """Real Git enumeration and real byte reads of the required public config."""

    def setUp(self):
        self.assertIn(".cargo/config.toml", inputs.EXACT_INPUTS)
        self.temp = tempfile.TemporaryDirectory(prefix="cigar-build-config-binding-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.git_program = shutil.which("git")
        self.assertIsNotNone(self.git_program)
        values = {
            "PATH": os.defpath,
            "LANG": "C",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_SYSTEM": os.devnull,
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_AUTHOR_NAME": "Config source fixture",
            "GIT_COMMITTER_NAME": "Config source fixture",
            "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
            "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
        }
        if os.name == "nt":
            values["SystemRoot"] = os.environ["SystemRoot"]
        environment = mock.patch.dict(os.environ, values, clear=True)
        environment.start()
        self.addCleanup(environment.stop)
        self.git("init")
        # Keep production EXACT_INPUTS unmodified: populate every required path.
        for name in inputs.EXACT_INPUTS:
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("public synthetic build input\n")
        (self.root / "sdk/local-context-release.v1.json").write_text(
            json.dumps({"core_version": "0.15.0"}) + "\n"
        )
        notes = self.root / "docs/release/context-sdk-0.15.0-notes.md"
        notes.parent.mkdir(parents=True, exist_ok=True)
        notes.write_text("Synthetic release claims\n")
        self.config = self.root / ".cargo/config.toml"
        self.config.write_text("[build]\nincremental = false\n")
        self.git("add", "--", ".")
        self.git("commit", "-m", "Synthetic public build config source")

    def git(self, *arguments):
        return subprocess.run(
            [
                self.git_program,
                "-c",
                f"core.hooksPath={os.devnull}",
                "-c",
                "commit.gpgSign=false",
                "-c",
                "core.autocrlf=false",
                *arguments,
            ],
            cwd=self.root,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=10,
            check=True,
        ).stdout

    def test_additional_feature_reducer_import_closure_is_captured(self):
        required = {
            "benchmarks/reference_app_evidence.py",
            "benchmarks/task_outcome_evidence.py",
            "benchmarks/shared_views.py",
            "benchmarks/broker_storage.py",
            "benchmarks/broker_load.py",
            "benchmarks/broker_faults.py",
            "benchmarks/broker_soak.py",
            "benchmarks/broker_load.v1.json",
            "benchmarks/broker_endurance.py",
            "benchmarks/broker_load_actor.py",
            "benchmarks/broker_load_actor.mjs",
            "benchmarks/node_resources.mjs",
            "benchmarks/process_observer.py",
            "benchmarks/mixed_memory_resources.py",
            "benchmarks/node_sdk_resources.mjs",
            "benchmarks/qualification_artifacts.py",
            "benchmarks/qualification_replay.py",
            "benchmarks/installed_storage_faults.py",
            "benchmarks/store_state_evidence.py",
            "benchmarks/windows_endurance_replay.py",
            "benchmarks/telemetry_candidate.py",
            "benchmarks/telemetry_installed_replay.py",
            "benchmarks/telemetry_overhead.py",
            "benchmarks/telemetry_overhead_actor.py",
            "benchmarks/telemetry_overhead_actor.mjs",
            "benchmarks/telemetry_overhead_meter.py",
            "benchmarks/telemetry_overhead_meter.mjs",
            "benchmarks/telemetry_overhead_support.py",
            "benchmarks/telemetry_overhead_owner.py",
            "benchmarks/telemetry_overhead_reduce.py",
            "tools/fixtures/installed-maintenance-v1.json",
            "tools/installed_sdk_maintenance_node.mjs",
            "sdk/fixtures/reference-apps-v1.json",
        }
        self.assertTrue(required <= set(inputs.EXACT_INPUTS))
        before = inputs.capture(self.root)
        for name in required:
            self.assertEqual(
                before["files"][name],
                hashlib.sha256((self.root / name).read_bytes()).hexdigest(),
            )
        path = self.root / "benchmarks/broker_load.py"
        path.write_text("changed public transitive verifier\n")
        after = inputs.capture(self.root, allow_dirty=True)
        self.assertNotEqual(before["sha256"], after["sha256"])
        self.assertNotEqual(
            before["files"]["benchmarks/broker_load.py"],
            after["files"]["benchmarks/broker_load.py"],
        )

    def test_feature_replay_dependency_closure_is_captured(self):
        required = {
            "scripts/release/context_feature_qualification.py",
            "benchmarks/endurance_evidence.py",
            "benchmarks/endurance_clock_evidence.py",
            "benchmarks/retrieval_evidence.py",
            "benchmarks/durable_update_evidence.py",
            "benches/context-evaluation/evaluation.py",
            "docs/proposals/context-sdk-0.15.0-release-plan.md",
        }
        self.assertTrue(required <= set(inputs.EXACT_INPUTS))
        first = inputs.capture(self.root)
        for name in required:
            self.assertEqual(
                first["files"][name],
                hashlib.sha256((self.root / name).read_bytes()).hexdigest(),
            )
        path = self.root / "benches/context-evaluation/evaluation.py"
        path.write_text("changed public verifier\n")
        self.git("add", "--", "benches/context-evaluation/evaluation.py")
        self.git("commit", "-m", "changed verifier")
        second = inputs.capture(self.root)
        self.assertNotEqual(
            first["files"][path.relative_to(self.root).as_posix()],
            second["files"][path.relative_to(self.root).as_posix()],
        )

    def test_generator_authority_changes_invalidate_unchanged_generated_copies(self):
        pairs = (
            ("sdk/LOCAL_BROKER_GUIDE.md", "sdk/typescript/BROKER_GUIDE.md"),
            (
                "sdk/SELECTION_EXPLANATIONS.md",
                "sdk/typescript/SELECTION_EXPLANATIONS.md",
            ),
            ("sdk/SYNTAX_INGESTION.md", "sdk/typescript/SYNTAX_INGESTION.md"),
        )
        self.assertTrue({name for name, _ in pairs} <= set(inputs.EXACT_INPUTS))
        for authority, generated in pairs:
            copy = self.root / generated
            copy.parent.mkdir(parents=True, exist_ok=True)
            copy.write_bytes((self.root / authority).read_bytes())
        self.git("add", "--", "sdk/typescript")
        self.git("commit", "-m", "Synthetic generated guide copies")
        for authority, generated in pairs:
            with self.subTest(authority=authority):
                first = inputs.capture(self.root)
                self.assertTrue(first["clean"])
                copy_bytes = (self.root / generated).read_bytes()
                path = self.root / authority
                self.assertEqual(
                    first["files"][authority],
                    hashlib.sha256(path.read_bytes()).hexdigest(),
                )
                self.assertEqual(
                    first["files"][generated], hashlib.sha256(copy_bytes).hexdigest()
                )
                path.write_text(
                    "Changed canonical guide with old generated copy retained\n"
                )
                second = inputs.capture(self.root, allow_dirty=True)
                self.assertNotEqual(
                    first["files"][authority], second["files"][authority]
                )
                self.assertNotEqual(first["sha256"], second["sha256"])
                self.assertEqual(
                    second["files"][authority],
                    hashlib.sha256(path.read_bytes()).hexdigest(),
                )
                self.assertEqual(first["files"][generated], second["files"][generated])
                self.assertEqual((self.root / generated).read_bytes(), copy_bytes)
                with self.assertRaisesRegex(ReleaseError, "source changed"):
                    inputs.require_unchanged(self.root, first, allow_dirty=True)
                self.git("add", "--", authority)
                self.git("commit", "-m", "Synthetic canonical guide mutation")

    def test_actual_capture_contains_exact_required_config_bytes(self):
        result = inputs.capture(self.root)
        self.assertTrue(result["clean"])
        self.assertEqual(
            result["files"][".cargo/config.toml"],
            hashlib.sha256(self.config.read_bytes()).hexdigest(),
        )

    def test_config_change_changes_identity_and_refuses_unchanged(self):
        first = inputs.capture(self.root)
        self.config.write_text("[build]\nincremental = true\n")
        second = inputs.capture(self.root, allow_dirty=True)
        self.assertNotEqual(first["sha256"], second["sha256"])
        self.assertNotEqual(
            first["files"][".cargo/config.toml"], second["files"][".cargo/config.toml"]
        )
        with self.assertRaisesRegex(ReleaseError, "source changed"):
            inputs.require_unchanged(self.root, first, allow_dirty=True)

    def test_untracked_config_cannot_satisfy_required_source_input(self):
        self.git("rm", "--cached", "--", ".cargo/config.toml")
        self.assertTrue(self.config.is_file())
        with self.assertRaisesRegex(ReleaseError, "missing a tracked build input"):
            inputs.capture(self.root, allow_dirty=True)
