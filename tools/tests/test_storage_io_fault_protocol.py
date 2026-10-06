"""Immutable production anchors and separate protocol fault registration."""
from __future__ import annotations

import json
import hashlib
from pathlib import Path
import sys
import subprocess
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import storage_io_fault_protocol as protocol  # noqa: E402
import storage_io_faults as direct  # noqa: E402


class TransformTests(unittest.TestCase):
    def setUp(self) -> None:
        self.repo = Path(__file__).resolve().parents[2]

    def test_each_registered_profile_has_one_arm_and_drop_site(self) -> None:
        for profile in protocol.PROFILES:
            with self.subTest(profile=profile):
                transformed = protocol.transforms(self.repo, profile)
                self.assertEqual(transformed["registered-profile.txt"], profile)
                self.assertEqual(transformed["main.rs"].count("fault_vfs::install();"), 1)
                self.assertEqual(transformed["broker_worker/persistence.rs"].count("protocol_fault::before_commit("), 1)
                self.assertIn("matches!(event.operation, Operation::PatchSource)", transformed["broker_worker/persistence.rs"])
                self.assertIn("self.pending_receipt.as_ref()", transformed["broker_worker/persistence.rs"])
                self.assertIn(protocol.NONCE, transformed["broker_worker/persistence.rs"])
                self.assertEqual(transformed["broker_worker.rs"].count("protocol_fault::commit_failed();"), 1)
                self.assertEqual(transformed["broker_worker.rs"].count("protocol_fault::should_drop_reply()"), 1)

    def test_missing_or_duplicated_literal_refused(self) -> None:
        for text in ("", "anchor anchor"):
            with self.assertRaisesRegex(ValueError, "UniqueLiteralAnchorRequired"):
                protocol.replace_once(text, "anchor", "change")

    def test_unregistered_profile_refused_before_output(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "not-created"
            with self.assertRaisesRegex(ValueError, "UnregisteredProfile"):
                protocol.prepare(self.repo, output, "unknown")
            self.assertFalse(output.exists())

    def test_changed_production_source_refused(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            repo = Path(directory)
            source = repo / "crates/cigar-context/src"
            source.mkdir(parents=True)
            for name in protocol.PRODUCTION:
                target = source / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes((self.repo / "crates/cigar-context/src" / name).read_bytes())
            (source / "worker.rs").write_text("changed")
            with self.assertRaisesRegex(ValueError, "ProductionSourceIdentity"):
                protocol.transforms(repo, "control")

    def test_separate_registration_preserves_original_direct_plan(self) -> None:
        original = direct.inventory(self.repo)
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "study"
            plan = protocol.prepare(self.repo, output, "post-commit-pre-emit-drop")
            self.assertEqual(plan["mechanism"], "post-commit-pre-emit-drop")
            self.assertEqual(plan["full_matrix"]["conditions"], 24)
            self.assertFalse(plan["runtime_environment_trigger"])
            self.assertTrue((output / "plan.json").is_file())
            self.assertTrue((output / "protocol-plan.json").is_file())
            self.assertEqual(direct.inventory(self.repo), original)


class ObserverTests(unittest.TestCase):
    def test_bridge_isolates_inherited_group_before_helper_spawn(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            child = output / "synthetic-worker"
            child.write_text("#!" + sys.executable + "\nimport os,time\nprint(str(os.getpgrp()),flush=True)\ntime.sleep(0.3)\n")
            child.chmod(0o700)
            config = {"directory": str(output), "worker": str(child), "worker_sha256": hashlib.sha256(child.read_bytes()).hexdigest()}
            bridge = output / "bridge.py"
            bridge.write_text(protocol.BRIDGE.replace("@@CONFIG@@", repr(json.dumps(config))))
            value = subprocess.run([sys.executable, str(bridge), "--broker"], input=b"", capture_output=True, timeout=5, check=False)
            self.assertEqual(value.returncode, 0, value.stderr)
            witness = json.loads((output / "family-start.json").read_text())
            self.assertIs(witness["created_session"], True)
            self.assertEqual(witness["group"], witness["proxy_pid"])
            self.assertEqual(int(value.stdout), witness["group"])
            self.assertTrue(protocol.family_gone(output))

    def test_runner_never_signals_reaped_failed_owner(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            receipt = {"commands": []}
            runner = protocol.Commands(output, receipt)
            with patch.object(protocol.os, "killpg") as signal_group:
                with self.assertRaisesRegex(RuntimeError, "CommandFailed"):
                    runner.run("failure", [sys.executable, "-c", "raise SystemExit(7)"], output)
                signal_group.assert_not_called()
            self.assertEqual(receipt["commands"][0]["exit_code"], 7)
            self.assertTrue((output / "receipt.json").is_file())

    def test_primary_failure_retains_terminal_receipt(self) -> None:
        repo = Path(__file__).resolve().parents[2]
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "failed-study"
            with patch.object(protocol.Commands, "run", side_effect=RuntimeError("registered primary failure")):
                with self.assertRaisesRegex(RuntimeError, "registered primary failure"):
                    protocol.execute(repo, output, Path(directory) / "python", Path(directory) / "node")
            receipt = json.loads((output / "result.json").read_text())
            self.assertFalse(receipt["passed"])
            self.assertEqual(receipt["error"], "RuntimeError:registered primary failure")
            self.assertFalse(receipt["frozen_actors_stable"])
            self.assertTrue(receipt["finalization_errors"])

    def test_wire_and_hook_counterfeit_refusals(self) -> None:
        actor = {"identity": {"nonce": protocol.NONCE}, "old_revision": {"version": "1"},
                 "profile": "journal-write", "runtime": "python", "mode": "sqlite-checkpoint.v1",
                 "initial_mutation_attempts": 1, "stale_negative_attempts": 1, "automatic_mutation_retries": 0,
                 "initial_outcome": {"status": "error", "code": "Transport", "dispatched": None}}
        recovery = [{"pid": 123, "parent": 122, "birth": "a" * 64, "command": "/fixture/worker --broker"}]
        actor.update(recovery_family=recovery, recovery_worker="/fixture/worker", actor_pid=122)
        frame = {"id": 7, "command": {"op": "patch_source_checked", "identity": actor["identity"], "expected": actor["old_revision"]}}
        hook = {"profile": "journal-write", "commit_ok": False, "reply_intent": "commit-error-before-emit",
                "injected": 1, "calls": [1, 0, 0, 0], "callback_order": direct.CALLBACKS,
                "protocol_ack_witness": False, "physical_power_loss": False}
        errors = {"multiple": "OneActuallyForwardedCheckedFrameRequired", "reply": "ActualCorrelatedReplyDisposition",
                  "bool-injection": "CallbackHookMismatch", "bool-counter": "CallbackHookMismatch",
                  "missing-family": "family-start", "read-failure": "stdin-forwarded",
                  "false-ack": "ActorReplyDisposition", "safe-delivery": "UnknownDeliveryRequired",
                  "retry": "ActorIntentCounter", "wrong-domain": "RegisteredActorDomain", "bool-attempt": "ActorIntentCounter",
                  "live-before-seal": "PreSnapshotFamilyWitnessRequired", "wrong-recovery": "RecoveryCommandBirthRequired"}
        for mutation in ("valid", *errors):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as directory:
                case = Path(directory)
                observer = case / "observer"
                observer.mkdir()
                (case / "config.json").write_text(json.dumps({"runtime": "python", "mode": "sqlite-checkpoint.v1"}))
                start = {"proxy_pid": 11, "child_pid": 12, "proxy_birth": ["date", "b" * 64], "child_birth": ["date", "c" * 64]}
                (observer / "family-start.json").write_text(json.dumps(start))
                original = [{"pid": start[prefix + "_pid"], "birth": start[prefix + "_birth"][1]} for prefix in ("proxy", "child")]
                (case / "initial-family-terminal.json").write_text(json.dumps({"family": original, "gone": mutation != "live-before-seal"}))
                (case / "recovery-family-terminal.json").write_text(json.dumps({"family": recovery, "gone": True}))
                reported = {**actor}
                if mutation == "false-ack":
                    reported["initial_outcome"] = {"status": "ack"}
                if mutation == "safe-delivery":
                    reported["initial_outcome"] = {"status": "error", "code": "Transport", "dispatched": False}
                if mutation == "retry":
                    reported["automatic_mutation_retries"] = 1
                if mutation == "wrong-domain":
                    reported["runtime"] = "node"
                if mutation == "bool-attempt":
                    reported["initial_mutation_attempts"] = True
                if mutation == "wrong-recovery":
                    reported["recovery_worker"] = "/wrong/worker"
                payload = json.dumps(frame) + "\n"
                if mutation == "multiple":
                    payload *= 2
                for name in ("stdin-attempted.log", "stdin-forwarded.log"):
                    (observer / name).write_text(payload)
                (observer / "stdout.log").write_text(json.dumps({"id": 7}) + "\n" if mutation == "reply" else "")
                changed = {**hook, "calls": list(hook["calls"])}
                if mutation == "bool-injection":
                    changed["injected"] = True
                if mutation == "bool-counter":
                    changed["calls"][0] = True
                (observer / "stderr.log").write_text("PROTOCOL_FAULT_EVENT " + json.dumps(changed) + "\n")
                if mutation == "read-failure":
                    (observer / "stdin-forwarded.log").unlink()
                if mutation == "missing-family":
                    (observer / "family-start.json").unlink()
                with patch.object(protocol, "family_gone", return_value=True):
                    if mutation == "valid":
                        self.assertEqual(protocol.verify_actor(case, reported, "journal-write")["correlated_replies"], 0)
                    else:
                        with self.assertRaisesRegex((ValueError, FileNotFoundError), errors[mutation]):
                            protocol.verify_actor(case, reported, "journal-write")


if __name__ == "__main__":
    unittest.main()
