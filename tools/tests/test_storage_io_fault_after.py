"""Source guards and exact modeled callback delegation contracts."""
from __future__ import annotations

from copy import deepcopy
import json
from pathlib import Path
import tempfile
import subprocess
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import storage_io_fault_after as after  # noqa: E402


class AfterFaultTests(unittest.TestCase):
    def test_registered_target_is_graph_revision_four_to_five(self) -> None:
        repo = Path(__file__).resolve().parents[2]
        for profile in after.PROFILES:
            with self.subTest(profile=profile):
                source = after.transforms(repo, profile)["broker_worker/persistence.rs"]
                self.assertIn("revision.version == 4", source)
                self.assertIn("revision.version == 5", source)
                self.assertIn("Operation::PatchSource", source)
                self.assertIn(after.NONCE, source)

    def test_exact_eligible_prefix_boundaries(self) -> None:
        for amount in (2, 3, 512, 4096, 2**31 - 1):
            witness = {"kind": "prefix-write", "requested_bytes": amount, "delegated_bytes": amount // 2,
                       "original_offset": 2**63 - 1 - amount, "original_sync_flags": 0,
                       "delegated_result": 0, "returned_error": 778}
            after.validate_delegation("partial-journal-write", witness)
            after.validate_delegation("partial-database-write", witness)

    def test_post_sync_preserves_all_supported_flags(self) -> None:
        for flags in (2, 3, 18, 19):
            witness = {"kind": "sync-then-error", "requested_bytes": 0, "delegated_bytes": 0,
                       "original_offset": 0, "original_sync_flags": flags,
                       "delegated_result": 0, "returned_error": 1034}
            after.validate_delegation("post-journal-sync", witness)
            after.validate_delegation("post-database-sync", witness)

    def test_unregistered_profile_refused(self) -> None:
        with self.assertRaisesRegex(ValueError, "UnregisteredDelegationProfile"):
            after.validate_delegation("partial-unknown", {})

    def test_control_has_no_delegation_fault(self) -> None:
        after.validate_delegation("control", None)
        with self.assertRaisesRegex(ValueError, "ControlMustNotInjectDelegation"):
            after.validate_delegation("control", {})

    def test_python_spawn_observer_failure_reaps_owned_child(self) -> None:
        repo = Path(__file__).resolve().parents[2]
        code = """
import importlib.util, subprocess, sys, tempfile
from pathlib import Path
from unittest.mock import patch
spec=importlib.util.spec_from_file_location('after_actor',sys.argv[1])
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
original=subprocess.Popen
child=original([sys.executable,'-I','-B','-c','import time; time.sleep(30)'])
with tempfile.TemporaryDirectory() as temporary:
    try:
        with patch.object(subprocess,'Popen',return_value=child), patch.object(module,'digest',return_value='00'*32), patch.object(module,'birth',side_effect=RuntimeError('owned observation failed')):
            with module.default_launch(Path('/synthetic/worker'),Path(temporary),'recovery'):
                subprocess.Popen(['/synthetic/worker','--broker'])
        raise AssertionError('observation failure swallowed')
    except RuntimeError as error:
        assert str(error)=='owned observation failed'
    assert child.poll() is not None
    import json
    terminal=json.loads((Path(temporary)/'recovery-terminal.json').read_text())
    assert len(terminal['family'])==1 and 'observer_failure' in terminal['family'][0]
    assert terminal['gone'] is False and 'finalization_error' in terminal
assert child.poll() is not None
"""
        run = subprocess.run([str(repo / "sdk/python/.venv/bin/python"), "-I", "-B", "-c", code,
                              str(repo / "tools/storage_io_fault_after_actor.py")], capture_output=True, timeout=10, check=False)
        self.assertEqual(run.returncode, 0, run.stderr.decode())

    def test_valid_observer_and_specific_forged_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            case = Path(temporary)
            observer = case / "observer"
            baseline = case / "observer-baseline"
            observer.mkdir()
            baseline.mkdir()
            identity = {"nonce": after.NONCE}
            revision = {"epoch": "11" * 16, "version": "4"}
            config = {"profile": "control", "runtime": "python", "mode": "sqlite-rows.v1",
                      "recovery_fixture": "natural", "upserts": [], "removals": [],
                      "current_provenance": {}, "recovery_worker_sha256": "22" * 32,
                      "current_documents": [], "prior_documents": [], "notes_documents": []}
            actor = {"profile": "control", "runtime": "python", "mode": "sqlite-rows.v1", "actor_pid": 20,
                     "initial_mutation_attempts": 1, "stale_negative_attempts": 1, "automatic_mutation_retries": 0,
                     "initial_outcome": {"status": "ack", "receipt": {}}, "identity": identity,
                     "old_revision": revision, "recovery_outcome": {"status": "exact-current",
                     "revision": {"epoch": "66" * 16, "version": "5"}, "notes_revision": {"version": "2"},
                     "proof": {"status": "admitted", "receipt": {"identity": identity}}, "blocks": [], "notes_blocks": [],
                     "old_cas_refusal": {"code": "Conflict", "equal_version": False},
                     "old_ticket_refusal": {"code": "AccessDenied"}, "hijack_refusal": {"code": "AccessDenied"},
                     "scoped_dependency_refusal": {"code": "RequiredUnavailable", "dispatched": True},
                     "following_authorized_call": True},
                     "cleanup_complete": True, "physical_power_loss": False, "release_qualified": False,
                     "recovery_worker": "/synthetic/worker"}
            family = {"pid": 30, "parent": 20, "birth": "33" * 32, "command": "/synthetic/worker --broker",
                      "arguments": ["/synthetic/worker", "--broker"], "worker_sha256": "22" * 32,
                      "options_forwarded_unmodified": True}
            actor["recovery_family"] = [family]
            start = {"group": 40, "proxy_pid": 40, "child_pid": 41,
                     "proxy_birth": [0, "44" * 32], "child_birth": [0, "55" * 32]}
            initial_family = [{"pid": start[p + "_pid"], "birth": start[p + "_birth"][1]} for p in ("proxy", "child")]
            frame = {"id": 1, "command": {"op": "patch_source_checked", "identity": identity,
                     "expected": revision, "source": "docs", "documents": [], "removed": [], "provenance": {}}}
            reply = {"id": 1, "outcome": {"status": "ok", "result": {}}}
            hook = {"profile": "control", "commit_ok": True, "reply_intent": "emit-path",
                    "callback_order": after.direct.CALLBACKS, "calls": [1, 1, 1, 1], "injected": 0,
                    "delegation": None, "protocol_ack_witness": False, "physical_power_loss": False}
            def write(name: str, value: object) -> None:
                (case / name).write_text(json.dumps(value))
            write("config.json", config)
            for directory in (observer, baseline):
                (directory / "family-start.json").write_text(json.dumps(start))
            for name in ("stdin-attempted.log", "stdin-forwarded.log"):
                (observer / name).write_text(json.dumps(frame) + "\n")
            (observer / "stdout.log").write_text(json.dumps(reply) + "\n")
            (observer / "stderr.log").write_text("PROTOCOL_FAULT_EVENT " + json.dumps(hook) + "\n")
            for name in ("observer-terminal.json", "observer-baseline-terminal.json"):
                write(name, {"family": initial_family, "gone": True, "before_snapshot_monotonic_ns": 1})
            write("recovery-terminal.json", {"family": [family], "gone": True, "before_snapshot_monotonic_ns": 2})
            with patch.object(after, "family_gone", return_value=True):
                self.assertEqual(after.verify_actor(case, actor, "control")["correlated_replies"], 1)
                mutations = [("initial_mutation_attempts", True, "ActorIntentCounter"),
                             ("automatic_mutation_retries", 1, "ActorIntentCounter"),
                             ("initial_outcome", {"status": "error"}, "ActorReplyDisposition"),
                             ("recovery_outcome", {"status": "exact-prior"}, "ControlMustRecoverCurrent"),
                             ("cleanup_complete", 1, "ExactActorScopeRequired")]
                for field, value, error in mutations:
                    forged = deepcopy(actor)
                    forged[field] = value
                    with self.subTest(field=field), self.assertRaisesRegex(ValueError, error):
                        after.verify_actor(case, forged, "control")
                write("recovery-terminal.json", {"family": [family], "gone": False})
                with self.assertRaisesRegex(ValueError, "PreSnapshotFamilyWitnessRequired"):
                    after.verify_actor(case, actor, "control")
                write("recovery-terminal.json", {"family": [family], "gone": True, "before_snapshot_monotonic_ns": 2})
                broken_hook = deepcopy(hook)
                broken_hook["injected"] = False
                (observer / "stderr.log").write_text("PROTOCOL_FAULT_EVENT " + json.dumps(broken_hook) + "\n")
                with self.assertRaisesRegex(ValueError, "CallbackHookMismatch"):
                    after.verify_actor(case, actor, "control")
                (observer / "stderr.log").write_text("PROTOCOL_FAULT_EVENT " + json.dumps(hook) + "\n")
                broken_family = deepcopy(family)
                broken_family["options_forwarded_unmodified"] = False
                forged = deepcopy(actor)
                forged["recovery_family"] = [broken_family]
                write("recovery-terminal.json", {"family": [broken_family], "gone": True, "before_snapshot_monotonic_ns": 2})
                with self.assertRaisesRegex(ValueError, "RecoveryCommandBirthRequired"):
                    after.verify_actor(case, forged, "control")
                write("recovery-terminal.json", {"family": [family], "gone": True, "before_snapshot_monotonic_ns": 2})
                (observer / "stdout.log").write_text(json.dumps(reply) + "\n" + json.dumps(reply) + "\n")
                with self.assertRaisesRegex(ValueError, "ActualCorrelatedReplyDisposition"):
                    after.verify_actor(case, actor, "control")
                (observer / "stdout.log").write_text(json.dumps(reply) + "\n")
                for name in ("stdin-attempted.log", "stdin-forwarded.log"):
                    (observer / name).write_text(json.dumps(frame) + "\n" + json.dumps(frame) + "\n")
                with self.assertRaisesRegex(ValueError, "OneActuallyForwardedCheckedFrameRequired"):
                    after.verify_actor(case, actor, "control")


if __name__ == "__main__":
    unittest.main()
