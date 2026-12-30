"""Directory operation registration and global callback ledger checks."""
import unittest
from copy import deepcopy
import json
from pathlib import Path
import tempfile
from unittest.mock import patch

import storage_directory_faults as directory
from storage_directory_faults import PROFILES, operation_kinds, validate_operation_ledger


class DirectoryLedgerTests(unittest.TestCase):
    def test_registered_matrix(self):
        self.assertEqual(len(PROFILES) * 4, 28)
        self.assertEqual(sum(len(operation_kinds(p)) for p in PROFILES) * 4, 56)

    def test_global_order_and_counterfeit_phase(self):
        def record(stage, index):
            return dict(schema="cigar.directory-sync-witness.v1", profile="control",
                        stage=stage, call_index=index, original_called=True,
                        original_ok=True, modeled_error=False, physical_power_loss=False)
        values = [record("parent-directory", 1), record("store-directory", 2)]
        validate_operation_ledger("control", "new-init", values)
        values[1]["call_index"] = 1
        with self.assertRaisesRegex(ValueError, "DirectoryGlobalCallbackOrder"):
            validate_operation_ledger("control", "new-init", values)
        values[1]["call_index"] = 2
        values[1]["stage"] = "maintenance-directory"
        with self.assertRaisesRegex(ValueError, "DirectoryWitnessIdentity"):
            validate_operation_ledger("control", "new-init", values)

    def test_pinned_source_transforms_are_separate_safe_seams(self):
        repo = Path(__file__).resolve().parents[2]
        generated = directory.transforms(repo, "post-maintenance-directory")
        self.assertIn('sync("parent-directory"', generated["broker_worker/persistence/sqlite/path.rs"])
        self.assertIn('sync("store-directory"', generated["broker_worker/persistence/sqlite/path.rs"])
        self.assertIn('sync("maintenance-directory"', generated["broker_worker/persistence/sqlite/maintenance.rs"])
        self.assertNotIn("unsafe", (repo / "tools/storage_directory_fault_hook.rs").read_text())

    def test_source_symlink_rejected_before_any_source_read(self):
        with tempfile.TemporaryDirectory() as temporary:
            repo = Path(temporary)
            source = repo / "crates/cigar-context/src/worker.rs"
            source.parent.mkdir(parents=True)
            source.symlink_to(Path(__file__))
            with patch.object(Path, "read_bytes", side_effect=AssertionError("source read before admission")):
                with self.assertRaisesRegex(ValueError, "SourceSymlink"):
                    directory.transforms(repo, "control")

    def test_maintenance_reply_matches_actual_unterminated_worker_json(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "reply.log"
            value = {"ok": False, "error": "Unavailable", "source_modified": False,
                     "output_state": "unverified_possible", "retry": "reconcile_output"}
            path.write_text(json.dumps(value))
            self.assertEqual(directory.maintenance_reply(path), value)
            for raw in ('{"ok":false,"ok":true}', '{}{}', '[]', ' ' * 65537):
                path.write_text(raw)
                with self.subTest(raw=raw[:20]), self.assertRaises(ValueError):
                    directory.maintenance_reply(path)

    def test_stock_terminal_rejects_forged_boolean_exit_counter(self):
        with tempfile.TemporaryDirectory() as temporary:
            case = Path(temporary)
            worker = {"path": "/synthetic/worker", "sha256": "11" * 32}
            terminal = {"gone": True, "before_snapshot_monotonic_ns": 1, "family": [{"pid": 20, "parent": 10,
                "birth": "22" * 32, "arguments": [worker["path"], "--broker"], "command": worker["path"] + " --broker",
                "worker_sha256": worker["sha256"], "options_forwarded_unmodified": True, "exit_code": 0}]}
            path = case / "activation-terminal.json"
            path.write_text(json.dumps(terminal))
            directory.stock_terminal(case, "activation", worker, 10)
            terminal["family"][0]["exit_code"] = False
            path.write_text(json.dumps(terminal))
            with self.assertRaisesRegex(ValueError, "ActualDefaultWorkerExitRequired"):
                directory.stock_terminal(case, "activation", worker, 10)

    def test_empty_recovery_requires_actual_healthy_call_and_fresh_common_epoch(self):
        value = {"projection": "empty", "docs_revision": {"epoch": "22" * 32, "version": "0"},
                 "notes_revision": {"epoch": "22" * 32, "version": "0"}, "blocks": [], "following_authorized_call": True}
        directory.validate_health({}, value, "11" * 32, True)
        for field, replacement, message in (("following_authorized_call", False, "EmptyRecoveryRequired"),
                ("blocks", [{}], "EmptyRecoveryRequired"),
                ("notes_revision", {"epoch": "33" * 32, "version": "0"}, "FreshCommonRecoveryEpochRequired")):
            forged = deepcopy(value)
            forged[field] = replacement
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, message):
                directory.validate_health({}, forged, "11" * 32, True)

    def test_actual_nested_startup_reply_and_specific_false_evidence(self):
        with tempfile.TemporaryDirectory() as temporary:
            case = Path(temporary)
            observed = case / "observers/new-init"
            observed.mkdir(parents=True)
            profile = "pre-parent-directory"
            worker = {"path": "/synthetic/default-worker", "sha256": "44" * 32}
            helper = {"path": "/synthetic/profile-worker", "sha256": "55" * 32}
            config = {"profile": profile, "runtime": "python", "mode": "sqlite-checkpoint.v1", "domain": "fixture",
                      "python_runtime": "/synthetic/python",
                      "package_root": "/synthetic/package", "current_documents": [], "notes_documents": [],
                      "registered_operations": [{"kind": "new-init", "label": "new-init", "proxy": "/synthetic/proxy"}],
                      "recovery_worker": worker, "profile_worker": helper}
            (case / "config.json").write_text(json.dumps(config))
            def stock(label):
                value = {"gone": True, "before_snapshot_monotonic_ns": 20, "family": [{"pid": 21, "parent": 20,
                    "birth": "66" * 32, "arguments": [worker["path"], "--broker"], "command": worker["path"] + " --broker",
                    "worker_sha256": worker["sha256"], "options_forwarded_unmodified": True, "exit_code": 0}]}
                (case / (label + "-terminal.json")).write_text(json.dumps(value))
            for label in ("baseline", "new-init-target-recovery", "new-init-activation"):
                stock(label)
            start = {"proxy_pid": 30, "child_pid": 31, "proxy_birth": ["birth", "77" * 32], "child_birth": ["birth", "88" * 32],
                     "group": 30, "start_monotonic_ns": 1, "observer_owned_session": True,
                     "child_arguments": [helper["path"], "--broker"], "child_command": helper["path"] + " --broker", "worker_sha256": helper["sha256"]}
            (observed / "family-start.json").write_text(json.dumps(start))
            terminal = {"family": [{"pid": 30, "birth": "77" * 32}, {"pid": 31, "birth": "88" * 32}], "gone": True, "before_snapshot_monotonic_ns": 10}
            (case / "new-init-terminal.json").write_text(json.dumps(terminal))
            frame = {"id": 1, "command": {"op": "init", "domain": "fixture", "storage": {"directory": str(case / "new-init"), "create_directory": True, "max_journal_records": 3}}}
            reply = {"protocol": "cigar.context-broker.v1", "id": 1, "outcome": {"status": "error", "error": "Unavailable", "dispatched": False}, "timing": {"queue_us": 0, "service_us": 0}}
            def wire(name, values):
                (observed / name).write_text("".join(json.dumps(v) + "\n" for v in values))
            wire("stdin-attempted.log", [frame])
            wire("stdin-forwarded.log", [frame])
            wire("stdout.log", [reply])
            ledger = {"schema": "cigar.directory-sync-witness.v1", "profile": profile, "stage": "parent-directory", "call_index": 1,
                      "original_called": False, "original_ok": None, "modeled_error": True, "physical_power_loss": False}
            (observed / "stderr.log").write_text("DIRECTORY_SYNC_EVENT " + json.dumps(ledger) + "\n")
            def revision(version):
                return {"epoch": "22" * 32, "version": version}
            full = {"docs_revision": revision("5"), "notes_revision": revision("2"), "following_authorized_call": True,
                    "blocks": [], "notes_blocks": [], "refusals": {key: {"code": code, "dispatched": True} for key, code in
                     (("old_cas", "Conflict"), ("old_ticket", "AccessDenied"), ("scoped_dependency", "RequiredUnavailable"), ("withdrawn_id", "AccessDenied"))}}
            full["refusals"]["old_secret"] = {"code": "Transport", "dispatched": False}
            empty = {"projection": "empty", "docs_revision": revision("0"), "notes_revision": revision("0"), "blocks": [], "following_authorized_call": True}
            record = {"kind": "new-init", "label": "new-init", "attempts": 1, "outcome": {"status": "refused", "code": "Unavailable", "dispatched": False}, "target_recovery": empty, "activation": full}
            actor = {"schema": "cigar.directory-fault-actor-result.v1", "profile": profile, "runtime": "python", "mode": config["mode"],
                     "package_root": config["package_root"], "cleanup_complete": True, "baseline_unchanged": True, "automatic_retries": 0,
                     "physical_power_loss": False, "release_qualified": False, "old_revision": {"epoch": "11" * 32, "version": "5"}, "actor_pid": 20, "operations": [record]}
            actor["old_notes_revision"] = {"epoch": "11" * 32, "version": "2"}
            def cli(label, operation, source, destination=None):
                argv = [config["python_runtime"], "-I", "-B", "-m", "cigar_sdk.store_cli", operation, "--domain", config["domain"],
                        "--source", str(source), "--mode", config["mode"], "--timeout", "10", "--max-journal-records", "3"]
                if destination is not None:
                    argv += ["--destination", str(destination)]
                response = {"schema": "cigar.store-cli.v1", "operation": operation, "status": "verified",
                            "activated": False, "worker_stopped": True, "result": {"verified": True}}
                (case / (label + ".stdout.log")).write_text(json.dumps(response) + "\n")
                (case / (label + ".stderr.log")).write_bytes(b"")
                return {"argv": argv, "reply": response, "exit_code": 0}
            actor["maintenance"] = [cli("baseline-verify", "verify", case / "baseline"),
                cli("baseline-backup", "backup", case / "baseline", case / "baseline-backup"),
                cli("baseline-backup-verify", "verify", case / "baseline-backup"),
                cli("new-init-restore", "restore", case / "baseline-backup", case / "new-init-operator-restored"),
                cli("new-init-restored-verify", "verify", case / "new-init-operator-restored")]
            with patch.object(directory.previous, "family_gone", return_value=True):
                self.assertEqual(directory.verify_actor(case, actor, profile)["target_operations"], 1)
                forged = deepcopy(actor)
                forged["operations"][0]["attempts"] = True
                with self.assertRaisesRegex(ValueError, "OneRegisteredTargetAttemptRequired"):
                    directory.verify_actor(case, forged, profile)
                wire("stdout.log", [reply, reply])
                with self.assertRaisesRegex(ValueError, "OneActualStartupReplyRequired"):
                    directory.verify_actor(case, actor, profile)
                wire("stdout.log", [{**reply, "outcome": {"status": "ok", "result": {"port": 1234}}}])
                with self.assertRaisesRegex(ValueError, "StartupRefusalWithoutHelloRequired"):
                    directory.verify_actor(case, actor, profile)
                wire("stdout.log", [reply])
                wire("stdin-attempted.log", [{**frame, "id": True}])
                wire("stdin-forwarded.log", [{**frame, "id": True}])
                with self.assertRaisesRegex(ValueError, "ExactBrokerWireProtocolRequired"):
                    directory.verify_actor(case, actor, profile)
                wire("stdin-attempted.log", [frame])
                wire("stdin-forwarded.log", [frame])
                wire("stdout.log", [{**reply, "protocol": "cigar.local-broker.v1"}])
                with self.assertRaisesRegex(ValueError, "ExactBrokerWireProtocolRequired"):
                    directory.verify_actor(case, actor, profile)
                wire("stdout.log", [{**reply, "id": True}])
                with self.assertRaisesRegex(ValueError, "ExactBrokerWireProtocolRequired"):
                    directory.verify_actor(case, actor, profile)
                wire("stdout.log", [reply])
                wire("stdin-attempted.log", [frame, frame])
                wire("stdin-forwarded.log", [frame, frame])
                with self.assertRaisesRegex(ValueError, "OneActuallyForwardedInitRequired"):
                    directory.verify_actor(case, actor, profile)
                wire("stdin-attempted.log", [frame])
                wire("stdin-forwarded.log", [frame])
            with patch.object(directory.previous, "family_gone", return_value=False):
                with self.assertRaisesRegex(ValueError, "OriginalFamilyTerminalBeforeSealRequired"):
                    directory.verify_actor(case, actor, profile)
            bad_stock = json.loads((case / "baseline-terminal.json").read_text())
            bad_stock["family"][0]["parent"] = 99
            (case / "baseline-terminal.json").write_text(json.dumps(bad_stock))
            with self.assertRaisesRegex(ValueError, "ActualDefaultWorkerRequired"):
                directory.verify_actor(case, actor, profile)


if __name__ == "__main__":
    unittest.main()
