"""Negative controls for replay. No SDK, real workload, disk fill or host admission."""

import copy
import hashlib
import io
import json
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path

import installed_storage_faults as faults
import qualification_artifacts as artifacts
import qualification_replay as combined
import telemetry_installed_replay as telemetry
import test_telemetry_overhead_reduce as numerical_tests
import windows_endurance_replay as mixed


class DistributionTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.candidate = self.root / "candidate.json"
        self.archives = {"python": self.root / "hol_cigar-0.15.0-py3-none-win_amd64.whl",
                         "node": self.root / "hol-org-cigar-0.15.0.tgz"}
        self.roots = {k: self.root / k for k in self.archives}
        payload = b"test worker"
        self.worker = "win32-x64/cigar-context-worker.exe"
        for lang, prefix in (("python", "_native"), ("node", "native")):
            entry = prefix + "/" + self.worker
            file = self.roots[lang] / entry
            file.parent.mkdir(parents=True)
            file.write_bytes(payload)
            if lang == "python":
                with zipfile.ZipFile(self.archives[lang], "w") as archive:
                    archive.writestr("cigar_sdk/" + entry, payload)
            else:
                with tarfile.open(self.archives[lang], "w:gz") as archive:
                    info = tarfile.TarInfo("package/" + entry)
                    info.size = len(payload)
                    archive.addfile(info, io.BytesIO(payload))
        self.commit = "a" * 40
        source = {"commit": self.commit, "clean": True, "tree": "b" * 40, "source_archive": {"sha256": "c" * 64}}
        native = {"target": artifacts.WINDOWS, "source_binding": source, "platform": "win32-x64",
                  "status": "native-tested", "worker": {"sha256": hashlib.sha256(payload).hexdigest(),
                                                       "target": artifacts.WINDOWS}}
        self.record = {"schema": "cigar.context-distribution-candidate.v1", "release": "0.15.0",
                       "workers": {"win32-x64": native}, "source_binding": source,
                       "artifacts": {f.name: {"sha256": artifacts.digest(f), "bytes": f.stat().st_size}
                                     for f in self.archives.values()}}
        self.candidate.write_text(json.dumps(self.record), encoding="utf8")
        self.pin = artifacts.digest(self.candidate)

    def check(self):
        return artifacts.distribution(self.candidate, self.pin, self.commit, artifacts.WINDOWS,
                                      self.archives, self.roots)[0]

    def test_workers_and_installed_members_must_match(self):
        self.assertEqual(self.check()["source_commit"], self.commit)
        (self.roots["node"] / "native" / self.worker).write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "installed package"):
            self.check()

    def test_candidate_hash_and_commit_are_independent(self):
        self.commit = "d" * 40
        with self.assertRaisesRegex(ValueError, "candidate commit"):
            self.check()
        self.candidate.write_text("{}", encoding="utf8")
        with self.assertRaisesRegex(ValueError, "candidate descriptor"):
            self.check()

    def test_archive_drift_rejected_even_if_members_would_still_open(self):
        with self.archives["python"].open("ab") as stream:
            stream.write(b"more bytes")
        with self.assertRaisesRegex(ValueError, "release archive"):
            self.check()

    def test_wrong_native_in_both_archives_cannot_self_certify(self):
        self.record["workers"]["win32-x64"]["worker"]["sha256"] = "1" * 64
        self.candidate.write_text(json.dumps(self.record), encoding="utf8")
        self.pin = artifacts.digest(self.candidate)
        with self.assertRaisesRegex(ValueError, "archive worker"):
            self.check()

    def test_disk_pressure_refuses_a_normal_directory_before_writing(self):
        with self.assertRaisesRegex(ValueError, "dedicated scratch"):
            faults.pressure_volume(self.root, self.root)
        self.assertEqual(len(list(self.root.iterdir())), 5)


class ReplayTests(unittest.TestCase):
    def test_stale_and_revoked_grants_need_real_refusals(self):
        self.assertIn(("agent-0:revalidate", "Stale"), mixed.phase_checks("mutation", 13))
        self.assertIn(("agent-1:revalidate", "AccessDenied"), mixed.phase_checks("revocation", 2))
        for code, dispatched in (("Stale", True), ("AccessDenied", False)):
            event = {"name": "revalidate", "passed": True,
                     "observed": {"status": "error", "code": code, "dispatched": dispatched}}
            with self.assertRaisesRegex(ValueError, "maintenance refusal"):
                mixed.check_events([event], [("revalidate", "AccessDenied")])
        event = {"name": "revoked-grant", "passed": True, "observed": {"status": "ok", "outcome": {
            "status": "error", "code": "Authentication", "dispatched": True}}}
        with self.assertRaisesRegex(ValueError, "reached worker"):
            mixed.check_events([event], [("revoked-grant", None)])

    def test_queue_batch_and_conservation(self):
        buf = {"capacity": 256, "queued": 256, "dropped": 2, "observed": 326}
        sample = {"submitted": 68, "recorded": 4, "partial": 0, "discarded": 0,
                  "unknown": 0, "in_flight": 64, "buffer": buf}
        telemetry.counters(sample)
        for change in ({"in_flight": 65}, {"unknown": False}, {"partial": -1}, {"submitted": 67},
                       {"buffer": dict(buf, queued=257, observed=327)}, {"buffer": dict(buf, capacity=257)},
                       {"buffer": dict(buf, observed=325)}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                telemetry.counters(sample | change)

    def test_block_needs_a_whole_successful_call_and_original_watchdog(self):
        gate = {"gate_arm_ns": 1, "last_no_flight_ns": 2, "observed_block_receipt_ns": 5,
                "still_in_flight_ns": 12, "watchdog_deadline_bounds_ns": [5000000002, 5000000005]}
        call = {"begin_ns": 5, "end_ns": 12, "status": "ok"}
        self.assertEqual(telemetry.blocked_calls(gate, [call]), 1)
        for update in ({"begin_ns": 4}, {"end_ns": 13}, {"status": "error"}):
            with self.assertRaisesRegex(ValueError, "whole native"):
                telemetry.blocked_calls(gate, [call | update])
        gate["watchdog_deadline_bounds_ns"][1] += 1
        with self.assertRaisesRegex(ValueError, "watchdog"):
            telemetry.blocked_calls(gate, [call])

    def test_unpinned_or_wrong_package_module_refused(self):
        root = Path.cwd()
        legit = root / "registered" / "module.py"
        other = root / "foreign" / "module.py"
        telemetry.origins([legit.as_uri()], legit.parent, {str(legit)})
        for pins in ({str(legit)}, {str(other)}):
            with self.assertRaisesRegex(ValueError, "unregistered"):
                telemetry.origins([other.as_uri()], legit.parent, pins)

    def test_unpaired_results_cannot_be_promoted_or_mix_candidates(self):
        binding = {"source_commit": "a" * 40, "tree": "b" * 40, "source_archive_sha256": "c" * 64,
                   "candidate_sha256": "d" * 64, "target": artifacts.DARWIN, "archives": {"node": "e" * 64},
                   "members_sha256": {"node": "f" * 64}}
        baseline = {"kind": "feasibility", "plan_sha256": "1" * 64, "binding": binding}
        enabled = dict(baseline, kind="functional", paired_checks_passed=True)
        run = {"diagnostic": True, "binding": copy.deepcopy(binding), "windows_checks_passed": True}
        self.assertFalse(combined.join(run, baseline, enabled, True)["checks_passed"])
        with self.assertRaisesRegex(ValueError, "study types"):
            combined.join(run, baseline, enabled, False)
        run["binding"]["archives"]["node"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "different release"):
            combined.join(run, baseline, enabled, True)
        run["binding"] = dict(binding, source_commit="1" * 40)
        with self.assertRaisesRegex(ValueError, "different release"):
            combined.join(run, baseline, enabled, True)

    def test_eight_block_disk_replay_fails_exact_five_percent_and_rejects_tampering(self):
        study = numerical_tests.fixture()
        study["schema"] = "cigar.telemetry-overhead.manifest.v1"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            for cell in study["cells"]:
                for slot, actor in enumerate(cell["actors"]):
                    if cell["mode"] == "healthy" and slot == 3:
                        for sample in actor["samples"]:
                            sample["compile"]["elapsed_ms"] = 105
                    path = root / f"block-{cell['block']}-{cell['mode']}-slot-{slot:02d}.json"
                    path.write_bytes(json.dumps(actor).encode())
                    cell["actors"][slot] = {"file": path.name, "sha256": artifacts.digest(path),
                                            "bytes": path.stat().st_size}
            result = telemetry.study_numerics(root, study)
            self.assertFalse(result["numerical_criteria_satisfied"])
            self.assertEqual(len(result["comparisons"]), 48)
            self.assertEqual(sum(not r["strictly_below_five_percent"] for r in result["comparisons"]), 1)
            path.write_bytes(b"{}")
            with self.assertRaisesRegex(ValueError, "raw study changed"):
                telemetry.study_numerics(root, study)


if __name__ == "__main__":
    unittest.main()
