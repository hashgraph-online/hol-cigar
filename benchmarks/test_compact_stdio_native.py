"""Actual private-worker correctness probes; synthetic SQL inputs, no acceptance claims.

The external preregistered runner retains this evidence root and bounds total logs,
time and children. Every child is the original Popen/Node spawn handle; no retry.
"""
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import threading
import time
import unittest

from compact_copy_evidence import read_bound, verify
from durable_acceptance import MAX_RUNTIME_FILE, binding
from durable_acceptance_compaction import invoke_native, private_bytes
from durable_acceptance_fixture import encoded
from durable_acceptance_resources import ExecutableObserver
from test_store_state_evidence import create, expectation, fixture

PREFLIGHT = "--broker-compact-capabilities-stdio-v2"
COPY = "--broker-compact-copy-stdio-v2"
PROTOCOL = "owned-stdio-release-byte.v2"


class ActualResources:
    def __init__(self, fail_sample=False):
        self.identities = {}
        self.events = []
        self.observer = ExecutableObserver()
        self.fail_sample = fail_sample

    def register(self, role, child, worker):
        observation = self.observer.identify(child.pid, worker)
        self.identities[role] = (child, observation, worker)
        self.events.append({"kind": "register", "role": role,
                            "at": str(time.monotonic_ns()), "observation": observation})
        return observation

    def request(self, request):
        child, before, worker = self.identities[request["role"]]
        if child.pid != request["pid"] or child.returncode is not None:
            raise ValueError("ProbeOriginalLiveHandleRequired")
        observed = self.observer.identify(child.pid, worker)
        if observed["birth_id"] != before["birth_id"]:
            raise ValueError("ProbeBirthChanged")
        self.events.append({"kind": "sample", "role": request["role"],
                            "at": str(time.monotonic_ns()), "observation": observed})
        if self.fail_sample:
            raise ValueError("SyntheticCompletionSampleFault")
        return {"status": "ok", "observation": {request["role"]: observed}}

    def begin_terminal(self, role, child):
        if self.identities[role][0] is not child or child.returncode is not None:
            raise ValueError("ProbeOriginalClosingHandleRequired")
        self.events.append({"kind": "closing", "role": role, "pid": child.pid,
                            "at": str(time.monotonic_ns())})

    def terminal(self, role, child):
        if self.identities[role][0] is not child or child.returncode is None:
            raise ValueError("ProbeOriginalTerminalRequired")
        self.events.append({"kind": "terminal", "role": role, "pid": child.pid,
                            "returncode": child.returncode, "at": str(time.monotonic_ns())})
        del self.identities[role]


class NativeStdioTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if "CIGAR_STDIO_PROBE_CONFIG" not in os.environ:
            raise unittest.SkipTest("Actual native probes require preregistered CIGAR_STDIO_PROBE_CONFIG")
        cls.plan = json.loads(Path(os.environ["CIGAR_STDIO_PROBE_CONFIG"]).read_bytes())
        cls.worker = cls.plan["worker"]
        if binding(Path(cls.worker["path"]), maximum=MAX_RUNTIME_FILE) != cls.worker:
            raise ValueError("BoundBuiltWorkerChanged")
        cls.root = Path(cls.plan["evidence_root"])
        cls.root.mkdir(mode=0o700)

    def directory(self, label):
        directory = self.root / label
        directory.mkdir(mode=0o700)
        return directory

    def record(self, directory, value):
        private_bytes(directory / "observation.json", encoded(value), 1024 * 1024)
        print("NATIVE_STDIO_WITNESS " + json.dumps({"path": str(directory / "observation.json"),
              "sha256": hashlib.sha256(encoded(value)).hexdigest(), "native_acceptance": False}, sort_keys=True))

    def invoke(self, runtime, directory, flag, frame, fail_sample=False):
        if runtime == "python":
            resources = ActualResources(fail_sample)
            receipt = None
            error = None
            try:
                receipt = invoke_native(self.worker, flag, frame, directory / "invoke",
                                        resources, until=time.monotonic() + 30)
            except BaseException as failure:
                error = {"class": type(failure).__name__, "message": str(failure)}
                receipt = getattr(failure, "compactor_witness", None)
                if not fail_sample:
                    self.record(directory, {"receipt": receipt, "events": resources.events, "error": error})
                    raise
            result = {"receipt": receipt, "events": resources.events, "error": error,
                      "native_acceptance": False, "release_qualification": False}
        else:
            config = {"worker": self.worker, "python": self.plan["python"],
                      "observer": str(Path(__file__).with_name("compact_stdio_probe_observer.py")),
                      "directory": str(directory / "invoke"), "evidence": str(directory),
                      "flag": flag, "frame": base64.b64encode(frame).decode(),
                      "timeout_ms": 30000, "fail_sample": fail_sample}
            private_bytes(directory / "node-input.json", encoded(config), 65536)
            command = [self.plan["node"], str(Path(__file__).with_name("compact_stdio_native_probe.mjs")),
                       str(directory / "node-input.json")]
            child = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                     env={"PATH": "/usr/bin:/bin", "PYTHONDONTWRITEBYTECODE": "1"})
            try:
                stdout, stderr = child.communicate(timeout=40)
            except BaseException:
                child.kill()
                stdout, stderr = child.communicate(timeout=5)
                raise
            finally:
                private_bytes(directory / "node-parent-terminal.json", encoded({"pid": child.pid,
                    "argv": command, "returncode": child.returncode}), 65536)
            private_bytes(directory / "node-stdout", stdout, 1024 * 1024)
            private_bytes(directory / "node-stderr", stderr, 1024 * 1024)
            self.assertEqual(child.returncode, 0, stderr.decode("utf8", "replace"))
            result = json.loads((directory / "node-observation.json").read_bytes())
        self.record(directory, result)
        return result

    def assert_success(self, result):
        self.assertIsNone(result["error"])
        receipt = result["receipt"]
        self.assertEqual(receipt["status"], "ok")
        self.assertIs(receipt["cleanup_complete"], True)
        events = result["events"]
        self.assertEqual([row["kind"] for row in events], ["register", "sample", "closing", "terminal"])
        before, after = events[0]["observation"], events[1]["observation"]
        self.assertEqual(before["pid"], receipt["pid"])
        self.assertEqual(before["birth_id"], after["birth_id"])
        self.assertEqual(before["executable"], self.worker)
        self.assertGreater(before["rss_bytes"], 0)
        self.assertGreater(after["rss_bytes"], 0)
        self.assertEqual(sorted(int(row["at"]) for row in events), [int(row["at"]) for row in events])

    def prepare_copy(self, directory, version):
        source = directory / "source"
        source.mkdir(mode=0o700)
        database = source / "broker.sqlite3"
        private_bytes(database, b"", 1)
        create(database, fixture(), version)
        storage = {"max_database_bytes": 8 * 1024**2, "max_checkpoint_bytes": 1024**2,
                   "max_journal_records": 3}
        request = {"schema": "cigar.storage-compact-request.v1", "required_capability": "storage.compact-copy.v1",
                   "domain": "fixture", "mode": "sqlite-checkpoint.v1" if version == 1 else "sqlite-rows.v1",
                   "source": {"directory": str(source), "create_directory": False, **storage},
                   "destination": {"directory": str(directory / "output"), "create_directory": True, **storage},
                   "timeout_seconds": 30, "max_cells": 4_000_000, "max_proof_bytes": 4 * 1024**3}
        private_bytes(directory / "request.json", encoded(request), 65536)
        return request

    def test_paired_preflight_original_live_observation_and_release(self):
        for runtime in ("python", "node"):
            with self.subTest(runtime=runtime):
                directory = self.directory("preflight-" + runtime)
                result = self.invoke(runtime, directory, PREFLIGHT, b"\n")
                self.assert_success(result)
                frame = json.loads((directory / "invoke/stdout").read_bytes())
                self.assertIs(frame["supported"], True)
                self.assertEqual(frame["capability"], "storage.compact-copy.v1")

    def test_paired_copy_both_codecs_independent_closed_proof(self):
        for runtime in ("python", "node"):
            for version in (1, 3):
                with self.subTest(runtime=runtime, version=version):
                    directory = self.directory(f"copy-{runtime}-{version}")
                    request = self.prepare_copy(directory, version)
                    before = binding(directory / "source/broker.sqlite3")
                    result = self.invoke(runtime, directory, COPY, encoded(request))
                    self.assert_success(result)
                    self.assertEqual(binding(directory / "source/broker.sqlite3"), before)
                    private_bytes(directory / "expected.json", encoded(expectation()), 4 * 1024**2)
                    private_bytes(directory / "compact-native.json", (directory / "invoke/stdout").read_bytes(), 65536)
                    paths = {"source": directory / "source/broker.sqlite3", "output": directory / "output/broker.sqlite3",
                             "manifest": directory / "output/manifest.json", "expected": directory / "expected.json",
                             "native_report": directory / "compact-native.json"}
                    proof_request = {"schema": "cigar.compact-copy-native-evidence-request.v2",
                        "input_profile": "owned-closed-native-copies.v2", "mode": request["mode"], "domain": "fixture",
                        "inputs": {name: {"path": str(path), "identity": read_bound(path, 8 * 1024**2,
                                  time.monotonic() + 30)[0]} for name, path in paths.items()},
                        "limits": {"max_database_bytes": 8 * 1024**2, "max_cells": 4_000_000,
                                   "max_proof_bytes": 4 * 1024**3, "timeout_seconds": 30}}
                    proof = verify(proof_request)
                    self.assertEqual(proof["source"]["typed_cells"], proof["output"]["typed_cells"])
                    self.assertIs(proof["acceptance_qualified"], False)
                    private_bytes(directory / "independent-proof.json", encoded(proof), 1024 * 1024)

    def test_paired_observation_fault_cleans_original_without_release(self):
        for runtime in ("python", "node"):
            with self.subTest(runtime=runtime):
                directory = self.directory("fault-" + runtime)
                result = self.invoke(runtime, directory, PREFLIGHT, b"\n", fail_sample=True)
                self.assertIsNotNone(result["error"])
                self.assertIs(result["receipt"]["cleanup_complete"], True)
                self.assertNotIn("closing", [row["kind"] for row in result["events"]])
                self.assertEqual(result["events"][-1]["kind"], "terminal")
                self.assertNotIn("gate_released_ns", result["receipt"])
                self.assertNotIn("release_ns", result["receipt"])

    def direct(self, directory, flag, operand, initial, release, *, expect_frame, hold_initial=False):
        command = [self.worker["path"], flag, operand]
        child = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        events = []
        output = bytearray()
        errors = bytearray()
        reader_errors = []
        observed_bytes = {"stdout": 0, "stderr": 0}
        started = time.monotonic()
        ready = threading.Event()
        def drain(pipe, destination, signal_frame=False):
            role = "stdout" if signal_frame else "stderr"
            try:
                while chunk := pipe.read1(4096):
                    observed_bytes[role] += len(chunk)
                    destination.extend(chunk[:max(0, 1024 * 1024 - len(destination))])
                    if observed_bytes[role] > 1024 * 1024:
                        raise ValueError("ProbeStreamBound")
                    if signal_frame and b"\n" in destination:
                        ready.set()
            except BaseException as failure:
                reader_errors.append({"role": role, "class": type(failure).__name__})
            finally:
                pipe.close()
        threads = [threading.Thread(target=drain, args=(child.stdout, output, True), daemon=True),
                   threading.Thread(target=drain, args=(child.stderr, errors), daemon=True)]
        for thread in threads:
            thread.start()
        try:
            if expect_frame:
                observation = ExecutableObserver().identify(child.pid, self.worker)
                events.append({"kind": "register", "observation": observation, "at": str(time.monotonic_ns())})
            child.stdin.write(initial)
            child.stdin.flush()
            if expect_frame:
                self.assertTrue(ready.wait(12), "complete native frame required")
                observation = ExecutableObserver().identify(child.pid, self.worker)
                events.append({"kind": "completion", "observation": observation, "at": str(time.monotonic_ns())})
                if release is not None:
                    child.stdin.write(release)
                    child.stdin.flush()
                    child.stdin.close()
            elif not hold_initial:
                child.stdin.close()
            child.wait(timeout=15)
        finally:
            if child.returncode is None:
                child.kill()
                child.wait(timeout=5)
            child.stdin.close()
            for thread in threads:
                thread.join(timeout=2)
            private_bytes(directory / "stdout", bytes(output), 1024 * 1024)
            private_bytes(directory / "stderr", bytes(errors), 1024 * 1024)
            self.record(directory, {"argv": command, "pid": child.pid, "returncode": child.returncode,
                        "events": events, "initial_sha256": hashlib.sha256(initial).hexdigest(),
                        "release": None if release is None else list(release),
                        "elapsed_seconds": time.monotonic() - started,
                        "reader_errors": reader_errors, "observed_bytes": observed_bytes,
                        "threads_complete": all(not thread.is_alive() for thread in threads),
                        "native_acceptance": False})
        self.assertTrue(all(not thread.is_alive() for thread in threads))
        self.assertEqual(reader_errors, [])
        return child.returncode, bytes(output), time.monotonic() - started

    def test_initial_legacy_mixed_empty_oversized_and_unterminated_refuse(self):
        cases = [("legacy", "--broker-compact-copy-gated", "3", b"", False),
                 ("mixed", COPY, "owned-fd-release-byte.v1", b"", False),
                 ("empty", COPY, PROTOCOL, b"", False),
                 ("nonempty-preflight", PREFLIGHT, PROTOCOL, b"{}\n", False),
                 ("oversized", COPY, PROTOCOL, b"x" * 65537 + b"\n", False),
                 ("unterminated", COPY, PROTOCOL, b"{}", False)]
        for label, flag, operand, initial, hold in cases:
            with self.subTest(label=label):
                code, _, _ = self.direct(self.directory(label), flag, operand, initial, None,
                                      expect_frame=False, hold_initial=hold)
                self.assertNotEqual(code, 0)

    def test_malformed_body_retains_native_refusal_and_exact_release(self):
        code, output, _ = self.direct(self.directory("malformed"), COPY, PROTOCOL, b"{\n", b"\x01", expect_frame=True)
        self.assertEqual(code, 0)
        frame = json.loads(output)
        self.assertIs(frame["ok"], False)
        self.assertEqual(frame["output_state"], "unverified_possible")

    def test_exact_maximum_body_is_accepted_by_framing(self):
        body = b"{" + b" " * 65535
        self.assertEqual(len(body), 65536)
        code, output, _ = self.direct(self.directory("maximum-body"), COPY, PROTOCOL,
                                      body + b"\n", b"\x01", expect_frame=True)
        self.assertEqual(code, 0)
        self.assertIs(json.loads(output)["ok"], False)

    def test_postcopy_wrong_extra_and_early_eof_release_preserve_uncertain_output(self):
        for label, release in (("wrong", b"\x02"), ("extra", b"\x01\x02"), ("early-eof", b"")):
            with self.subTest(label=label):
                directory = self.directory("postcopy-" + label)
                request = self.prepare_copy(directory, 1)
                before = binding(directory / "source/broker.sqlite3")
                code, output, _ = self.direct(directory, COPY, PROTOCOL, encoded(request), release, expect_frame=True)
                self.assertNotEqual(code, 0)
                self.assertIs(json.loads(output)["ok"], True)
                self.assertTrue((directory / "output/broker.sqlite3").is_file())
                self.assertEqual(binding(directory / "source/broker.sqlite3"), before)

    def test_open_stdin_completion_and_initial_deadlines_really_terminate(self):
        code, output, elapsed = self.direct(self.directory("completion-timeout"), PREFLIGHT, PROTOCOL,
                                   b"\n", None, expect_frame=True)
        self.assertNotEqual(code, 0)
        self.assertGreaterEqual(elapsed, 9)
        self.assertLess(elapsed, 15)
        self.assertIs(json.loads(output)["supported"], True)
        code, _, elapsed = self.direct(self.directory("initial-timeout"), COPY, PROTOCOL,
                              b"{", None, expect_frame=False, hold_initial=True)
        self.assertNotEqual(code, 0)
        self.assertGreaterEqual(elapsed, 9)
        self.assertLess(elapsed, 15)


if __name__ == "__main__":
    unittest.main()
