"""Admission contracts plus finite real OpenAI counter checks, not CIGAR parity."""
from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from retrieval_token_counter import (
    MAX_REQUEST, TARGET, VOCABULARY_SHA256, admit_implementation, admit_request, count, decode, descriptor,
    read_bound, read_manifest,
)


def encoded(value):
    return (json.dumps(value, ensure_ascii=False, separators=(",", ":")) + "\n").encode()


def vocabulary():
    return {"path": os.environ["CIGAR_TOKEN_COUNTER_VOCABULARY"], "bytes": 3613922,
            "sha256": VOCABULARY_SHA256}


def request(text):
    return {"schema": "cigar.retrieval-token-request.v1", "mode": "ordinary", "text": text,
            "vocabulary": vocabulary()}


class OrdinaryCounterTests(unittest.TestCase):
    def test_closed_request_and_plain_text_before_extension_import(self):
        cases = []
        for field, value in [("schema", "other"), ("mode", "special"), ("text", True), ("text", 1)]:
            item = request("a")
            item[field] = value
            cases.append(item)
        item = request("a")
        item["labels"] = []
        cases.append(item)
        with patch("retrieval_token_counter.importlib.import_module") as imported:
            for item in cases:
                with self.subTest(item=item), self.assertRaises(ValueError):
                    count(encoded(item), b"{}")
            imported.assert_not_called()

    def test_duplicate_nonfinite_utf8_and_surrogates_refused(self):
        for body in [b'{"text":"a","text":"b"}', b'{"text":NaN}', b'\xff', b" " * (MAX_REQUEST + 1)]:
            with self.subTest(body=body[:20]), self.assertRaises((ValueError, UnicodeDecodeError)):
                decode(body)
        value = request("a")
        value["text"] = "\ud800"
        with self.assertRaisesRegex(ValueError, "CounterSurrogateRefused"):
            admit_request(json.dumps(value).encode())

    def test_vocabulary_binding_closed_plain_and_pinned(self):
        for field, value in [("bytes", True), ("bytes", 3613922.0), ("sha256", "0" * 64)]:
            item = request("a")
            item["vocabulary"][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                admit_request(encoded(item))
        item = request("a")
        item["vocabulary"]["extra"] = False
        with self.assertRaises(ValueError):
            admit_request(encoded(item))

    def test_implementation_closed_membership_and_version(self):
        original = json.loads(Path(os.environ["CIGAR_TOKEN_COUNTER_IMPLEMENTATION"]).read_text())
        for change in [lambda x: x.update(version="0.11.0"), lambda x: x.update(files=[]),
                       lambda x: x.update(extra=True), lambda x: x["files"][0].update(sha256="0" * 64)]:
            value = copy.deepcopy(original)
            change(value)
            with self.subTest(change=change), self.assertRaises(ValueError):
                admit_implementation(encoded(value))

    def test_private_fixture_nonregular_and_symlink_refusal(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            path = root / "body"
            path.write_bytes(b"a")
            alias = root / "alias"
            alias.symlink_to(path)
            record = {"path": str(alias), "bytes": 1, "sha256": hashlib.sha256(b"a").hexdigest()}
            with self.assertRaises(ValueError):
                descriptor(record)

    def test_access_time_change_allowed_but_identity_drift_refused(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary).resolve() / "body"
            path.write_bytes(b"a")
            before = path.lstat()
            record = {"path": str(path), "bytes": 1, "sha256": hashlib.sha256(b"a").hexdigest()}
            fields = {name: getattr(before, name) for name in
                      ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns", "st_mode")}
            after = SimpleNamespace(**fields, st_atime_ns=before.st_atime_ns + 1000000)
            with patch("retrieval_token_counter.Path.lstat", side_effect=[before, after]):
                self.assertEqual(read_bound(record), b"a")
            after.st_ino += 1
            with patch("retrieval_token_counter.Path.lstat", side_effect=[before, after]), self.assertRaises(ValueError):
                read_bound(record)

    def test_manifest_bound_and_nonregular_refused_before_open(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary).resolve() / "manifest.json"
            path.write_bytes(b" " * 65537)
            with patch("retrieval_token_counter.os.open") as opened, self.assertRaises(ValueError):
                read_manifest(path)
            opened.assert_not_called()
            with patch("retrieval_token_counter.os.open") as opened, self.assertRaises(ValueError):
                read_manifest(path.parent)
            opened.assert_not_called()

    def test_actual_cli_matches_independent_frozen_vectors(self):
        """Real OpenAI extension, externally retained vectors; no CIGAR worker."""
        vectors = json.loads(Path(os.environ["CIGAR_TOKEN_COUNTER_VECTORS"]).read_text())
        self.assertEqual(set(vectors), {"schema", "implementation", "vectors", "native_cigar_parity_qualified"})
        self.assertEqual(vectors["schema"], "cigar.ordinary-token-conformance.v1")
        self.assertEqual(vectors["implementation"], "openai/tiktoken-0.12.0")
        self.assertIs(vectors["native_cigar_parity_qualified"], False)
        self.assertGreaterEqual(len(vectors["vectors"]), 8)
        self.assertLessEqual(len(vectors["vectors"]), 16)
        script = Path(__file__).resolve().with_name("retrieval_token_counter.py")
        observations = Path(os.environ["CIGAR_TOKEN_COUNTER_OBSERVATIONS"])
        observations.mkdir(mode=0o700)
        for index, vector in enumerate(vectors["vectors"]):
            self.assertEqual(set(vector), {"name", "text", "tokens"})
            self.assertIs(type(vector["tokens"]), int)
            command = [os.environ["CIGAR_TOKEN_COUNTER_PYTHON"], "-I", "-B", str(script),
                       "--implementation", os.environ["CIGAR_TOKEN_COUNTER_IMPLEMENTATION"]]
            directory = observations / f"case-{index:02d}"
            directory.mkdir(mode=0o700)
            payload = encoded(request(vector["text"]))
            (directory / "request.json").write_bytes(payload)
            (directory / "command.json").write_bytes(encoded(command))
            child = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                     env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1"})
            streams = {}
            errors = []

            def drain(name, stream):
                try:
                    body = stream.read(65537)
                    streams[name] = body
                    if len(body) > 65536:
                        errors.append("CounterStreamOverflow")
                        child.kill()
                except Exception as error:
                    errors.append(type(error).__name__)
                finally:
                    stream.close()

            readers = [threading.Thread(target=drain, args=(name, stream))
                       for name, stream in [("stdout", child.stdout), ("stderr", child.stderr)]]
            for reader in readers:
                reader.start()
            timed_out = False
            try:
                child.stdin.write(payload)
                child.stdin.close()
                child.wait(timeout=10)
            except subprocess.TimeoutExpired:
                timed_out = True
                child.kill()
                child.wait(timeout=5)
            except BaseException as error:
                errors.append(type(error).__name__)
                child.kill()
                child.wait(timeout=5)
            finally:
                if not child.stdin.closed:
                    child.stdin.close()
                for reader in readers:
                    reader.join(timeout=5)
                stdout = streams.get("stdout", b"")
                stderr = streams.get("stderr", b"")
                (directory / "stdout.json").write_bytes(stdout)
                (directory / "stderr.json").write_bytes(stderr)
                witness = {"name": vector["name"], "pid": child.pid, "returncode": child.returncode,
                           "timed_out": timed_out, "reader_errors": errors,
                           "readers_complete": all(not reader.is_alive() for reader in readers),
                           "stdout_sha256": hashlib.sha256(stdout).hexdigest(), "stdout_bytes": len(stdout),
                           "stderr_sha256": hashlib.sha256(stderr).hexdigest(), "stderr_bytes": len(stderr),
                           "expected_tokens": vector["tokens"], "native_cigar_parity_qualified": False}
                (directory / "terminal.json").write_bytes(encoded(witness))
                print("COUNTER_CONFORMANCE " + json.dumps(witness, sort_keys=True), flush=True)
            self.assertFalse(timed_out)
            self.assertFalse(errors)
            self.assertTrue(witness["readers_complete"])
            self.assertLessEqual(len(stdout), 65536)
            self.assertLessEqual(len(stderr), 65536)
            self.assertEqual(child.returncode, 0, stderr.decode(errors="replace"))
            self.assertEqual(json.loads(stdout), {"schema": "cigar.retrieval-token-response.v1",
                                                 "tokens": vector["tokens"], "tokenizer": TARGET})


if __name__ == "__main__":
    unittest.main()
