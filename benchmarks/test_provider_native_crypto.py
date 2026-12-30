"""Owned native crypto interoperability; synthetic signatures grant no workload authority."""
from __future__ import annotations

import copy
import importlib
import json
import os
from pathlib import Path
import select
import signal
import time
from typing import Any
import unittest

import provider_issuer
import provider_lineage as lineage
import provider_native_crypto as native
import provider_signed_bridge as bridge

fixtures = importlib.import_module("test_provider_signed_bridge")


class NativeCryptoOwnedTests(unittest.TestCase):
    def setUp(self) -> None:
        backend_path = os.environ.get("CIGAR_NATIVE_CRYPTO_BACKEND")
        if backend_path is None:
            raise ValueError("ExplicitNativeCryptoBackendRequired")
        pin = bridge.binding(Path(backend_path), time.monotonic() + 5)
        self.backend = native.checked_backend(native.read_public_json(pin, time.monotonic() + 5), time.monotonic() + 5)
        self.fixture = fixtures.SignedBridgeTests("test_actual_signed_positive_and_nonce_replay")
        self.fixture._testMethodName = self._testMethodName
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        fixture = self.fixture
        python = fixture.child["executable"]["path"]
        program = ("import {spawn} from 'node:child_process';"
            "const child=spawn(process.argv[1],['-I','-B','-c',"
            "\"import sys;print('owned',flush=True);sys.stdin.buffer.read(1)\"],"
            "{stdio:['pipe','pipe','pipe'],env:{PATH:'/usr/bin:/bin',LANG:'C'}});"
            "let error='';child.stderr.on('data',x=>error+=x);"
            "const done=new Promise(r=>child.once('close',(code,signal)=>r({code,signal})));"
            "child.stdout.once('data',x=>{if(x.toString()!=='owned\\n')throw Error('OwnedReady');"
            "console.log(JSON.stringify({child_pid:child.pid,parent_pid:process.pid}));});"
            "for await(const x of process.stdin){}child.stdin.end('x');const terminal=await done;"
            "console.log(JSON.stringify({child_pid:child.pid,parent_pid:process.pid,...terminal,error}));")
        self.parent = fixture.spawn([fixture.node, "--input-type=module", "--eval", program, "--", python])
        self.ready = json.loads(fixture.frame(self.parent))
        self.assertEqual(set(self.ready), {"child_pid", "parent_pid"})
        self.assertEqual(self.ready["parent_pid"], self.parent.pid)
        self.addCleanup(self.close_parent)
        observed = lineage.observe_lineage(self.ready["child_pid"], self.parent.pid, original_deadline=time.monotonic() + 5)
        fixture.request.update(role="protocol", child=bridge.identity_fields(observed["child"]),
                               parent=bridge.identity_fields(observed["parent"]))
        self.end = time.monotonic() + 5
        self.issuer = native.NativeIssuer(node=fixture.policy["node"],
            program=fixture.bind(Path(provider_issuer.__file__).resolve().with_name("provider_issuer.mjs")),
            backend=self.backend, deadline=self.end, shared_cleanup_budget=True)
        self.addCleanup(self.close_issuer)
        fixture.policy.update(schema=native.POLICY_SCHEMA, backend=self.backend,
            provider=self.issuer.program, provider_identity=self.issuer.original,
            allowed=[bridge.request_binding(fixture.request)])
        pins = {row["path"]: row for row in fixture.policy["sources"] if row["path"] != str(fixture.signer)}
        for row in [self.issuer.program, self.backend["runtime"], self.backend["build"], *self.backend["sources"]]:
            pins[row["path"]] = row
        fixture.policy["sources"] = [pins[path] for path in sorted(pins)]
        fixture.publish_policy()
        fixture.bootstrap.update(policy_sha256=fixture.policy_sha, provider_identity=self.issuer.original,
            key_sha256=self.issuer.ready["key_sha256"], public_spki=self.issuer.ready["public_spki"])
        self.issuer.enroll(policy_sha256=fixture.policy_sha, requests=[fixture.request],
                          expiry_ns=str(fixture.expiry), deadline=self.end)

    def close_parent(self) -> None:
        end = time.monotonic() + 5
        primary: str | None = None
        terminal: dict[str, Any] | None = None
        try:
            assert self.parent.stdin is not None and self.parent.stdout is not None
            self.parent.stdin.close()
            self.assertTrue(select.select([self.parent.stdout], [], [], max(0, end-time.monotonic()))[0])
            terminal = json.loads(self.parent.stdout.readline(bridge.LIMIT + 1))
            self.parent.wait(timeout=max(.001, end-time.monotonic()))
            self.assertEqual(terminal, {**self.ready, "code": 0, "signal": None, "error": ""})
            self.assertEqual(self.parent.returncode, 0)
        except BaseException as error:
            primary = type(error).__name__
            try:
                if self.parent.returncode is None:
                    os.killpg(self.parent.pid, signal.SIGKILL)
                    self.parent.wait(timeout=max(.001, end-time.monotonic()))
            except BaseException as cleanup:
                self.fixture.keep("native-node-parent-cleanup-error", {"class": type(cleanup).__name__,
                    "original_end_ns": str(int(end*1e9)), "primary": primary})
            raise
        finally:
            self.fixture.keep("native-node-parent-terminal", {"ready": self.ready, "terminal": terminal,
                "parent_returncode": self.parent.returncode, "original_end_ns": str(int(end*1e9)),
                "finished_ns": str(time.monotonic_ns()), "primary": primary})

    def close_issuer(self) -> None:
        try:
            if not self.issuer.closed and not self.issuer.failed:
                self.issuer.close(deadline=time.monotonic() + 5)
        finally:
            self.issuer.dispose()
            self.fixture.keep("native-issuer-terminal", self.issuer.receipt)
        self.assertTrue(self.issuer.receipt["cleanup_complete"])

    def verifier(self) -> native.NativePinnedVerifier:
        f = self.fixture
        return native.NativePinnedVerifier(f.policy_path, policy_sha256=f.policy_sha,
            key_sha256=f.bootstrap["key_sha256"], bootstrap=f.bootstrap, deadline=self.end)

    def test_actual_signed_native_verifier_and_independent_node_interop(self) -> None:
        f = self.fixture
        envelope = self.issuer.issue(f.request, deadline=self.end)
        verified = self.verifier().verify(envelope, f.request, deadline=self.end)
        self.assertEqual(verified["receipt"]["returncode"], 0)
        self.assertTrue(verified["receipt"]["cleanup_complete"])
        self.assertEqual(verified["receipt"]["backend"], native.BACKEND_SCHEMA)
        self.assertEqual(verified["lineage"]["parent"]["executable"], f.policy["node"])
        f.keep("native-signed-public-proof", {"envelope": envelope, "request": f.request,
            "verified": verified, "scope": "synthetic-crypto-not-workload"})
        now = time.monotonic_ns()
        packet = bridge.canonical({"envelope": envelope,
            "request": f.request, "public_spki": f.bootstrap["public_spki"], "policy_sha256": f.policy_sha,
            "key_sha256": f.bootstrap["key_sha256"], "now_ns": str(now), "expected_node": f.policy["node"],
            "expected_verifier": f.policy["verifier"]})
        end = time.monotonic() + 5
        try:
            output, receipt = bridge.run_capsule(f.policy["node"], f.policy["verifier"],
                bridge.load_capsule(f.policy["verifier"], end), packet, timeout=min(5,end-time.monotonic()))
        except bridge.OwnedFailure as error:
            raw = f.root / "independent-node-refusal.stderr"
            with raw.open("xb") as stream:
                stream.write(error.stderr)
            f.keep("independent-node-refusal", {"receipt": error.receipt, "stderr": f.bind(raw)})
            raise
        self.assertEqual(receipt["returncode"], 0)
        self.assertIs(bridge.decode(output)["acceptance_enabled"], False)
        f.keep("native-node-interoperability", {"envelope": envelope, "request": f.request,
            "verified": verified, "node_receipt": receipt, "scope": "synthetic-crypto-not-workload"})

    def test_forged_signature_is_refused_and_nonce_remains_consumed(self) -> None:
        envelope = self.issuer.issue(self.fixture.request, deadline=self.end)
        forged = copy.deepcopy(envelope)
        forged["signature"] = "A" * 86 + "=="
        verifier = self.verifier()
        with self.assertRaises(bridge.OwnedFailure) as caught:
            verifier.verify(forged, self.fixture.request, deadline=self.end)
        self.assertEqual(caught.exception.receipt["returncode"], 1)
        self.assertTrue(caught.exception.receipt["cleanup_complete"])
        self.assertIn(b"InvalidOriginalSignature", caught.exception.stderr)
        with self.assertRaisesRegex(ValueError, "OriginalNonceReplayOrCount"):
            verifier.verify(envelope, self.fixture.request, deadline=self.end)
        self.fixture.keep("native-forged-signature-refusal", caught.exception.receipt)

    def test_replayed_issuer_nonce_fails_sticky_and_reaps_owner(self) -> None:
        self.issuer.issue(self.fixture.request, deadline=self.end)
        with self.assertRaises(ValueError):
            self.issuer.issue(self.fixture.request, deadline=self.end)
        self.assertTrue(self.issuer.failed)
        self.assertTrue(self.issuer.receipt["cleanup_complete"])
        self.assertIsNotNone(self.issuer.child.returncode)

    def test_unrecognized_backend_has_no_implicit_node_fallback(self) -> None:
        value = copy.deepcopy(self.backend)
        value["schema"] = "cigar.root-native-ed25519-backend.v99"
        with self.assertRaisesRegex(ValueError, "OriginalNativeBackendVersion"):
            native.checked_backend(value, self.end)
        self.assertIs(type(self.issuer), native.NativeIssuer)
        self.assertNotEqual(self.issuer.node, self.fixture.policy["node"])
