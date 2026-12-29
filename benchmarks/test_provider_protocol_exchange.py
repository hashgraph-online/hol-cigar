"""Actual guardian→actor→blocked protocol, real ROOT signing; diagnostic only."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import tempfile
import selectors
import subprocess
import time
from typing import Any
import unittest
from unittest.mock import patch

import durable_acceptance_controller as controller
import provider_launch_transport as transport
import provider_issuer
import provider_process as observer
import provider_protocol_exchange as protocol
import provider_signed_bridge as bridge
import test_provider_actor_gate as fixtures

ACTOR = """import json,sys,socket,hashlib,subprocess,time,os,selectors
sys.path.insert(0,sys.argv[1])
import provider_protocol_exchange as protocol
import provider_signed_bridge as bridge
import provider_launch_transport as transport
import provider_process as observer
def drain(stream,already):
 if stream.closed: return already
 body=bytearray(already);end=time.monotonic()+5
 with selectors.DefaultSelector() as selected:
  selected.register(stream,selectors.EVENT_READ)
  while True:
   left=end-time.monotonic()
   if left<=0 or not selected.select(left): raise ValueError('OriginalProtocolDrainDeadline')
   chunk=os.read(stream.fileno(),min(4096,65537-len(body)))
   if not chunk: break
   body.extend(chunk)
   if len(body)>65536: raise ValueError('OriginalProtocolStreamBound')
 return bytes(body)
def retain(path,body):
 fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
 with os.fdopen(fd,'wb') as stream: stream.write(body)
 return {'path':path,'bytes':len(body),'sha256':hashlib.sha256(body).hexdigest()}
value=json.load(sys.stdin)
if value.get('bad_ack'):
 original_canonical=bridge.canonical
 def altered_canonical(record):
  body=original_canonical(record)
  if record.get('schema')=='cigar.root-peer-ack.v1':
   if value['bad_ack']=='extra': return body+body
   changed=dict(record);changed['response_sha256']='0'*64
   return original_canonical(changed)
  return body
 bridge.canonical=altered_canonical
for index,command in enumerate(value['commands']):
 child=subprocess.Popen(command,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
 proof=None;input_sent_ns=None;stdout=b'';stderr=b'';identity=None
 try:
  end=time.monotonic()+5
  identity=bridge.identity_fields(observer.observe(child.pid,original_deadline=end))
  if value.get('foreign_pid'):
   frame=bridge.canonical({'schema':'cigar.root-peer-frame.v1','nonce':value['nonces'][index],'payload':protocol.canonical_text({'schema':'cigar.original-protocol-launch.v1','case':value['case'],'child_pid':value['foreign_pid'],'ordinal':0})})
   with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as connection:
    connection.settimeout(5);connection.connect(value['socket'])
    if transport.peer_identity(connection)[0]!=value['root_identity']['pid']: raise ValueError('OriginalRootPeerRequired')
    connection.sendall(frame);connection.shutdown(socket.SHUT_WR)
    reply=connection.recv(65536)
    if not reply: raise ValueError('RootRefusedOriginalProtocol')
   raise ValueError('UnexpectedForeignProtocolReply')
  proof=protocol.request_protocol(__import__('pathlib').Path(value['socket']),tuple(value['socket_pin']),value['root_identity'],value['nonces'][index],value['case'],child,0,end=end)
  input_sent_ns=protocol.begin_protocol_input(child,proof,b'work')
  stdout,stderr=child.communicate(b'ork',timeout=5)
  if child.returncode!=0: raise ValueError('OriginalProtocolFailed')
  print(json.dumps({'pid':child.pid,'proof':proof,'returncode':child.returncode}),flush=True)
 finally:
  if child.returncode is None: child.kill(); child.wait(timeout=5)
  stdout=drain(child.stdout,stdout);stderr=drain(child.stderr,stderr)
  stdout_pin=retain(value['records']+'/'+str(index)+'.protocol.stdout',stdout)
  stderr_pin=retain(value['records']+'/'+str(index)+'.protocol.stderr',stderr)
  for stream in (child.stdin,child.stdout,child.stderr): stream.close()
  receipt={'pid':child.pid,'argv':command,'observed_identity':identity,'returncode':child.returncode,'proof':proof,'input_sent_ns':input_sent_ns,'stdout':stdout_pin,'stderr':stderr_pin,'streams_closed':all(stream.closed for stream in (child.stdin,child.stdout,child.stderr))}
  fd=os.open(value['records']+'/'+str(index)+'.protocol-terminal.json',os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
  with os.fdopen(fd,'w') as record: json.dump(receipt,record,sort_keys=True)
"""
ACTOR_ARGV = "exec(" + repr(ACTOR) + ")"
CHILD = "import sys,pathlib;sys.stdin.buffer.read();pathlib.Path(sys.argv[1]).write_text('work')"


class ProtocolExchangeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.fixture = fixtures.ActorGateTests("test_actual_gated_work_and_independent_signature_replay")
        self.fixture._testMethodName = self._testMethodName
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        self.base = self.fixture.fixture
        self.socket_directory = tempfile.TemporaryDirectory(prefix="cigar-role-", dir="/private/tmp" if os.sys.platform == "darwin" else "/tmp")
        self.addCleanup(self.socket_directory.cleanup)
        directory = Path(self.socket_directory.name).resolve()
        directory.chmod(0o700)
        self.server = transport.RootPeerTransport(directory / "p.sock")
        self.addCleanup(self.server.close)
        self.marker = self.base.root / "protocol-marker"
        self.command = [self.base.child["executable"]["path"], "-I", "-B", "-c", CHILD, str(self.marker)]
        self.errors: list[BaseException] = []
        self.reservations: list[protocol.RootGuardianReservation] = []

    def run_original(self, *, wrong_argv: bool = False, replay: bool = False,
                     delayed: bool = False, wrong_parent: bool = False, wrong_root: bool = False,
                     bad_ack: str | None = None) -> dict[str, Any]:
        ledger = self.fixture.ledger
        commands = [self.command, self.command] if replay else [self.command]
        nonces = ["a" * 64, "b" * 64][:len(commands)]
        payload = {"socket": str(self.server.path), "socket_pin": list(self.server.pin),
                   "root_identity": bridge.identity_fields(observer.observe(os.getpid())),
                   "commands": commands, "nonces": nonces, "records": str(self.base.root), "case": self.fixture.case}
        if bad_ack is not None:
            payload["bad_ack"] = bad_ack
        registered_command = list(self.command)
        if wrong_argv:
            registered_command[-1] += "-different"
        payload["protocols"] = [{"ordinal": 0, "command": registered_command,
            "executable": self.base.child["executable"], "nonce": nonce} for nonce in nonces]
        if wrong_parent:
            payload["foreign_pid"] = self.base.child["pid"]
        if wrong_root:
            payload["root_identity"] = self.base.child
        argv = [self.base.child["executable"]["path"], "-I", "-B", "-c", ACTOR_ARGV,
                str(Path(protocol.__file__).resolve().parent)]
        # ROOT fixture registers exact actor command/payload before signing.
        registration = {"schema": "cigar.signed-protocol-diagnostic.v1", "command": argv,
                        "payload": payload, "case": self.fixture.case, "inventories": [self.base.inventory_pin]}
        self.fixture.registration.write_bytes(bridge.canonical(registration))
        self.fixture.registration.chmod(0o600)
        pin = self.base.bind(self.fixture.registration)
        ledger.registration = pin
        # Rebind explicit synthetic prerequisites to the changed registration.
        for category, old_pin in list(ledger.prerequisites.items()):
            value = bridge.decode(Path(old_pin["path"]).read_bytes())
            value["registration"] = pin
            Path(old_pin["path"]).write_bytes(bridge.canonical(value))
            ledger.prerequisites[category] = self.base.bind(Path(old_pin["path"]))

        route = protocol.RootProtocolRoute(ledger, self.server)
        original_handler = protocol.RootProtocolHandler.__call__
        def delay(handler: protocol.RootProtocolHandler, frame: dict[str, Any], at: float) -> str:
            time.sleep(max(0, at - time.monotonic()) + 0.05)
            return original_handler(handler, frame, at)
        output = self.base.root / "nested-protocol-output"
        if delayed:
            with patch.object(protocol.RootProtocolHandler, "__call__", delay):
                controller.run_execution(self.fixture.registration, output, actor_gate=ledger, protocol_gate=route)
        else:
            controller.run_execution(self.fixture.registration, output, actor_gate=ledger, protocol_gate=route)
        route.finish()
        self.errors = route.errors
        if route.reservation is not None:
            self.reservations.append(route.reservation)
        for index, error in enumerate(self.errors):
            if isinstance(error, bridge.OwnedFailure):
                self.fixture.retain_failure(f"protocol-crypto-{index}", error)
            self.base.keep(f"protocol-server-failure-{index}", {"class": type(error).__name__, "error": str(error)[:256]})
        result = json.loads((output / "actor-ownership.json").read_bytes())
        self.base.keep("protocol-ownership-result", {"ownership": self.base.bind(output / "actor-ownership.json")})
        self.base.keep("protocol-ledger", {"ledger": ledger.snapshot(self.base.root / "nested-protocol-ledger.json")})
        return result

    def test_original_nested_protocol_signed_before_input(self) -> None:
        result = self.run_original()
        if not result["complete"]:
            # Report bounded diagnostic codes only. Never log the command,
            # process identity, registration, signature or work payload.
            errors = [str(result["primary_error"]), *map(str, self.errors)]
            stderr = self.base.root / "nested-protocol-output" / "stderr.log"
            if stderr.is_file():
                with stderr.open("rb") as stream:
                    errors.extend(stream.read(8192).decode("utf-8", "replace").splitlines()[-1:])
            codes = [s for s in errors if re.fullmatch(r"[A-Za-z]+(?:: ?[A-Za-z]+)?", s[:128]) and len(s) <= 128]
            self.fail(f"Protocol did not complete. Release count {len(self.fixture.ledger.records)}, codes {codes}")
        self.assertEqual(self.marker.read_text(), "work")
        self.assertFalse(self.errors)
        record = self.fixture.ledger.records[-1]
        self.assertEqual(record["role"], "protocol")
        self.assertTrue(record["released"])
        self.assertEqual(record["request"]["parent"], self.reservations[0].actor)
        self.assertFalse(record["acceptance_enabled"])
        terminal = json.loads((self.base.root / "0.protocol-terminal.json").read_bytes())
        self.assertEqual(terminal["pid"], record["request"]["child"]["pid"])
        self.assertEqual(terminal["observed_identity"], record["request"]["child"])
        self.assertEqual(terminal["proof"]["proof"], self.fixture.ledger.record_pins[-1])
        self.assertEqual(terminal["returncode"], 0)
        self.assertTrue(terminal["streams_closed"])
        self.assertGreaterEqual(terminal["input_sent_ns"], bridge.ns(terminal["proof"]["verified_ns"]))
        self.assertLessEqual(terminal["input_sent_ns"], bridge.ns(terminal["proof"]["original_deadline_ns"]))

    def test_wrong_registered_argv_withholds_input(self) -> None:
        result = self.run_original(wrong_argv=True)
        self.assertFalse(result["complete"])
        self.assertFalse(self.marker.exists())
        self.assertTrue(any("RootRegisteredOriginalProtocolRequired" in str(error) for error in self.errors))
        self.assertEqual(len(self.fixture.ledger.records), 1)

    def test_cross_window_protocol_replay_withholds_second_input(self) -> None:
        result = self.run_original(replay=True)
        self.assertFalse(result["complete"])
        self.assertTrue(any("AuthoritativeCrossWindowRoleReplay" in str(error) for error in self.errors))
        self.assertEqual(sum(record["role"] == "protocol" for record in self.fixture.ledger.records), 1)

    def test_actual_foreign_parent_withholds_input(self) -> None:
        result = self.run_original(wrong_parent=True)
        self.assertFalse(result["complete"])
        self.assertFalse(self.marker.exists())
        self.assertTrue(any("OriginalParentMismatch" in str(error) for error in self.errors))
        self.assertEqual(len(self.fixture.ledger.records), 1)

    def test_expired_original_exchange_withholds_input(self) -> None:
        result = self.run_original(delayed=True)
        self.assertFalse(result["complete"])
        self.assertFalse(self.marker.exists())
        self.assertTrue(self.errors)
        self.assertEqual(len(self.fixture.ledger.records), 1)

    def test_wrong_original_root_peer_withholds_input(self) -> None:
        result = self.run_original(wrong_root=True)
        self.assertFalse(result["complete"])
        self.assertFalse(self.marker.exists())
        self.assertEqual(len(self.fixture.ledger.records), 1)

    def test_actual_protocol_bad_signature_withholds_input(self) -> None:
        original = provider_issuer.OriginalIssuer.issue
        def corrupt(issuer: provider_issuer.OriginalIssuer, request: dict[str, Any], *, deadline: float | None = None) -> dict[str, Any]:
            value = original(issuer, request, deadline=deadline)
            if request["role"] == "protocol":
                value["signature"] = "A" * 86 + "=="
            return value
        with patch.object(provider_issuer.OriginalIssuer, "issue", corrupt):
            result = self.run_original()
        self.assertFalse(result["complete"])
        self.assertFalse(self.marker.exists())
        failures = [error for error in self.errors if isinstance(error, bridge.OwnedFailure)]
        self.assertEqual(len(failures), 1)
        self.assertIn(b"InvalidOriginalSignature", failures[0].stderr)
        self.assertTrue(failures[0].receipt["input_started"])

    def test_actual_same_uid_fake_root_listener_withholds_input(self) -> None:
        path = self.server.path.parent / "fake.sock"
        program = "import socket,sys,os;s=socket.socket(socket.AF_UNIX);s.bind(sys.argv[1]);os.chmod(sys.argv[1],384);s.listen(1);print('ready',flush=True);c,_=s.accept();c.sendall(b'{}\\n');c.close();s.close()"
        fake = subprocess.Popen([self.base.child["executable"]["path"], "-I", "-B", "-c", program, str(path)],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL)
        originals: list[subprocess.Popen[bytes]] = [fake]
        observed: dict[int, dict[str, Any]] = {}
        consumed: dict[int, bytes] = {}
        try:
            assert fake.stdout is not None
            with selectors.DefaultSelector() as selected:
                selected.register(fake.stdout, selectors.EVENT_READ)
                self.assertTrue(selected.select(5), "OriginalFakeRootReadyDeadline")
                ready = fake.stdout.readline()
                consumed[fake.pid] = ready
                self.assertEqual(ready, b"ready\n")
            observed[fake.pid] = bridge.identity_fields(observer.observe(fake.pid))
            child = subprocess.Popen(self.command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            originals.append(child)
            observed[child.pid] = bridge.identity_fields(observer.observe(child.pid))
            root_identity = bridge.identity_fields(observer.observe(os.getpid()))
            with self.assertRaisesRegex(ValueError, "OriginalRootPeerRequired"):
                protocol.request_protocol(path, transport.socket_path_pin(path), root_identity,
                    "c" * 64, self.fixture.case, child, 0, end=time.monotonic() + 5)
            self.assertFalse(self.marker.exists())
        finally:
            for original in originals:
                if original.poll() is None:
                    original.kill()
                original.wait(timeout=5)
                streams = {}
                for name in ("stdout", "stderr"):
                    stream = getattr(original, name)
                    assert stream is not None
                    body = bytearray(consumed.get(original.pid, b"") if name == "stdout" else b"")
                    end = time.monotonic() + 5
                    with selectors.DefaultSelector() as selected:
                        selected.register(stream, selectors.EVENT_READ)
                        while True:
                            self.assertGreater(end - time.monotonic(), 0)
                            self.assertTrue(selected.select(end - time.monotonic()))
                            chunk = os.read(stream.fileno(), min(4096, 65537 - len(body)))
                            if not chunk:
                                break
                            body.extend(chunk)
                            self.assertLessEqual(len(body), 65536)
                    output = self.base.root / f"fake-root-{original.pid}.{name}"
                    fd = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                    with os.fdopen(fd, "wb") as retained:
                        retained.write(body)
                    streams[name] = self.base.bind(output)
                for stream in (original.stdin, original.stdout, original.stderr):
                    if stream is not None:
                        stream.close()
                self.base.keep(f"fake-root-{original.pid}-terminal", {"pid": original.pid,
                    "argv": original.args, "returncode": original.returncode,
                    "observed_identity": observed.get(original.pid), "streams": streams,
                    "component_only": True})


    def test_actual_malformed_ack_withholds_input(self) -> None:
        result = self.run_original(bad_ack="binding")
        self.assertFalse(result["complete"])
        self.assertFalse(self.marker.exists())
        self.assertTrue(any("OriginalTransportAckBindingRequired" in str(error) for error in self.errors))
        terminal = json.loads((self.base.root / "0.protocol-terminal.json").read_bytes())
        self.assertIsNone(terminal["input_sent_ns"])
        self.assertTrue(terminal["streams_closed"])

    def test_actual_extra_ack_withholds_input(self) -> None:
        result = self.run_original(bad_ack="extra")
        self.assertFalse(result["complete"])
        self.assertFalse(self.marker.exists())
        self.assertTrue(any("OriginalTransportAckTrailingBytes" in str(error) for error in self.errors))
        terminal = json.loads((self.base.root / "0.protocol-terminal.json").read_bytes())
        self.assertIsNone(terminal["input_sent_ns"])
        self.assertTrue(terminal["streams_closed"])


if __name__ == "__main__":
    unittest.main()
