"""Actual pinned candidate compactor with ROOT signed admission; controlled monitor sink."""
from __future__ import annotations

import json
import sys
from pathlib import Path
import tempfile
import time
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

import durable_update_ownership as ownership
import provider_actor_gate as gates
import provider_actor_replay as replay
import provider_issuer
import provider_protocol_exchange as protocol
import provider_signed_bridge as bridge
import provider_study_compactor as compactor
from first_init_frame_qualification import FirstInitFrameQualification

ACTOR = "import json,os,sys,time,subprocess\nfrom pathlib import Path\nsys.path.insert(0,sys.argv[1])\nimport provider_study_compactor as route\nimport provider_signed_bridge as bridge\nimport provider_actor_replay as replay\nimport provider_process as observer\nfrom durable_acceptance_compaction import invoke_native\nfrom durable_acceptance_fixture import encoded\nvalue=json.load(sys.stdin)\nconfig=replay.read(value['fixture'],bridge.caller_deadline(None));selected=config['candidate']\nfor pin in selected['sdk_files']:\n if bridge.binding(Path(pin['path']),bridge.caller_deadline(None))!=pin:raise ValueError('OriginalCandidateSdkSourceChanged')\nbootstrap=json.loads(Path(value['bootstrap_path']).read_bytes())\nsys.path.insert(0,selected['sdk_root']);import cigar_sdk\nif not Path(cigar_sdk.__file__).resolve().is_relative_to(Path(selected['sdk_root'])):raise ValueError('CandidateSdkSourceOriginRequired')\noriginal=subprocess.Popen;children=[]\nclass RecordedPopen(original):\n def __init__(self,*args,**kwargs):\n  super().__init__(*args,**kwargs);children.append(self)\nsubprocess.Popen=RecordedPopen\nrecords=Path(value['records']);source=Path(value['source']);destination=Path(value['destination'])\nclass ControlledResources:\n def __init__(self):self.identities={};self.calls=[]\n def register(self,role,child,worker,*,deadline=None):\n  actual=bridge.identity_fields(observer.observe(child.pid,original_deadline=bridge.caller_deadline(deadline)))\n  if actual['executable']!=worker:raise ValueError('OriginalCompactorResourceWorkerRequired')\n  self.identities[role]=actual;self.calls.append({'operation':'register','role':role,'pid':child.pid});return actual\n def request(self,value,*,deadline=None):\n  actual=bridge.identity_fields(observer.observe(value['pid'],original_deadline=bridge.caller_deadline(deadline)))\n  if actual!=self.identities[value['role']]:raise ValueError('OriginalCompactorSampleBirthRequired')\n  self.calls.append({'operation':'sample','role':value['role'],'pid':value['pid']});return {'identity':actual}\n def begin_terminal(self,role,child,*,deadline=None):\n  if self.identities[role]['pid']!=child.pid:raise ValueError('OriginalCompactorClosingHandleRequired')\n  self.calls.append({'operation':'closing','role':role,'pid':child.pid})\n def terminal(self,role,child,*,deadline=None):\n  if self.identities[role]['pid']!=child.pid or child.returncode is None:raise ValueError('OriginalCompactorOwnedTerminalRequired')\n  self.calls.append({'operation':'terminal','role':role,'pid':child.pid,'returncode':child.returncode});del self.identities[role]\nresources=ControlledResources();attempts=[];primary=None;translated=None\ntry:\n owner=cigar_sdk.LocalContextBroker('durable-acceptance-compactor-gate',worker_path=selected['worker']['path'],timeout=120,storage_mode='sqlite-rows.v1',storage={'directory':str(source),'create_directory':True,'max_checkpoint_bytes':1048576,'max_database_bytes':3145728})\n owner.close()\n if not (source/'broker.sqlite3').is_file():raise ValueError('ClosedOriginalSourceDatabaseRequired')\n storage={'max_database_bytes':3145728,'max_checkpoint_bytes':1048576,'max_journal_records':3}\n request={'schema':'cigar.storage-compact-request.v1','required_capability':'storage.compact-copy.v1','domain':'durable-acceptance-compactor-gate','mode':'sqlite-rows.v1','source':{'directory':str(source),'create_directory':False,**storage},'destination':{'directory':str(destination),'create_directory':True,**storage},'timeout_seconds':60,'max_cells':10000,'max_proof_bytes':4194304}\n def admit(role,child,worker,until):\n  selected_bootstrap=bootstrap[role.removeprefix('compactor-')]\n  if value['mode']=='source-drift':selected_bootstrap={**selected_bootstrap,'sources':[dict(selected_bootstrap['sources'][0],sha256='0'*64),selected_bootstrap['sources'][1]]}\n  if value['mode']=='expired':until=time.monotonic()-0.001\n  if value['mode']=='foreign':\n   end=min(time.monotonic()+5,until);opened=route.exchange(selected_bootstrap,phase='open',end=end)\n   return route.exchange(selected_bootstrap,phase='admit',end=int(opened['original_deadline_ns'])/10**9,child_pid=value['foreign_pid'],caller_end_ns=opened['window']['caller_original_deadline_ns'])\n  if value['mode']=='valid':until=min(until,time.monotonic()+4.5)\n  proof=route.admit_original(selected_bootstrap,child,worker,until)\n  if value['mode']=='transfer-failure' and role=='compactor-copy':\n   child.kill()\n   while True:\n    if time.monotonic()>=until:raise ValueError('OriginalCompactorKillObservationDeadline')\n    pending=os.waitid(os.P_PID,child.pid,os.WEXITED|os.WNOHANG|os.WNOWAIT)\n    if pending is not None:\n     if pending.si_pid!=child.pid or child.returncode is not None:raise ValueError('OriginalCompactorNonReapedTerminalRequired')\n     break\n    time.sleep(0.001)\n  return proof\n for role,frame in (('compactor-preflight',b''),('compactor-copy',encoded(request))):\n  result=invoke_native(selected['worker'],route.FLAGS[role],frame,records/role,resources,until=time.monotonic()+60,admission=admit)\n  attempts.append(result)\n  if value['mode']=='replay' and role=='compactor-preflight':\n   proof=result['root_admission'];route.exchange(bootstrap['preflight'],phase='admit',end=int(proof['original_end_ns'])/10**9,child_pid=result['pid'],caller_end_ns=proof['open']['window']['caller_original_deadline_ns'])\nexcept BaseException as error:\n primary=error;translated={'class':type(error).__name__,'message':str(error)[:256]}\n attempt=getattr(error,'compactor_witness',None)\n if attempt is not None:attempts.append(attempt)\nfinally:\n subprocess.Popen=original\n terminals=[]\n for child in children:\n  if child.returncode is None:\n   child.kill();child.wait(timeout=5)\n  for pipe in (child.stdin,child.stdout,child.stderr):\n   if pipe is not None:pipe.close()\n  terminals.append({'pid':child.pid,'argv':child.args,'returncode':child.returncode,'streams_closed':all(pipe is None or pipe.closed for pipe in (child.stdin,child.stdout,child.stderr))})\n raw={'schema':'cigar.compactor-admission-component.v1','mode':value['mode'],'attempts':attempts,'primary':translated,'terminals':terminals,'resource_calls':resources.calls,'resource_identities_remaining':sorted(resources.identities),'source_database_exists':(source/'broker.sqlite3').is_file(),'destination_exists':destination.exists(),'controlled_monitor_sink':True,'full_workflow_qualified':False}\n with os.fdopen(os.open(records/'result.json',os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),'w') as stream:json.dump(raw,stream,sort_keys=True)\nif primary is not None:raise primary\n"


class CompactorAdmissionQualification(FirstInitFrameQualification):
    def actual_compactor(self, mode: str) -> dict[str, Any]:
        ledger: gates.ActorGateLedger = self.fixture.ledger
        ledger.shared_cleanup_budget = True
        actor = self.base.root / "compactor-actor.py"
        with actor.open("x") as stream:
            stream.write(ACTOR)
        actor.chmod(0o600)
        records = self.base.root / "compactor-records"
        records.mkdir(mode=0o700)
        source, destination = self.base.root / "closed-source", self.base.root / "compact-destination"
        bootstrap_path = self.base.root / "compactor-bootstrap.json"
        folder = Path(compactor.__file__).resolve().parent
        command = [self.base.child["executable"]["path"], "-I", "-B", str(actor), str(folder)]
        payload = {"fixture": self.config_pin, "records": str(records), "source": str(source),
                   "destination": str(destination), "bootstrap_path": str(bootstrap_path), "mode": mode,
                   "foreign_pid": self.base.child["pid"]}
        registration = {"schema": "cigar.compactor-admission-component.v1", "command": command,
                        "payload": payload, "case": self.fixture.case, "inventories": [self.base.inventory_pin]}
        self.fixture.registration.write_bytes(bridge.canonical(registration))
        self.fixture.registration.chmod(0o600)
        ledger.registration = self.base.bind(self.fixture.registration)
        for category, pin in list(ledger.prerequisites.items()):
            value = replay.read(pin, bridge.caller_deadline(None))
            value["registration"] = ledger.registration
            Path(pin["path"]).write_bytes(bridge.canonical(value))
            ledger.prerequisites[category] = self.base.bind(Path(pin["path"]))
        temporary = tempfile.TemporaryDirectory(prefix="cigar-compactor-admit-", dir="/private/tmp" if sys.platform == "darwin" else "/tmp")
        self.addCleanup(temporary.cleanup)
        sockets = Path(temporary.name).resolve()
        sockets.chmod(0o700)
        owner = SimpleNamespace(session=SimpleNamespace(socket_directory=sockets, inventories=registration["inventories"], failed=False),
                                ledger=ledger, index=0, case_id=self.fixture.case, errors=[])
        routes: list[compactor.RootCompactorAdmission] = []
        checked: list[dict[str, Any]] = []
        primary: BaseException | None = None
        owned: dict[str, Any]
        try:
            for role in compactor.COMPACTOR_ROLES:
                routes.append(compactor.RootCompactorAdmission(owner, self.config["candidate"]["worker"],
                    [self.base.bind(folder / "provider_study_compactor.py"), self.base.bind(folder / "provider_recorded_verify.mjs")],
                    bridge.caller_deadline(None), role=role))
            gates.publish(bootstrap_path, {row.role.removeprefix("compactor-"): row.bootstrap for row in routes})
            original_issue = provider_issuer.OriginalIssuer.issue
            def issue(issuer: provider_issuer.OriginalIssuer, request: dict[str, Any], *, deadline: float | None = None) -> dict[str, Any]:
                if request["role"] in compactor.COMPACTOR_ROLES:
                    self.assertFalse(destination.exists(), "copy ran before ROOT admission")
                    self.assertFalse((records / request["role"] / "stdout").exists(), "request ran before ROOT admission")
                    checked.append({"role": request["role"], "pid": request["child"]["pid"],
                                    "birth": request["child"]["birth"], "observed_ns": str(time.monotonic_ns()),
                                    "destination_absent": True})
                issued_reply = original_issue(issuer, request, deadline=deadline)
                if mode == "bad-signature" and request["role"] == "compactor-copy":
                    issued_reply["signature"] = "A" * 86 + "=="
                return issued_reply
            def admitted(birth: dict[str, Any], end: float) -> dict[str, Any]:
                return ledger.authorize_actor(birth, case=self.fixture.case, inventories=registration["inventories"], end=end)
            def reserved(guardian: Any, birth: dict[str, Any], proof: dict[str, Any], actor_end: float, workflow_end: float) -> None:
                record = next(row for row, pin in zip(ledger.records, ledger.record_pins) if pin == proof)
                reservation = protocol.RootGuardianReservation(guardian, birth, record["request"]["child"], proof,
                                                              end=actor_end, workflow_deadline=workflow_end)
                for route in routes:
                    route.reserve(reservation, workflow_end)
            output = self.base.root / "original-actor"
            output.mkdir(mode=0o700)
            with patch.object(provider_issuer.OriginalIssuer, "issue", issue):
                owned = ownership.run_actor(command, bridge.canonical(payload), output, timeout=300,
                    stdout_limit=4 * 1024 * 1024, stderr_limit=1024 * 1024, before_work=admitted, on_reserved=reserved)
        except BaseException as error:
            primary = error
            raise
        finally:
            end = time.monotonic() + 5
            cleanup = []
            for route in routes:
                try:
                    route.finish(end)
                except BaseException as error:
                    cleanup.append(type(error).__name__)
            self.base.keep("compactor-route-cleanup", {"routes": [{"role": row.role, "finish": getattr(row, "finish_receipt", None)} for row in routes],
                           "errors": cleanup, "primary_class": None if primary is None else type(primary).__name__})
            if cleanup and primary is None:
                raise ValueError("OriginalCompactorRouteCleanupIncomplete")
        raw_path = records / "result.json"
        raw: dict[str, Any] = json.loads(raw_path.read_bytes())
        ledger_pin = ledger.snapshot(self.base.root / "compactor-ledger.json", original_deadline=bridge.caller_deadline(None))
        self.base.keep("compactor-original-evidence", {"owned": self.base.bind(output / "actor-ownership.json"),
            "result": self.base.bind(raw_path), "ledger": ledger_pin, "checks": checked,
            "exchanges": [{"role": row.role, "exchanges": row.exchanges} for row in routes],
            "full_workflow_qualified": False})
        self.assertTrue(owned["cleanup_complete"])
        self.assertTrue(raw["source_database_exists"])
        self.assertFalse(raw["resource_identities_remaining"])
        self.assertTrue(all(type(row["returncode"]) is int and row["streams_closed"] for row in raw["terminals"]))
        self.assertTrue(all(row["cleanup_complete"] for row in raw["attempts"]))
        self.assertEqual(len({row.bootstrap["nonce"] for row in routes} | {row.bootstrap["open_nonce"] for row in routes}), 4)
        compactor_records = [row for row in ledger.records if row.get("role") in compactor.COMPACTOR_ROLES]
        released_roles = [row["role"] for row in compactor_records if row.get("released") is True]
        if mode == "valid":
            self.assertEqual(owned["actor_returncode"], 0)
            self.assertIsNone(raw["primary"])
            self.assertEqual([row["role"] for row in raw["attempts"]], list(compactor.COMPACTOR_ROLES))
            self.assertTrue(raw["destination_exists"])
            self.assertEqual([row["role"] for row in checked], list(compactor.COMPACTOR_ROLES))
            self.assertEqual(released_roles, list(compactor.COMPACTOR_ROLES))
            self.assertTrue(all(len(row.exchanges) == 2 and not row.errors for row in routes))
            proofs = [row["root_admission"] for row in raw["attempts"]]
            self.assertEqual(len({row["admission"]["public"]["request"]["nonce"] for row in proofs}), 2)
            for attempt in raw["attempts"]:
                self.assertTrue(attempt["input_delivery"]["flushed"])
                self.assertLessEqual(int(attempt["root_admission"]["verified_ns"]), int(attempt["root_admission"]["original_end_ns"]))
                self.assertLessEqual(int(attempt["root_admission"]["verified_ns"]), int(attempt["input_delivery"]["started_ns"]))
                proof = attempt["root_admission"]
                caller_end = int(proof["open"]["window"]["caller_original_deadline_ns"])
                self.assertLessEqual(int(proof["admission"]["root_original_deadline_ns"]), caller_end)
                self.assertLessEqual(int(proof["admission"]["public"]["request"]["expiry_ns"]), caller_end)
        else:
            self.assertNotEqual(owned["actor_returncode"], 0)
            self.assertIsNotNone(raw["primary"])
            self.assertFalse(raw["destination_exists"])
            expected = {"bad-signature": ("ValueError", "RootStudyReplyEOF"),
                        "foreign": ("ValueError", "RootStudyReplyEOF"),
                        "expired": ("ValueError", "InventoryDeadline"),
                        "source-drift": ("ValueError", "CompactorAdmissionSourceDrift"),
                        "replay": ("TimeoutError", "timed out"),
                        "transfer-failure": ("ValueError", "NativeCompactorStreamFailure")}
            self.assertEqual((raw["primary"]["class"], raw["primary"]["message"]), expected[mode])
            expected_roles = list(compactor.COMPACTOR_ROLES) if mode == "transfer-failure" else ["compactor-preflight"] if mode in {"bad-signature", "replay"} else []
            self.assertEqual(released_roles, expected_roles)
            self.assertEqual(len(raw["attempts"]), 2 if mode in {"bad-signature", "transfer-failure"} else 1)
            if mode == "bad-signature":
                self.assertEqual([row["role"] for row in compactor_records], list(compactor.COMPACTOR_ROLES))
                self.assertIs(compactor_records[-1]["released"], False)
            elif mode in {"foreign", "expired", "source-drift"}:
                self.assertFalse(compactor_records)
            if mode == "transfer-failure":
                failed = raw["attempts"][-1]
                self.assertTrue(failed["input_delivery"]["attempted"])
                self.assertTrue(failed["input_delivery"]["delivery_uncertain"])
                requested = (records / "compactor-copy" / "stdin.json").stat().st_size
                self.assertGreaterEqual(failed["input_delivery"]["accepted_bytes"], 0)
                self.assertLessEqual(failed["input_delivery"]["accepted_bytes"], requested)
                self.assertFalse(failed["input_delivery"]["flushed"])
            elif mode == "replay":
                self.assertEqual(len(routes[0].exchanges), 2)
                self.assertFalse(routes[1].exchanges)
                self.assertTrue(raw["attempts"][0]["input_delivery"]["flushed"])
            else:
                self.assertFalse(raw["attempts"][-1]["input_delivery"]["attempted"])
        return raw

    def test_actual_compactor_distinct_grants_hold_both_requests(self) -> None:
        self.actual_compactor("valid")

    def test_actual_compactor_signature_refusal_withholds_copy(self) -> None:
        self.actual_compactor("bad-signature")

    def test_actual_compactor_foreign_birth_refusal_withholds_request(self) -> None:
        self.actual_compactor("foreign")

    def test_actual_compactor_expiry_withholds_request(self) -> None:
        self.actual_compactor("expired")

    def test_actual_compactor_source_drift_withholds_request(self) -> None:
        self.actual_compactor("source-drift")

    def test_actual_compactor_completed_route_replay_times_out_under_original_end(self) -> None:
        self.actual_compactor("replay")

    def test_actual_compactor_transfer_failure_retains_uncertainty(self) -> None:
        self.actual_compactor("transfer-failure")
