"""Actual unchanged SDK/worker first-Init release fixtures; diagnostic only.

ROOT supplies an immutable public CIGAR_FIRST_INIT_FRAME_FIXTURE config and runs
this class explicitly. No publisher/physical/full256/numerical claim is made.
"""
from __future__ import annotations

import json
import ast
import hashlib
import selectors
import os
import subprocess
import sys
import threading
from pathlib import Path
import tempfile
import time
from types import SimpleNamespace
from typing import Any
import unittest
from unittest.mock import patch

import durable_update_ownership as ownership
import provider_actor_gate as gates
import provider_actor_replay as replay
import provider_issuer
import provider_process as process_observation
import provider_protocol_exchange as protocol
import provider_signed_bridge as bridge
import provider_study_first_init as first
import test_provider_actor_gate as fixtures
import durable_acceptance_resources as resource_controls
from benchmark_test_executables import kernel_python_executable

ACTOR = r"""import json,os,subprocess,sys,time
from pathlib import Path
sys.path.insert(0,sys.argv[1])
import provider_study_first_init as first
import provider_signed_bridge as bridge
import provider_actor_replay as replay
import provider_inventory as inventory
value=json.load(sys.stdin)
config=replay.read(value['fixture'],bridge.caller_deadline(None))
selected=config[value['variant']]
for pin in selected['sdk_files']:
 if bridge.binding(Path(pin['path']),bridge.caller_deadline(None))!=pin:raise ValueError('OriginalSdkSourceChanged')
bootstrap=json.loads(Path(value['bootstrap_path']).read_bytes())
if value.get('source_drift'):bootstrap['sources'][0]=dict(bootstrap['sources'][0],sha256='0'*64)
sys.path.insert(0,selected['sdk_root'])
import cigar_sdk
if not Path(cigar_sdk.__file__).resolve().is_relative_to(Path(selected['sdk_root'])):raise ValueError('ActualInstalledSdkOriginRequired')
original=subprocess.Popen
children=[]
wrappers=[]
primary=None
owner=None
terminals=[]
def dispose(child,end):
 if child.returncode is None:
  state=os.waitid(os.P_PID,child.pid,os.WEXITED|os.WNOHANG|os.WNOWAIT)
  if state is None:child.kill()
  elif state.si_pid!=child.pid:raise ValueError('OriginalChildReservationMismatch')
  child.wait(timeout=max(0,end-time.monotonic()))
 for stream in (child.stdin,child.stdout,child.stderr):
  if stream is not None:stream.close()
def gated(command,*args,**kwargs):
 if not (type(command) in (list,tuple) and command and str(command[0])==selected['worker']['path']):
  return original(command,*args,**kwargs)
 child=None
 opened=None
 phase='command'
 try:
  if list(command)!=bootstrap['worker_command'] or bootstrap['worker']!=selected['worker'] or kwargs.get('stdin')!=subprocess.PIPE:
   raise ValueError('FirstInitFrameOriginalWorkerCommandRequired')
  phase='open'
  opened=first.open_window(bootstrap)
  phase='spawn'
  child=original(command,*args,**kwargs)
  children.append(child)
  phase='admit'
  if value.get('expired'):opened=dict(opened,original_deadline_ns=str(time.monotonic_ns()-1))
  if value.get('foreign_pid'):
   real_exchange=first.exchange
   def foreign(bootstrap,**kw):
    if kw['phase']=='admit':kw['child_pid']=value['foreign_pid']
    return real_exchange(bootstrap,**kw)
   first.exchange=foreign
  first.admit_before_init(bootstrap,child,opened,Path(value['records']))
  wrappers.append(child.stdin)
  if value.get('publication_collision'):
   with os.fdopen(os.open(Path(value['records'],'first-init-input.json'),os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),'wb') as stream:stream.write(b'{"schema":"cigar.synthetic-publication-collision.v1","authority_enabled":false}\n')
   if value.get('retention_collision'):
    with os.fdopen(os.open(Path(value['records'],'first-init-input-failed-diagnostic.json'),os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),'wb') as stream:stream.write(b'{"schema":"cigar.synthetic-retention-collision.v1","authority_enabled":false}\n')
 except BaseException as error:
  end=time.monotonic()+5
  try:
   observed=time.monotonic_ns()
   error_number=error.errno if isinstance(error,OSError) else None
   if error_number is not None and type(error_number) is not int:raise ValueError('OriginalErrorErrnoScalarRequired')
   record={'schema':'cigar.first-init-original-gate-error.v1','phase':phase,'error_class':type(error).__name__,
    'os_error':isinstance(error,OSError),'errno':error_number,'child_pid':None if child is None else child.pid,
    'observed_ns':str(observed),'original_deadline_ns':None if opened is None else opened['original_deadline_ns'],
    'root_original_deadline_ns':None if opened is None else opened['root_original_deadline_ns'],
    'work_input_attempted':False,'authority_enabled':False}
   body=(json.dumps(record,sort_keys=True,separators=(',',':'))+'\n').encode('ascii')
   if len(body)>4096:raise ValueError('OriginalErrorRecordBound')
   if time.monotonic()>=end:raise ValueError('OriginalErrorCleanupDeadline')
   with os.fdopen(os.open(Path(value['records'],'original-gate-error.json'),os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),'wb') as stream:stream.write(body)
  except BaseException as secondary:setattr(error,'original_gate_error_publication_error_class',type(secondary).__name__)
  if child is not None:
   try:dispose(child,end)
   except BaseException as cleanup:setattr(error,'owned_cleanup_error_class',type(cleanup).__name__)
  raise
 return child
subprocess.Popen=gated
try:
 owner=cigar_sdk.LocalContextBroker('durable-acceptance-first-init',worker_path=selected['worker']['path'],timeout=120,
  storage={'directory':value['store'],'create_directory':True,'max_checkpoint_bytes':1048576,'max_database_bytes':3145728},
  **({'storage_mode':'sqlite-rows.v1'} if value['variant']=='candidate' else {}))
 if not Path(value['store'],'broker.sqlite3').exists():raise ValueError('ActualBrokerDatabaseRequiredAfterInit')
except BaseException as error:
 primary=error
 raise
finally:
 subprocess.Popen=original
 cleanup_errors=[]
 cleanup_end=time.monotonic()+5
 if owner is not None:
  try:owner.close()
  except BaseException as cleanup:cleanup_errors.append(cleanup)
 for child in children:
  try:dispose(child,cleanup_end)
  except BaseException as cleanup:cleanup_errors.append(cleanup)
  finally:
   terminals.append({'pid':child.pid,'argv':child.args,'returncode':child.returncode,
    'streams_closed':all(stream is None or stream.closed for stream in (child.stdin,child.stdout,child.stderr))})
 failure_rows=[]
 for wrapper in wrappers:
  if wrapper.transfer_failure is not None:
   try:failure_rows.append(wrapper.retain_failure(original_cleanup_end=cleanup_end))
   except BaseException as cleanup:cleanup_errors.append(cleanup)
 path=Path(value['records'],'first-init-owner-failures.json')
 try:
  with os.fdopen(os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),'w') as stream:json.dump({'failures':failure_rows,'translated_error_class':None if primary is None else type(primary).__name__,'authority_enabled':False},stream,sort_keys=True)
 except BaseException as cleanup:cleanup_errors.append(cleanup)
 path=Path(value['records'],'native-terminals.json')
 try:
  with os.fdopen(os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),'w') as stream:json.dump(terminals,stream,sort_keys=True)
 except BaseException as cleanup:cleanup_errors.append(cleanup)
 if primary is not None:
  if cleanup_errors:setattr(primary,'cleanup_error_classes',[type(error).__name__ for error in cleanup_errors])
 elif cleanup_errors:raise cleanup_errors[0]
"""


FACTORY_ACTOR = ACTOR.split("original=subprocess.Popen\n", 1)[0] + '\n# Full, unmodified production entry point. Only unrelated monitor and operation\n# adapters are controlled; actual SDK/native/ROOT gate/Factory cleanup run.\nimport ast,hashlib\nfrom unittest.mock import patch\nsource_pin=value[\'controller_source\']\nsource_path=Path(source_pin[\'path\'])\nif bridge.binding(source_path,bridge.caller_deadline(None))!=source_pin:raise ValueError(\'OriginalControllerSourceRequired\')\nimport durable_acceptance_controller as controller\nimport durable_acceptance_actor as actor_module\nimport durable_acceptance_resources as resources_module\nif Path(controller.__file__).resolve()!=source_path:raise ValueError(\'ActualControllerModuleOriginRequired\')\nif bridge.binding(source_path,bridge.caller_deadline(None))!=source_pin:raise ValueError(\'OriginalControllerSourceRequired\')\nsource_tree=ast.parse(source_path.read_bytes())\nsource_function=next(node for node in source_tree.body if isinstance(node,ast.FunctionDef) and node.name==\'run_python_actor\')\noriginal=subprocess.Popen\nchildren=[]\nsink_instances=[]\noperation_calls=[]\noriginal_errors=[]\nprimary=None\nraw=None\nclass ControlledResourceSink:\n def __init__(self,directory,specification,*,python,study_bootstrap,private_controls=False):\n  if private_controls is not True:raise ValueError(\'StudyPrivateResourceControlsRequired\')\n  if study_bootstrap[\'first_init\']!=bootstrap:raise ValueError(\'ControlledOriginalFirstInitBootstrapRequired\')\n  self.directory=Path(value[\'records\'])\n  self.requested_directory=str(directory)\n  self.specification=specification\n  self.identities={}\n  self.calls=[]\n  sink_instances.append(self)\n def register(self,role,handle,worker,*,deadline=None):\n  if role!=\'native-initial\' or worker!=selected[\'worker\'] or deadline is None:raise ValueError(\'ControlledInitialResourceBindingRequired\')\n  self.identities[role]={\'pid\':handle.pid}\n  children.append(handle)\n  self.calls.append({\'operation\':\'register\',\'role\':role,\'pid\':handle.pid,\'original_end_ns\':str(int(deadline*10**9)),\'observed_ns\':str(time.monotonic_ns())})\n  with os.fdopen(os.open(self.directory/\'first-init-input.json\',os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),\'wb\') as stream:stream.write(b\'{"schema":"cigar.synthetic-publication-collision.v1","authority_enabled":false}\\n\')\n  if value.get(\'retention_collision\'):\n   with os.fdopen(os.open(self.directory/\'first-init-input-failed-diagnostic.json\',os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),\'wb\') as stream:stream.write(b\'{"schema":"cigar.synthetic-retention-collision.v1","authority_enabled":false}\\n\')\n  return self.identities[role]\n def terminal(self,role,handle,*,deadline=None):\n  if self.identities[role][\'pid\']!=handle.pid or handle.returncode is None or deadline is None:raise ValueError(\'OriginalControlledTerminalRequired\')\n  self.calls.append({\'operation\':\'terminal\',\'role\':role,\'pid\':handle.pid,\'returncode\':handle.returncode,\'original_end_ns\':str(int(deadline*10**9)),\'observed_ns\':str(time.monotonic_ns())})\n  del self.identities[role]\n def close(self):\n  self.calls.append({\'operation\':\'close\',\'observed_ns\':str(time.monotonic_ns())})\n  return {\'observations_complete\':True,\'controlled_monitor_sink\':True,\'monitor_observations_qualified\':False,\'calls\':self.calls}\ndef one_original_factory(admitted,sdk,capture,adapters):\n if type(capture).__name__!=\'ControlledCapture\' or not isinstance(capture,actor_module.Capture):raise ValueError(\'UnmodifiedControlledCaptureRequired\')\n operation_calls.append({\'operation\':\'one-original-factory\',\'controlled_operation\':True,\'observed_ns\':str(time.monotonic_ns())})\n try:\n  sdk.LocalContextBroker(\'durable-acceptance-first-init\',worker_path=selected[\'worker\'][\'path\'],timeout=120,\n   storage={\'directory\':value[\'store\'],\'create_directory\':True,\'max_checkpoint_bytes\':1048576,\'max_database_bytes\':3145728},\n   **({\'storage_mode\':\'sqlite-rows.v1\'} if value[\'variant\']==\'candidate\' else {}))\n except BaseException as error:\n  original_errors.append(error)\n  raise\n raise ValueError(\'ControlledFailureFixtureUnexpectedSuccess\')\npython=controller.binding(Path(sys.executable).resolve(),maximum=controller.MAX_RUNTIME_FILE)\nadmitted={\'execution\':{\'runtime_bindings\':{\'python\':python},\'sdk_roots\':{\'python\':selected[\'sdk_root\']},\n \'observer\':{\'interval_ns\':10000000,\'max_gap_ns\':100000000,\'max_records\':10000,\'max_bytes\':1048576},\n \'pressure\':{\'specification\':{\'timeout_ns\':300000000000}},\'pressure_output\':str(Path(value[\'records\'])/\'unused-pressure\'),\n \'execution_registration\':value[\'fixture\']},\'config\':{\'worker\':selected[\'worker\'],\'variant\':value[\'variant\']},\n \'output\':str(Path(value[\'records\']).parent),\'snapshot_python\':str(Path(sys.executable).resolve()),\'study_resource\':{\'first_init\':bootstrap}}\ntry:\n with patch.object(resources_module,\'ResourceClient\',ControlledResourceSink),patch.object(actor_module,\'run_case\',one_original_factory):\n  raw=controller.run_python_actor(admitted)\n if len(original_errors)!=1:raise ValueError(\'ExactlyOneOriginalTranslatedFailureRequired\')\n primary=original_errors[0]\n raise SystemExit(\'ControlledProductionFactoryFailureRetained\')\nfinally:\n cleanup_errors=[]\n terminals=[]\n for child in children:\n  if child.returncode is None:cleanup_errors.append(\'OriginalFactoryChildNotReaped\')\n  for stream in (child.stdin,child.stdout,child.stderr):\n   if stream is not None:\n    try:stream.close()\n    except BaseException as cleanup:cleanup_errors.append(type(cleanup).__name__)\n  terminals.append({\'pid\':child.pid,\'argv\':child.args,\'returncode\':child.returncode,\'streams_closed\':all(stream is None or stream.closed for stream in (child.stdin,child.stdout,child.stderr))})\n failures=[] if raw is None else raw.get(\'first_init_failed_diagnostics\',[])\n evidence={\'schema\':\'cigar.controlled-original-factory.v2\',\'source\':source_pin,\n  \'run_python_actor_ast_sha256\':hashlib.sha256(ast.dump(source_function,include_attributes=False).encode()).hexdigest(),\n  \'full_run_python_actor_executed\':raw is not None,\'controlled_monitor_sink\':True,\'controlled_operation\':True,\n  \'patched_adapters\':[\'durable_acceptance_resources.ResourceClient\',\'durable_acceptance_actor.run_case\'],\n  \'capture_patched\':False,\'resource_calls\':[] if not sink_instances else sink_instances[0].calls,\n  \'operation_calls\':operation_calls,\'original_error_count\':len(original_errors),\'raw\':raw,\n  \'workflow_qualified\':False,\'authority_enabled\':False,\'cleanup_errors\':cleanup_errors}\n for name,data in ((\'factory-node-evidence.json\',evidence),(\'first-init-owner-failures.json\',{\'failures\':failures,\'translated_error_class\':None if primary is None else type(primary).__name__,\'authority_enabled\':False}),(\'native-terminals.json\',terminals)):\n  try:\n   with os.fdopen(os.open(Path(value[\'records\'],name),os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),\'w\') as stream:json.dump(data,stream,sort_keys=True)\n  except BaseException as cleanup:\n   if primary is not None:setattr(primary,\'controlled_factory_publication_error_class\',type(cleanup).__name__)\n   else:raise\n if cleanup_errors:\n  if primary is not None:setattr(primary,\'controlled_factory_cleanup_error_classes\',cleanup_errors)\n  else:raise ValueError(\'ControlledFactoryCleanupRequired\')\n'


REOPEN_ACTOR = "import json,os,subprocess,sys,time\nfrom pathlib import Path\nsys.path.insert(0,sys.argv[1])\nimport provider_study_first_init as first\nimport provider_signed_bridge as bridge\nimport provider_actor_replay as replay\nimport provider_inventory as inventory\nvalue=json.load(sys.stdin)\nconfig=replay.read(value['fixture'],bridge.caller_deadline(None))\nselected=config[value['variant']]\nfor pin in selected['sdk_files']:\n if bridge.binding(Path(pin['path']),bridge.caller_deadline(None))!=pin:raise ValueError('OriginalSdkSourceChanged')\nbootstrap=json.loads(Path(value['bootstrap_path']).read_bytes())\nif value.get('source_drift'):bootstrap['sources'][0]=dict(bootstrap['sources'][0],sha256='0'*64)\nsys.path.insert(0,selected['sdk_root'])\nimport cigar_sdk\nif not Path(cigar_sdk.__file__).resolve().is_relative_to(Path(selected['sdk_root'])):raise ValueError('ActualInstalledSdkOriginRequired')\n\nfrom unittest.mock import patch\nimport durable_acceptance_controller as controller\nimport durable_acceptance_actor as actor_module\nimport durable_acceptance_resources as resources_module\nsource_pin=value['controller_source']\nif Path(controller.__file__).resolve()!=Path(source_pin['path']) or bridge.binding(Path(source_pin['path']),bridge.caller_deadline(None))!=source_pin:raise ValueError('OriginalControllerSourceRequired')\nreopens=json.loads(Path(value['reopens_path']).read_bytes())\nchildren=[]\nsinks=[]\nclass ControlledResources:\n def __init__(self,directory,specification,*,python,study_bootstrap,private_controls=False):\n  if private_controls is not True:raise ValueError(\'StudyPrivateResourceControlsRequired\')\n  if study_bootstrap!={'first_init':bootstrap,'first_init_reopens':reopens}:raise ValueError('OriginalNativeReopenBootstrapRequired')\n  self.directory=Path(value['records']);self.identities={};self.calls=[];sinks.append(self)\n def register(self,role,handle,worker,*,deadline=None):\n  if role not in ('native-initial','native-maintenance','native-final') or worker!=selected['worker'] or deadline is None:raise ValueError('OriginalNativeReopenResourceRequired')\n  self.identities[role]={'pid':handle.pid};children.append(handle)\n  self.calls.append({'operation':'register','role':role,'pid':handle.pid,'end_ns':str(int(deadline*10**9))})\n def begin_terminal(self,role,handle):\n  if self.identities[role]['pid']!=handle.pid:raise ValueError('OriginalNativeReopenClosingRequired')\n  self.calls.append({'operation':'closing','role':role,'pid':handle.pid})\n def terminal(self,role,handle,*,deadline=None):\n  if self.identities[role]['pid']!=handle.pid or handle.returncode is None:raise ValueError('OriginalNativeReopenTerminalRequired')\n  self.calls.append({'operation':'terminal','role':role,'pid':handle.pid,'returncode':handle.returncode,'end_ns':None if deadline is None else str(int(deadline*10**9))})\n  del self.identities[role]\n def close(self):\n  self.calls.append({'operation':'close'})\n  return {'observations_complete':not self.identities,'controlled_monitor_sink':True,'monitor_observations_qualified':False,'calls':self.calls}\ndef reopen_operation(admitted,sdk,capture,adapters):\n if not isinstance(capture,actor_module.Capture):raise ValueError('OriginalCaptureRequired')\n for role in ('native-initial','native-maintenance','native-final'):\n  owner=sdk.LocalContextBroker('durable-acceptance-first-init',worker_path=selected['worker']['path'],timeout=120,\n   storage={'directory':value['store'],'create_directory':True,'max_checkpoint_bytes':1048576,'max_database_bytes':3145728},\n   **({'storage_mode':'sqlite-rows.v1'} if value['variant']=='candidate' else {}))\n  try:\n   if not Path(value['store'],'broker.sqlite3').is_file():raise ValueError('ActualNativeDatabaseRequired')\n  finally:owner.close()\n return {'status':'controlled-native-reopens-completed','release_qualified':False,'performance_qualified':False}\npython=controller.binding(Path(sys.executable).resolve(),maximum=controller.MAX_RUNTIME_FILE)\nadmitted={'execution':{'runtime_bindings':{'python':python},'sdk_roots':{'python':selected['sdk_root']},\n 'observer':{'interval_ns':10000000,'max_gap_ns':100000000,'max_records':10000,'max_bytes':1048576},\n 'pressure':{'specification':{'timeout_ns':300000000000}},'pressure_output':str(Path(value['records'])/'unused-pressure'),\n 'execution_registration':value['fixture']},'config':{'worker':selected['worker'],'variant':value['variant']},\n 'output':str(Path(value['records']).parent),'snapshot_python':str(Path(sys.executable).resolve()),\n 'study_resource':{'first_init':bootstrap,'first_init_reopens':reopens}}\nraw=None\ntry:\n with patch.object(resources_module,'ResourceClient',ControlledResources),patch.object(actor_module,'run_case',reopen_operation):\n  raw=controller.run_python_actor(admitted)\nfinally:\n terminals=[]\n for child in children:\n  for pipe in (child.stdin,child.stdout,child.stderr):\n   if pipe is not None:pipe.close()\n  terminals.append({'pid':child.pid,'argv':child.args,'returncode':child.returncode,'streams_closed':all(pipe is None or pipe.closed for pipe in (child.stdin,child.stdout,child.stderr))})\n for name,data in (('native-terminals.json',terminals),('reopen-production-result.json',{'raw':raw,'controller':source_pin,'controlled_monitor_sink':True,'controlled_operation':True,'full_workflow_qualified':False})):\n  with os.fdopen(os.open(Path(value['records'])/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),'w') as stream:json.dump(data,stream,sort_keys=True)\nif raw is None or raw.get('status')!='controlled-native-reopens-completed':raise SystemExit('ControlledNativeReopenRefused')\n"

class FirstInitFrameQualification(unittest.TestCase):
    def setUp(self) -> None:
        self.fixture = fixtures.ActorGateTests("test_actual_gated_work_and_independent_signature_replay")
        self.fixture._testMethodName = self._testMethodName
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        self.base = self.fixture.fixture
        setting = os.environ.get("CIGAR_FIRST_INIT_FRAME_FIXTURE")
        bridge.require(type(setting) is str, "RootFirstInitFrameFixtureRequired")
        assert setting is not None
        path = Path(setting)
        self.config_pin = self.base.bind(path)
        self.config = replay.read(self.config_pin, bridge.caller_deadline(None))
        bridge.require(type(self.config) is dict and set(self.config) == {"schema", "reference", "candidate", "source_boundary"}
                       and self.config["schema"] == "cigar.first-init-frame-qualification.v1",
                       "ClosedFirstInitFrameQualificationRequired")
        for variant in ("reference", "candidate"):
            row = self.config[variant]
            bridge.require(type(row) is dict and set(row) == {"worker", "sdk_root", "sdk_files"},
                           "ClosedOriginalSdkFixtureRequired")
            bridge.descriptor(row["worker"])
            self.assertEqual(self.base.bind(Path(row["worker"]["path"])), row["worker"])
            bridge.require(type(row["sdk_files"]) is list and 1 <= len(row["sdk_files"]) <= 128,
                           "OriginalSdkBodyMembershipRequired")
            root = Path(row["sdk_root"])
            bridge.require(root.is_absolute() and root.resolve(strict=True) == root,
                           "OriginalSdkRootRequired")
            for pin in row["sdk_files"]:
                bridge.descriptor(pin)
                self.assertTrue(Path(pin["path"]).is_relative_to(root))
                self.assertEqual(self.base.bind(Path(pin["path"])), pin)
        bridge.descriptor(self.config["source_boundary"])
        self.assertEqual(self.base.bind(Path(self.config["source_boundary"]["path"])), self.config["source_boundary"])

    def actual(self, variant: str, *, bad_signature: bool = False, foreign: bool = False,
               expired: bool = False, source_drift: bool = False, publication_collision: bool = False, retention_collision: bool = False,
               reopens: bool = False, reopen_refusal: str | None = None) -> tuple[dict[str, Any], SimpleNamespace]:
        ledger: gates.ActorGateLedger = self.fixture.ledger
        ledger.shared_cleanup_budget = True
        actor = self.base.root / "first-init-actor.py"
        with actor.open("x") as stream:
            stream.write(REOPEN_ACTOR if reopens else FACTORY_ACTOR if publication_collision else ACTOR)
        os.chmod(actor, 0o600)
        records = self.base.root / "first-init-records"
        records.mkdir(mode=0o700)
        store = self.base.root / "native-store"
        bootstrap_path = self.base.root / "first-init-bootstrap.json"
        folder = Path(first.__file__).resolve().parent
        command = [self.base.child["executable"]["path"], "-I", "-B", str(actor), str(folder)]
        payload = {"fixture": self.config_pin, "variant": variant, "records": str(records),
                   "store": str(store), "bootstrap_path": str(bootstrap_path),
                   "expired": expired, "source_drift": source_drift, "publication_collision": publication_collision, "retention_collision": retention_collision}
        if reopens:
            payload["reopens_path"] = str(self.base.root / "first-init-reopens.json")
        if publication_collision or reopens:
            payload["controller_source"] = self.base.bind(folder / "durable_acceptance_controller.py")
        if foreign:
            payload["foreign_pid"] = self.base.child["pid"]
        registration = {"schema": "cigar.first-init-frame-component.v1", "command": command,
                        "payload": payload, "case": self.fixture.case, "inventories": [self.base.inventory_pin]}
        self.fixture.registration.write_bytes(bridge.canonical(registration))
        self.fixture.registration.chmod(0o600)
        ledger.registration = self.base.bind(self.fixture.registration)
        for category, old in list(ledger.prerequisites.items()):
            value = replay.read(old, bridge.caller_deadline(None))
            value["registration"] = ledger.registration
            Path(old["path"]).write_bytes(bridge.canonical(value))
            ledger.prerequisites[category] = self.base.bind(Path(old["path"]))
        temporary = tempfile.TemporaryDirectory(prefix="cigar-init-", dir="/private/tmp" if sys.platform == "darwin" else "/tmp")
        self.addCleanup(temporary.cleanup)
        sockets = Path(temporary.name).resolve()
        os.chmod(sockets, 0o700)
        owner = SimpleNamespace(session=SimpleNamespace(socket_directory=sockets, inventories=registration["inventories"], failed=False),
                                ledger=ledger, index=0, case_id=self.fixture.case, errors=[])
        routes: list[first.RootFirstInitFrame] = []
        primary: BaseException | None = None
        try:
            route = first.RootFirstInitFrame(owner, self.config[variant]["worker"],
                [self.base.bind(folder / "provider_study_first_init.py"), self.base.bind(folder / "provider_recorded_verify.mjs")],
                bridge.caller_deadline(None))
            routes.append(route)
            if reopens:
                for role in ("native-maintenance", "native-final"):
                    routes.append(first.RootFirstInitFrame(owner, self.config[variant]["worker"],
                        [self.base.bind(folder / "provider_study_first_init.py"), self.base.bind(folder / "provider_recorded_verify.mjs")],
                        bridge.caller_deadline(None), role=role))
                reopen_path = self.base.root / "first-init-reopens.json"
                gates.publish(reopen_path, {selected.role.removeprefix("native-"): selected.bootstrap for selected in routes[1:]})
                payload["reopens_path"] = str(reopen_path)
            gates.publish(bootstrap_path, route.bootstrap)
            checked: list[dict[str, Any]] = []
            original_issue = provider_issuer.OriginalIssuer.issue
            def issue(issuer: provider_issuer.OriginalIssuer, request: dict[str, Any], *, deadline: float | None = None) -> dict[str, Any]:
                if request["role"] == "native-initial":
                    self.assertFalse(store.exists(), "native Init ran before ROOT release")
                    checked.append({"pid": request["child"]["pid"], "birth": request["child"]["birth"],
                                    "observed_ns": str(time.monotonic_ns()), "database_absent": True})
                if reopens and request["role"] in ("native-maintenance", "native-final"):
                    checked.append({"role": request["role"], "pid": request["child"]["pid"],
                        "birth": request["child"]["birth"], "observed_ns": str(time.monotonic_ns()),
                        "database_before": self.base.bind(store / "broker.sqlite3")})
                value = original_issue(issuer, request, deadline=deadline)
                if reopens and request["role"] == reopen_refusal:
                    value["signature"] = "A" * 86 + "=="
                if bad_signature and request["role"] == "native-initial":
                    value["signature"] = "A" * 86 + "=="
                return value
            def admitted(birth: dict[str, Any], end: float) -> dict[str, Any]:
                return ledger.authorize_actor(birth, case=self.fixture.case,
                                              inventories=registration["inventories"], end=end)
            def reserved(guardian: Any, birth: dict[str, Any], proof: dict[str, Any], actor_end: float, workflow_end: float) -> None:
                actor_record = next(row for row, pin in zip(ledger.records, ledger.record_pins) if pin == proof)
                reservation = protocol.RootGuardianReservation(guardian, birth, actor_record["request"]["child"], proof,
                                                              end=actor_end, workflow_deadline=workflow_end)
                for selected in routes:
                    selected.reserve(reservation, workflow_end)
            output = self.base.root / "original-actor"
            output.mkdir(mode=0o700)
            with patch.object(provider_issuer.OriginalIssuer, "issue", issue):
                owned = ownership.run_actor(command, bridge.canonical(payload), output, timeout=300,
                    stdout_limit=4 * 1024 * 1024, stderr_limit=1024 * 1024,
                    before_work=admitted, on_reserved=reserved)
        except BaseException as error:
            primary = error
            raise
        finally:
            finish_end = time.monotonic() + 5
            finish_errors: list[BaseException] = []
            for selected in routes:
                try:
                    selected.finish(finish_end)
                except BaseException as secondary:
                    finish_errors.append(secondary)
            if primary is not None or finish_errors:
                try:
                    self.base.keep("first-init-prelaunch-cleanup", {
                        "primary_class": None if primary is None else type(primary).__name__,
                        "cleanup_end_ns": str(int(finish_end * 10**9)),
                        "routes": [{"role": selected.role, "finish": selected.finish_receipt}
                                   for selected in routes],
                        "finish_error_classes": [type(error).__name__ for error in finish_errors],
                        "full_workflow_qualified": False})
                except BaseException as secondary:
                    finish_errors.append(secondary)
            if finish_errors:
                if primary is None:
                    raise finish_errors[0]
                try:
                    setattr(primary, "first_init_finish_error_classes",
                            [type(error).__name__ for error in finish_errors])
                except BaseException:
                    pass
        diagnostic_end = time.monotonic() + 5
        ledger_pin = ledger.snapshot(self.base.root / "first-init-ledger.json", original_deadline=diagnostic_end)
        retained_failures: list[dict[str, Any]] = []
        for index, original_failure in enumerate(error for selected in routes for error in selected.errors):
            if isinstance(original_failure, bridge.OwnedFailure):
                row: dict[str, Any] = {"receipt": original_failure.receipt}
                for label, raw in (("stdout", original_failure.stdout), ("stderr", original_failure.stderr),
                                   ("packet", original_failure.original_verifier_packet)):
                    if raw is not None:
                        bridge.require(len(raw) <= bridge.LIMIT, "BoundedOriginalVerifierEvidenceRequired")
                        path = self.base.root / f"first-init-failure-{index}-{label}.raw"
                        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as stream:
                            stream.write(raw)
                        row[label] = self.base.bind(path)
                retained_failures.append(row)
        terminals_path = records / "native-terminals.json"
        terminals = json.loads(terminals_path.read_bytes())
        self.assertTrue(all(type(row["returncode"]) is int and row["streams_closed"] for row in terminals))
        self.base.keep("first-init-original-evidence", {"owned": self.base.bind(output / "actor-ownership.json"), "checks": checked,
            "exchanges": route.exchanges, "errors": [{"class": type(error).__name__, "message": str(error)} for selected in routes for error in selected.errors],
            "terminals": self.base.bind(terminals_path), "finish": route.finish_receipt,
            "ledger": ledger_pin, "original_verifier_failures": retained_failures,
            "original_gate_error": self.base.bind(records / "original-gate-error.json") if (records / "original-gate-error.json").exists() else None,
            "full256_qualified": False, "native_before_process_startup": False})
        self.assertEqual(owned["cleanup_complete"], True)
        if reopens:
            production = json.loads((records / "reopen-production-result.json").read_bytes())
            self.assertEqual(production["controller"], payload["controller_source"])
            self.assertTrue(production["controlled_monitor_sink"])
            self.assertTrue(production["controlled_operation"])
            self.assertFalse(production["full_workflow_qualified"])
            expected_roles = ["native-initial", "native-maintenance", "native-final"]
            attempted = expected_roles if reopen_refusal != "native-maintenance" else expected_roles[:2]
            self.assertEqual(len(terminals), len(attempted))
            self.assertEqual(len({row["pid"] for row in terminals}), len(attempted))
            self.assertEqual(len({selected.bootstrap["nonce"] for selected in routes}), 3)
            self.assertEqual(len({selected.bootstrap["open_nonce"] for selected in routes}), 3)
            self.assertEqual(len({nonce for selected in routes for nonce in (selected.bootstrap["nonce"], selected.bootstrap["open_nonce"])}), 6)
            self.assertEqual(len({selected.bootstrap["socket"] for selected in routes}), 3)
            released_rows = [row for row in ledger.records if row.get("role") in expected_roles and row.get("released") is True]
            expected_released = attempted if reopen_refusal is None else attempted[:-1]
            self.assertEqual([row["role"] for row in released_rows], expected_released)
            self.assertEqual(len({row["nonce"] for row in released_rows}), len(released_rows))
            for selected, terminal in zip(routes, terminals):
                path = records / ("first-init-input.json" if selected.role == "native-initial" else selected.role + "-first-init-input.json")
                if selected.role == reopen_refusal:
                    self.assertFalse(path.exists())
                    self.assertTrue(selected.errors)
                    before_database = next(row["database_before"] for row in checked if row.get("role") == reopen_refusal)
                    self.assertEqual(self.base.bind(store / "broker.sqlite3"), before_database)
                else:
                    self.assertEqual(len(selected.exchanges), 2)
                    attempt = replay.read(self.base.bind(path), bridge.caller_deadline(None))
                    admission = replay.read(attempt["admission"], bridge.caller_deadline(None))
                    request = admission["public"]["request"]
                    self.assertEqual(request["role"], selected.role)
                    self.assertEqual(request["ordinal"], 0)
                    self.assertEqual(attempt["pid"], terminal["pid"])
                    self.assertEqual(attempt["birth"], request["child"]["birth"])
                    self.assertEqual(attempt["accepted_bytes"], attempt["attempted_bytes"])
                    self.assertGreater(attempt["accepted_bytes"], 0)
                    self.assertTrue(attempt["flushed"])
                    self.assertLessEqual(int(admission["verified_ns"]), int(attempt["started_ns"]))
                    self.assertLess(int(attempt["finished_ns"]), int(admission["original_deadline_ns"]))
            if reopen_refusal is None:
                self.assertEqual(owned["actor_returncode"], 0)
                self.assertEqual(production["raw"]["status"], "controlled-native-reopens-completed")
            else:
                self.assertNotEqual(owned["actor_returncode"], 0)
                self.assertEqual(production["raw"]["status"], "error")
            self.base.keep("native-reopen-production-evidence", {"production": self.base.bind(records / "reopen-production-result.json"),
                "roles": attempted, "exchanges": {selected.role.removeprefix("native-"): selected.exchanges for selected in routes},
                "terminals": self.base.bind(terminals_path), "controlled_monitor_sink": True,
                "full_workflow_qualified": False, "full256_qualified": False})
        elif publication_collision:
            self.assertNotEqual(owned["actor_returncode"], 0)
            self.assertEqual(len(terminals), 1)
            self.assertEqual(len(checked), 1)
            self.assertEqual(len(route.exchanges), 2)
            self.assertFalse((records / "original-gate-error.json").exists())
            self.assertIn(b"ControlledProductionFactoryFailureRetained", (output / "stderr.log").read_bytes())
            factory_record = json.loads((records / "factory-node-evidence.json").read_bytes())
            self.assertEqual(factory_record["source"], payload["controller_source"])
            source_tree = ast.parse(Path(payload["controller_source"]["path"]).read_bytes())
            source_run = next(node for node in source_tree.body if isinstance(node, ast.FunctionDef) and node.name == "run_python_actor")
            self.assertEqual(factory_record["run_python_actor_ast_sha256"], hashlib.sha256(ast.dump(source_run, include_attributes=False).encode()).hexdigest())
            self.assertTrue(factory_record["full_run_python_actor_executed"])
            self.assertTrue(factory_record["controlled_monitor_sink"])
            self.assertTrue(factory_record["controlled_operation"])
            self.assertFalse(factory_record["capture_patched"])
            self.assertEqual(factory_record["patched_adapters"], ["durable_acceptance_resources.ResourceClient", "durable_acceptance_actor.run_case"])
            self.assertFalse(factory_record["workflow_qualified"])
            self.assertFalse(factory_record["authority_enabled"])
            self.assertFalse(factory_record["cleanup_errors"])
            self.assertEqual(factory_record["original_error_count"], 1)
            self.assertEqual(len(factory_record["operation_calls"]), 1)
            self.assertTrue(factory_record["operation_calls"][0]["controlled_operation"])
            production_raw = factory_record["raw"]
            self.assertEqual(production_raw["error_class"], "LocalBrokerError")
            self.assertEqual(production_raw["code"], "Transport")
            self.assertEqual(production_raw["outcome"], "unknown")
            self.assertIsNone(production_raw["dispatched"])
            self.assertEqual(production_raw["failed_stage"], "bootstrap")
            self.assertFalse(production_raw["release_qualified"])
            self.assertFalse(production_raw["performance_qualified"])
            self.assertTrue(production_raw["resources"]["controlled_monitor_sink"])
            self.assertFalse(production_raw["resources"]["monitor_observations_qualified"])
            self.assertEqual(len(production_raw["owner_lifecycle"]), 1)
            cleanup = production_raw["owner_lifecycle"][0]
            self.assertFalse(cleanup["owner_close_hard_preempted"])
            calls = factory_record["resource_calls"]
            self.assertEqual([row["operation"] for row in calls], ["register", "terminal", "close"])
            self.assertEqual(calls, production_raw["resources"]["calls"])
            self.assertEqual(calls[1]["pid"], terminals[0]["pid"])
            self.assertEqual(calls[1]["returncode"], terminals[0]["returncode"])
            self.assertEqual(calls[1]["original_end_ns"], cleanup["original_cleanup_end_ns"])
            self.assertLessEqual(int(calls[1]["observed_ns"]), int(cleanup["original_cleanup_end_ns"]))
            retained = json.loads((records / "first-init-owner-failures.json").read_bytes())
            self.assertFalse(retained["authority_enabled"])
            self.assertEqual(len(retained["failures"]), 1)
            self.assertEqual(production_raw["first_init_failed_diagnostics"], retained["failures"])
            self.assertEqual(retained["failures"][0]["original_cleanup_end_ns"], cleanup["original_cleanup_end_ns"])
            diagnostic = retained["failures"][0]
            self.assertEqual(diagnostic["status"], "publication-failed" if retention_collision else "retained")
            if retention_collision:
                self.assertIsNone(diagnostic["diagnostic"])
                self.assertEqual(diagnostic["diagnostic_publication_error_class"], "FileExistsError")
                self.assertEqual((records / "first-init-input-failed-diagnostic.json").read_bytes(), b"{\"schema\":\"cigar.synthetic-retention-collision.v1\",\"authority_enabled\":false}\n")
            self.assertEqual(diagnostic["transfer_failure_class"], "FileExistsError")
            self.assertEqual(diagnostic["input_publication_error_class"], "FileExistsError")
            self.assertFalse(diagnostic["authority_enabled"])
            self.assertFalse(diagnostic["work_retried"])
            attempt = diagnostic["input_record"]
            self.assertEqual(attempt["pid"], terminals[0]["pid"])
            self.assertEqual(attempt["birth"], checked[0]["birth"])
            self.assertEqual(attempt["accepted_bytes"], attempt["attempted_bytes"])
            self.assertGreater(attempt["accepted_bytes"], 0)
            self.assertTrue(attempt["flushed"])
            self.assertIsNone(attempt["error_class"])
            if not retention_collision:
                self.assertEqual(replay.read(diagnostic["diagnostic"], bridge.caller_deadline(None))["input_record"], attempt)
            self.assertEqual((records / "first-init-input.json").read_bytes(), b"{\"schema\":\"cigar.synthetic-publication-collision.v1\",\"authority_enabled\":false}\n")
            self.base.keep("first-init-translated-failure", {"owner_failures": self.base.bind(records / "first-init-owner-failures.json"),
                "original_ownership": self.base.bind(output / "actor-ownership.json"), "native_terminals": self.base.bind(terminals_path),
                "full256_qualified": False, "authority_enabled": False})
        elif bad_signature or foreign or expired or source_drift:
            self.assertFalse(store.exists())
            self.assertFalse((records / "first-init-input.json").exists())
            self.assertNotEqual(owned["actor_returncode"], 0)
            self.assertEqual(len(terminals), 0 if source_drift else 1)
            gate_error = json.loads((records / "original-gate-error.json").read_bytes())
            self.assertEqual(set(gate_error), {"schema", "phase", "error_class", "os_error", "errno", "child_pid", "observed_ns", "original_deadline_ns", "root_original_deadline_ns", "work_input_attempted", "authority_enabled"})
            self.assertEqual(gate_error["schema"], "cigar.first-init-original-gate-error.v1")
            self.assertEqual(gate_error["phase"], "open" if source_drift else "admit")
            self.assertEqual(gate_error["child_pid"], None if source_drift else terminals[0]["pid"])
            self.assertFalse(gate_error["work_input_attempted"])
            self.assertFalse(gate_error["authority_enabled"])
            self.assertGreater(int(gate_error["observed_ns"]), 0)
            self.assertTrue(gate_error["errno"] is None or type(gate_error["errno"]) is int)
            if bad_signature:
                self.assertTrue(any(isinstance(error, bridge.OwnedFailure) for error in route.errors))
        else:
            self.assertFalse((records / "original-gate-error.json").exists())
            self.assertEqual(owned["actor_returncode"], 0)
            self.assertEqual(len(terminals), 1)
            self.assertEqual(terminals[0]["argv"], route.bootstrap["worker_command"])
            self.assertEqual(len(checked), 1)
            self.assertEqual(len(route.exchanges), 2)
            self.assertTrue((store / "broker.sqlite3").exists())
            attempt = replay.read(self.base.bind(records / "first-init-input.json"), bridge.caller_deadline(None))
            admission = replay.read(attempt["admission"], bridge.caller_deadline(None))
            request = admission["public"]["request"]
            self.assertEqual(attempt["pid"], request["child"]["pid"])
            self.assertEqual(attempt["birth"], request["child"]["birth"])
            self.assertTrue(attempt["flushed"])
            self.assertEqual(attempt["accepted_bytes"], attempt["attempted_bytes"])
            self.assertLessEqual(int(admission["verified_ns"]), int(attempt["started_ns"]))
            self.assertLessEqual(int(attempt["started_ns"]), int(attempt["finished_ns"]))
            self.assertLess(int(attempt["finished_ns"]), int(admission["original_deadline_ns"]))
            self.assertEqual(terminals[0]["pid"], attempt["pid"])
        return owned, owner

    def test_actual_released014_sdk_init_waits_for_root_release(self) -> None:
        self.actual("reference")

    def test_actual_candidate_sdk_init_waits_for_root_release(self) -> None:
        self.actual("candidate")

    def test_actual_released014_signature_refusal_withholds_init(self) -> None:
        self.actual("reference", bad_signature=True)

    def test_actual_candidate_signature_refusal_withholds_init(self) -> None:
        self.actual("candidate", bad_signature=True)

    def test_actual_foreign_parent_withholds_owned_worker_init(self) -> None:
        self.actual("reference", foreign=True)

    def test_actual_expired_original_window_withholds_init(self) -> None:
        self.actual("candidate", expired=True)

    def test_actual_source_pin_refusal_creates_no_native_child(self) -> None:
        self.actual("reference", source_drift=True)

    def test_actual_released014_sdk_translation_retains_original_input_failure(self) -> None:
        self.actual("reference", publication_collision=True, retention_collision=True)

    def test_actual_candidate_sdk_translation_retains_original_input_failure(self) -> None:
        self.actual("candidate", publication_collision=True)


    def test_actual_released014_production_factory_gates_both_reopens(self) -> None:
        self.actual("reference", reopens=True)

    def test_actual_candidate_production_factory_gates_both_reopens(self) -> None:
        self.actual("candidate", reopens=True)

    def test_actual_released014_maintenance_refusal_withholds_reopen_init(self) -> None:
        self.actual("reference", reopens=True, reopen_refusal="native-maintenance")

    def test_actual_candidate_final_refusal_withholds_reopen_init(self) -> None:
        self.actual("candidate", reopens=True, reopen_refusal="native-final")


class FirstInitStreamBoundaryTests(unittest.TestCase):
    """Actual same-pipe transfer diagnostics, not signed-work qualification."""
    def setUp(self) -> None:
        retained = os.environ.get("CIGAR_PROVIDER_BRIDGE_RECORDS")
        if retained is not None:
            self.root = Path(retained) / self._testMethodName
            self.root.mkdir(mode=0o700)
        else:
            temporary = tempfile.TemporaryDirectory(prefix="cigar-first-init-pipe-")
            self.addCleanup(temporary.cleanup)
            self.root = Path(temporary.name).resolve()
        self.children: list[subprocess.Popen[bytes]] = []
        self.addCleanup(self.dispose)

    def dispose(self) -> None:
        end = time.monotonic() + 5
        rows: list[dict[str, Any]] = []
        errors: list[str] = []
        for child in self.children:
            try:
                if child.returncode is None:
                    state = os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                    if state is None:
                        child.kill()
                    elif state.si_pid != child.pid:
                        raise ValueError("OriginalPipeChildReservationChanged")
                    child.wait(timeout=max(0, end - time.monotonic()))
                for stream in (child.stdin, child.stdout, child.stderr):
                    if stream is not None:
                        stream.close()
            except BaseException as error:
                errors.append(type(error).__name__)
            rows.append({"pid": child.pid, "returncode": child.returncode,
                         "streams_closed": all(stream is None or stream.closed for stream in (child.stdin, child.stdout, child.stderr))})
        with os.fdopen(os.open(self.root / "native-terminals.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as stream:
            json.dump({"children": rows, "cleanup_errors": errors, "signed_work_qualified": False}, stream)
        self.assertFalse(errors)

    def child(self, program: str) -> subprocess.Popen[bytes]:
        child = subprocess.Popen([kernel_python_executable(), "-I", "-B", "-c", program],
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.children.append(child)
        self.assertIsNotNone(child.stdin)
        return child

    def stream(self, child: subprocess.Popen[bytes], end: float) -> first.FirstInitStream:
        path = self.root / "synthetic-admission.json"
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as output:
            output.write(b'{"synthetic_pipe_diagnostic":true}\n')
        row = {"original_deadline_ns": str(int(end * 10**9)), "verified_ns": str(time.monotonic_ns()),
               "child": {"birth": process_observation.ProcessObserver().birth(child.pid)},
               "record": {"path": str(path), "bytes": path.stat().st_size,
                          "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}}
        return first.FirstInitStream(child.stdin, child, row, self.root / "first-init-input.json")

    def keep_attempt(self, wrapper: first.FirstInitStream) -> None:
        with os.fdopen(os.open(self.root / "pipe-attempt.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as stream:
            json.dump({"record": wrapper.record, "latched_primary_class": None if wrapper.transfer_failure is None else type(wrapper.transfer_failure).__name__,
                       "failure_diagnostic": wrapper.failure_diagnostic,
                       "synthetic_pipe_diagnostic": True, "signed_work_qualified": False}, stream)

    def test_actual_full_pipe_deadline_latches_without_buffering(self) -> None:
        child = self.child("import time;time.sleep(5)")
        assert child.stdin is not None
        descriptor = child.stdin.fileno()
        os.set_blocking(descriptor, False)
        filled = 0
        try:
            while True:
                filled += os.write(descriptor, b"x" * 65536)
        except BlockingIOError:
            pass
        finally:
            os.set_blocking(descriptor, True)
        self.assertGreater(filled, 0)
        wrapper = self.stream(child, time.monotonic() + 0.2)
        try:
            with self.assertRaises(ValueError) as refused:
                wrapper.write(b"withheld first frame\n")
            self.assertIs(wrapper.transfer_failure, refused.exception)
            assert wrapper.record is not None
            self.assertEqual(wrapper.record["accepted_bytes"], 0)
            self.assertFalse(wrapper.record["buffered_first_bytes"])
            self.assertTrue(wrapper.record["delivery_uncertain"])
            self.assertTrue(os.get_blocking(descriptor))
            before = dict(wrapper.record)
            for operation in (wrapper.flush, lambda: wrapper.write(b"retry\n")):
                with self.assertRaises(ValueError) as latched:
                    operation()
                self.assertIs(latched.exception, refused.exception)
            self.assertEqual(wrapper.record, before)
        finally:
            self.keep_attempt(wrapper)

    def test_actual_partial_pipe_deadline_retains_real_accepted_count(self) -> None:
        child = self.child("import time;time.sleep(5)")
        assert child.stdin is not None
        wrapper = self.stream(child, time.monotonic() + 0.2)
        body = b"x" * (2 * 1024 * 1024) + b"\n"
        try:
            with self.assertRaises(ValueError) as refused:
                wrapper.write(body)
            self.assertIs(wrapper.transfer_failure, refused.exception)
            assert wrapper.record is not None
            self.assertGreater(wrapper.record["accepted_bytes"], 0)
            self.assertLess(wrapper.record["accepted_bytes"], len(body))
            self.assertEqual(wrapper.record["attempted_bytes"], len(body))
            self.assertFalse(wrapper.record["flushed"])
            self.assertFalse(wrapper.record["buffered_first_bytes"])
            self.assertTrue(wrapper.record["delivery_uncertain"])
            self.assertTrue(os.get_blocking(child.stdin.fileno()))
            with self.assertRaises(ValueError) as latched:
                wrapper.flush()
            self.assertIs(latched.exception, refused.exception)
        finally:
            self.keep_attempt(wrapper)

    def test_actual_large_first_frame_reaches_original_reader_exactly(self) -> None:
        child = self.child("import sys;value=sys.stdin.buffer.readline();print(len(value),flush=True)")
        assert child.stdin is not None
        end = time.monotonic() + 5
        wrapper = self.stream(child, end)
        body = b"x" * (256 * 1024) + b"\n"
        try:
            self.assertEqual(wrapper.write(body), len(body))
            wrapper.flush()
            assert child.stdout is not None
            with selectors.DefaultSelector() as selected:
                selected.register(child.stdout, selectors.EVENT_READ)
                self.assertTrue(selected.select(max(0, end - time.monotonic())))
                self.assertEqual(os.read(child.stdout.fileno(), 64), str(len(body)).encode() + b"\n")
            child.wait(timeout=max(0, end - time.monotonic()))
            self.assertEqual(child.returncode, 0)
            assert wrapper.record is not None
            self.assertTrue(wrapper.record["flushed"])
            self.assertFalse(wrapper.record["delivery_uncertain"])
            self.assertTrue(os.get_blocking(child.stdin.fileno()))
            self.assertLess(int(wrapper.record["last_write_finished_ns"]), int(wrapper.admission["original_deadline_ns"]))
        finally:
            self.keep_attempt(wrapper)

    def test_actual_delivered_pipe_publication_collision_latches_without_extra_input(self) -> None:
        child = self.child("import sys,hashlib;body=sys.stdin.buffer.read();print(str(len(body))+'|'+hashlib.sha256(body).hexdigest(),flush=True)")
        assert child.stdin is not None and child.stdout is not None
        end = time.monotonic() + 5
        wrapper = self.stream(child, end)
        collision = b"{\"schema\":\"cigar.synthetic-pipe-publication-collision.v1\",\"authority_enabled\":false}\n"
        with os.fdopen(os.open(wrapper.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as stream:
            stream.write(collision)
        body = b"actual first frame\n"
        try:
            self.assertEqual(wrapper.write(body), len(body))
            with self.assertRaises(FileExistsError) as refused:
                wrapper.flush()
            cleanup_end = time.monotonic() + 5
            self.assertIs(wrapper.transfer_failure, refused.exception)
            assert wrapper.record is not None
            self.assertEqual(wrapper.record["accepted_bytes"], len(body))
            self.assertTrue(wrapper.record["flushed"])
            self.assertIsNone(wrapper.record["error_class"])
            self.assertIs(getattr(refused.exception, "first_init_input_record"), wrapper.record)
            before = dict(wrapper.record)
            for operation in (wrapper.flush, lambda: wrapper.write(b"forbidden retry\n")):
                with self.assertRaises(FileExistsError) as latched:
                    operation()
                self.assertIs(latched.exception, refused.exception)
            wrapper.close()
            with selectors.DefaultSelector() as selected:
                selected.register(child.stdout, selectors.EVENT_READ)
                self.assertTrue(selected.select(max(0, cleanup_end - time.monotonic())))
                self.assertEqual(child.stdout.readline(256), (str(len(body)) + "|" + hashlib.sha256(body).hexdigest() + "\n").encode())
            child.wait(timeout=max(0, cleanup_end - time.monotonic()))
            self.assertEqual(child.returncode, 0)
            retained = wrapper.retain_failure(original_cleanup_end=cleanup_end)
            assert retained is not None
            self.assertEqual(retained["status"], "retained")
            self.assertEqual(retained["input_record"], before)
            self.assertEqual(wrapper.record, before)
            self.assertIs(wrapper.retain_failure(original_cleanup_end=cleanup_end), retained)
            self.assertEqual(wrapper.path.read_bytes(), collision)
            self.assertEqual(replay.read(retained["diagnostic"], bridge.caller_deadline(None))["input_record"], before)
        finally:
            self.keep_attempt(wrapper)

    def test_actual_broken_pipe_primary_survives_publication_collision(self) -> None:
        child = self.child("import os,time;os.close(0);print('closed',flush=True);time.sleep(5)")
        assert child.stdin is not None and child.stdout is not None
        end = time.monotonic() + 5
        with selectors.DefaultSelector() as selected:
            selected.register(child.stdout, selectors.EVENT_READ)
            self.assertTrue(selected.select(max(0, end - time.monotonic())))
            self.assertEqual(child.stdout.readline(64), b"closed\n")
        wrapper = self.stream(child, end)
        with os.fdopen(os.open(wrapper.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as stream:
            stream.write(b"{\"schema\":\"cigar.synthetic-pipe-secondary-collision.v1\",\"authority_enabled\":false}\n")
        try:
            with self.assertRaises(BrokenPipeError) as refused:
                wrapper.write(b"actual refused frame\n")
            self.assertIs(wrapper.transfer_failure, refused.exception)
            self.assertIsInstance(wrapper.publication_failure, FileExistsError)
            self.assertEqual(getattr(refused.exception, "first_init_publication_error_class"), "FileExistsError")
            assert wrapper.record is not None
            self.assertEqual(wrapper.record["accepted_bytes"], 0)
            self.assertEqual(wrapper.record["error_class"], "BrokenPipeError")
            self.assertFalse(wrapper.record["flushed"])
            self.assertTrue(wrapper.record["delivery_uncertain"])
            with self.assertRaises(BrokenPipeError) as latched:
                wrapper.flush()
            self.assertIs(latched.exception, refused.exception)
            cleanup_end = time.monotonic() + 5
            failed_path = wrapper.path.with_name(wrapper.path.stem + "-failed-diagnostic.json")
            with os.fdopen(os.open(failed_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as stream:
                stream.write(b"{\"schema\":\"cigar.synthetic-pipe-retention-collision.v1\",\"authority_enabled\":false}\n")
            retained = wrapper.retain_failure(original_cleanup_end=cleanup_end)
            assert retained is not None
            self.assertEqual(retained["status"], "publication-failed")
            self.assertIsNone(retained["diagnostic"])
            self.assertEqual(retained["diagnostic_publication_error_class"], "FileExistsError")
            self.assertIs(wrapper.transfer_failure, refused.exception)
            self.assertIs(wrapper.retain_failure(original_cleanup_end=cleanup_end), retained)
            self.assertEqual(failed_path.read_bytes(), b"{\"schema\":\"cigar.synthetic-pipe-retention-collision.v1\",\"authority_enabled\":false}\n")
            self.assertEqual(retained["transfer_failure_class"], "BrokenPipeError")
            self.assertEqual(retained["input_publication_error_class"], "FileExistsError")
            self.assertEqual(retained["input_record"], wrapper.record)
        finally:
            self.keep_attempt(wrapper)

    def test_resource_control_forwards_exact_original_await_end(self) -> None:
        control = resource_controls.ResourceClient.__new__(resource_controls.ResourceClient)
        control.failure = None
        control.lock = threading.Lock()
        control.serial = 0
        control.directory = self.root
        control.private_controls = True
        control.ready = {}
        end = time.monotonic() + 5
        observed: list[float | None] = []
        def awaited(path: Path, timeout: float, *, original_deadline: float | None = None) -> dict[str, Any]:
            observed.append(original_deadline)
            self.assertGreater(timeout, 0)
            self.assertLessEqual(timeout, 5)
            return {"original_end": original_deadline}
        with patch.object(control, "_await", awaited):
            result = control.request({"operation": "stop"}, deadline=end)
        self.assertEqual(observed, [end])
        self.assertEqual(result["original_end"], end)
