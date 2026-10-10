"""Equal-operation isolated allocation diagnosis, never release endurance."""
import sys,json,pathlib,subprocess,time,hashlib,signal,os
S=pathlib.Path(__file__).resolve().parent
P=json.loads((S/"plan.json").read_bytes())
sys.path.insert(0,P["python_sdk"])
sys.path.insert(0,str(S/"harness"))
import cigar_sdk
from cigar_sdk import LocalContextBroker
from broker_load import fixture,PROVENANCE
assert pathlib.Path(cigar_sdk.__file__).resolve().parent==pathlib.Path(P["python_sdk"])/"cigar_sdk"
def stable():
 for v in P["inputs"]:
  path=pathlib.Path(v["path"])
  assert path.is_file() and not path.is_symlink(),str(path)
  with path.open("rb") as h:sha=hashlib.file_digest(h,"sha256").hexdigest()
  assert path.stat().st_size==v["bytes"] and sha==v["sha256"],str(path)
stable()
def expire(*_):raise TimeoutError("OriginalDiagnosticDeadline")
signal.signal(signal.SIGALRM,expire);signal.alarm(P["driver_alarm_seconds"])
r={"schema":"cigar.installed-node-allocation-diagnostic.v1","passed":False,"release_qualified":False,"forced_gc":False,"profiler":False,"root_cause_confirmed":False,"arms":[]}
proc=None
try:
 corpus=fixture(json.loads((S/"harness/broker_load.v1.json").read_bytes()),12)
 assert sum(map(len,corpus["documents"].values()))==1284
 for variant in P["order"]:
  out=S/variant;out.mkdir()
  record={"variant":variant,"observations":[],"cleanup_complete":False};r["arms"].append(record)
  with LocalContextBroker("allocation-diagnostic",worker_path=pathlib.Path(P["worker"])) as broker:
   for source,documents in corpus["documents"].items():
    broker.replace_source(source,broker.source_revision(source),documents,PROVENANCE)
   agent=corpus["agents"][0]
   initial={**agent,"phase_cycles":P["phase_cycles"],"sample_every":P["sample_every"],"connection":broker.grant(agent["view"]).export()}
   env={"PATH":"/usr/bin:/bin","LANG":"C","LC_ALL":"C","PYTHONDONTWRITEBYTECODE":"1","TMPDIR":str(S/"tmp")}
   with (out/"stderr.log").open("xb") as err:
    proc=subprocess.Popen([P["node"],str(S/"allocation-actor.mjs"),P["sdks"][variant],str(out)],env=env,
      stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=err,text=True)
    record["pid"]=proc.pid
    def exchange(value):
     body=json.dumps(value)+"\n"
     assert len(body.encode())<=4*1024**2
     proc.stdin.write(body);proc.stdin.flush()
     line=proc.stdout.readline(65537)
     assert line.endswith("\n") and len(line.encode())<=65536,"BoundedObservationRequired"
     return json.loads(line)
    proc.stdin.write(json.dumps(initial)+"\n");proc.stdin.flush()
    initial=None
    ready=json.loads(proc.stdout.readline(65537))
    assert ready["status"]=="ready" and ready["pid"]==proc.pid and ready["runtime"]=="v24.19.0"
    record["ready"]=ready
    for count in P["phase_cycles"]:
     observation=exchange({"op":"phase","count":count})
     assert observation["status"]=="ok"
     record["observations"].append(observation)
     assert (out/"stderr.log").stat().st_size<=1024**2
     print(json.dumps({"variant":variant,"cycles":observation["cycles"],"rss_MiB":round(observation["sample"]["memory_bytes"]["rss"]/1048576,2),"heap_MiB":round(observation["sample"]["memory_bytes"]["heapUsed"]/1048576,2)}),flush=True)
    closed=exchange({"op":"close"});assert closed["status"]=="closed" and closed["cycles"]==sum(P["phase_cycles"])
    record["closed"]=closed
    proc.stdin.close();proc.stdout.close();proc.wait(timeout=5)
    assert proc.returncode==0
    record["returncode"]=proc.returncode;record["cleanup_complete"]=True;proc=None
   record["worker_pid"]=broker._process.pid
   record["worker_cleanup_started_ns"]=time.monotonic_ns()
   record["worker_cleanup_original_end_ns"]=record["worker_cleanup_started_ns"]+5_000_000_000
  assert broker.cleanup_complete
  record["broker_cleanup_complete"]=broker.cleanup_complete
  record["worker_returncode"]=broker._process.returncode
  assert sys.platform=="darwin", "RegisteredDarwinShutdownContractRequired"
  record["worker_termination"]="forced-SIGKILL-by-broker-close"
  record["worker_reaped"]=broker._process.returncode is not None
  record["worker_io_thread_alive"]=broker._thread.is_alive()
  record["worker_owned_pipe_closed"]={name:None if getattr(broker._process,name) is None else getattr(broker._process,name).closed for name in ("stdin","stdout","stderr")}
  record["worker_cleanup_finished_ns"]=time.monotonic_ns()
  assert record["worker_cleanup_finished_ns"]<=record["worker_cleanup_original_end_ns"], "OriginalWorkerCleanupDeadline"
  assert broker._process.returncode==-signal.SIGKILL, "ExpectedForcedWorkerTerminationRequired"
  assert record["worker_reaped"] and not record["worker_io_thread_alive"] and all(value is None or value is True for value in record["worker_owned_pipe_closed"].values()), "OwnedWorkerCleanupIncomplete"
 stable();r.update(passed=True,inputs_stable=True)
except BaseException as e:
 r.update(error_class=type(e).__name__,error_message=str(e));raise
finally:
 if proc is not None:
  if proc.returncode is None:proc.kill()
  proc.wait(timeout=5)
  for h in [proc.stdin,proc.stdout]:
   if h is not None:h.close()
  r["failed_actor_reaped"]=proc.returncode is not None
 signal.alarm(0)
 with (S/"result.json").open("x") as h:json.dump(r,h,indent=2)
 print(json.dumps({"passed":r["passed"],"release_qualified":False,"arms":len(r["arms"]),"root_cause_confirmed":False}),flush=True)
