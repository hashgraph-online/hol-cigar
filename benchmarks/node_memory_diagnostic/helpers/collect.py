import pathlib,json,importlib.util,hashlib,sys
S=pathlib.Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location("bounded",S/"bounded.py");q=importlib.util.module_from_spec(spec);spec.loader.exec_module(q)
r={"schema":"cigar.allocation-outer-result.v1","passed":False,"release_qualified":False,"attempts":[]}
try:
 P=json.loads((S/"plan.json").read_bytes())
 env=q.clean_environment(S)
 q.run([sys.executable,"-I","-B",str(S/"run.py")],S,env,S/"run.log",r["attempts"],timeout=P["outer_child_deadline_seconds"])
 inner=json.loads((S/"result.json").read_bytes())
 assert inner["passed"] and len(inner["arms"])==2
 r.update(passed=True,result_sha256=hashlib.sha256((S/"result.json").read_bytes()).hexdigest())
finally:
 with (S/"outer-result.json").open("x") as h:json.dump(r,h,indent=2)
 print(json.dumps({"passed":r["passed"],"attempts":len(r["attempts"]),"release_qualified":False}))
