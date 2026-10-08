"""Prepare only synthetic SDK-free Node-client metadata; no monitor/SDK/native."""
import json
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
from fixture_support import fixture
value,path,digest,resources=fixture(Path(sys.argv[1]),control=Path(__file__).resolve().parent/"benign_observer.py",start_resources=False)
assert resources is None
print(json.dumps({"value":value,"path":str(path),"digest":digest}))
