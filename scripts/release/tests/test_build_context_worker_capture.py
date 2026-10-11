"""Exact AST function extraction: no builder/native/SDK imports."""
from pathlib import Path
import ast,hashlib,json,math,os,signal,subprocess,sys,tempfile,threading,time,unittest
SOURCE=Path(os.environ.get('NATIVE_BUILDER_TEST_SOURCE',str(Path(__file__).resolve().parents[1]/'build_context_worker.py')))
_DEFAULT_EVIDENCE=None
if 'SYNTHETIC_EVIDENCE' in os.environ:
    EVIDENCE=Path(os.environ['SYNTHETIC_EVIDENCE'])
else:
    _DEFAULT_EVIDENCE=tempfile.TemporaryDirectory(prefix='native-capture-tests-')
    EVIDENCE=Path(_DEFAULT_EVIDENCE.name)
tree=ast.parse(SOURCE.read_text());nodes=[]
for node in tree.body:
    if isinstance(node,ast.FunctionDef) and node.name=='run_bounded_command':nodes.append(node)
    if isinstance(node,ast.Assign) and any(isinstance(t,ast.Name) and t.id in {'COMMAND_CAPTURE_LIMIT','RETAINED_COMMAND_OWNERS'} for t in node.targets):nodes.append(node)
namespace=dict(Path=Path,math=math,hashlib=hashlib,subprocess=subprocess,time=time,threading=threading,canonical_json_bytes=lambda row:(json.dumps(row,sort_keys=True)+'\n').encode())
exec(compile(ast.Module(body=nodes,type_ignores=[]),str(SOURCE),'exec'),namespace)
run=namespace['run_bounded_command']
class CaptureTests(unittest.TestCase):
    def invoke(self,code,**kwargs):
        temporary=tempfile.TemporaryDirectory(dir=EVIDENCE);self.addCleanup(temporary.cleanup);logs=Path(temporary.name)
        out,row=run([sys.executable,'-I','-B','-c',code],cwd=logs,env={'PATH':'/usr/bin:/bin'},logs=logs,name='synthetic',timeout=1,**kwargs)
        stored=json.loads((logs/'synthetic.receipt.json').read_bytes());self.assertEqual(stored,row)
        for index,suffix in enumerate(['stdout','stderr']):
            body=(logs/('synthetic.'+suffix)).read_bytes();self.assertEqual(len(body),row['captured_bytes'][index]);self.assertEqual(hashlib.sha256(body).hexdigest(),row[suffix+'_sha256'])
        return out,row,logs
    def test_simultaneous_stdout_stderr(self):
        out,row,_=self.invoke('import os,threading; t=threading.Thread(target=lambda:os.write(2,b"e"*131072));t.start();os.write(1,b"o"*131072);t.join()')
        self.assertEqual(out,b'o'*131072);self.assertIsNone(row['primary_error']);self.assertTrue(row['cleanup_complete']);self.assertEqual(row['captured_bytes'],[131072,131072])
    def test_stdout_overflow(self):
        out,row,_=self.invoke('import os,time;os.write(1,b"x"*65536);time.sleep(10)',stdout_limit=100)
        self.assertEqual(len(out),100);self.assertEqual(row['primary_error'],'StdoutOverflow');self.assertTrue(row['cleanup_complete'])
    def test_stderr_overflow(self):
        _,row,_=self.invoke('import os,time;os.write(2,b"x"*65536);time.sleep(10)',stderr_limit=100)
        self.assertEqual(row['captured_bytes'][1],100);self.assertEqual(row['primary_error'],'StderrOverflow')
    def test_nonzero_terminal(self):
        _,row,_=self.invoke('raise SystemExit(7)');self.assertEqual(row['exit_code'],7);self.assertEqual(row['primary_error'],'CommandNonzero')
    def test_timeout_retains_primary(self):
        _,row,_=self.invoke('import time;time.sleep(10)');self.assertEqual(row['primary_error'],'TimeoutError');self.assertTrue(row['cleanup_complete'])
    def test_bytes_stdin_while_both_streams_flow(self):
        payload=b'a'*200000
        out,row,_=self.invoke('import sys,os;data=sys.stdin.buffer.read();os.write(2,b"err");sys.stdout.buffer.write(data)',input_bytes=payload)
        self.assertEqual(out,payload);self.assertTrue(row['cleanup_complete'])
    def test_descendant_held_pipes_explicitly_retained(self):
        # Child inherits test owner's group. Cleanup its exact synthetic PID, not a native group.
        temporary=tempfile.TemporaryDirectory(dir=EVIDENCE);self.addCleanup(temporary.cleanup);root=Path(temporary.name);pidfile=root/'pid'
        child='import time;time.sleep(20)'
        code='import subprocess,sys;from pathlib import Path;p=subprocess.Popen([sys.executable,"-I","-B","-c",'+repr(child)+']);Path('+repr(str(pidfile))+').write_text(str(p.pid))'
        try:
            _,row=run([sys.executable,'-I','-B','-c',code],cwd=root,env={'PATH':'/usr/bin:/bin'},logs=root,name='held',timeout=.2,cleanup_seconds=.3)
            self.assertEqual(row['primary_error'],'TimeoutError');self.assertFalse(row['cleanup_complete']);self.assertIn('RetainedPipeOwner',row['cleanup_errors']);self.assertTrue(namespace['RETAINED_COMMAND_OWNERS'])
        finally:
            if pidfile.exists():
                try:os.kill(int(pidfile.read_text()),signal.SIGKILL)
                except ProcessLookupError:pass
        end=time.monotonic()+2
        while namespace['RETAINED_COMMAND_OWNERS'] and time.monotonic()<end:time.sleep(.01)
        self.assertFalse(namespace['RETAINED_COMMAND_OWNERS'])
    def test_no_detached_process_group(self):
        out,row,_=self.invoke('import os;print(os.getpgrp())');self.assertEqual(int(out),os.getpgrp());self.assertTrue(row['inherited_process_group'])
    def test_exact_caps_admit(self):
        out,row,_=self.invoke('import os;os.write(1,b"x"*100);os.write(2,b"y"*100)',stdout_limit=100,stderr_limit=100)
        self.assertEqual(len(out),100);self.assertIsNone(row['primary_error'])
    def test_invalid_capture_profile_refuses_before_launch(self):
        with tempfile.TemporaryDirectory(dir=EVIDENCE) as t:
            root=Path(t)
            _,row=run([sys.executable,'-I','-B','-c','raise SystemExit(99)'],cwd=root,env={'PATH':'/usr/bin:/bin'},logs=root,name='invalid',stdout_limit=True)
            self.assertIsNone(row['exit_code']);self.assertEqual(row['primary_error'],'ValueError')
            self.assertFalse((root/'invalid.stdout').exists());self.assertFalse((root/'invalid.stderr').exists())
    def test_predecessor_accepts_five_mebibyte_stdout(self):
        before=Path(__file__).resolve().parent/'fixtures/build_context_worker_run_before.py'
        oldtree=ast.parse(before.read_text())
        original=next(node for node in ast.walk(oldtree) if isinstance(node,ast.FunctionDef) and node.name=='run')
        with tempfile.TemporaryDirectory(dir=EVIDENCE) as t:
            root=Path(t);logs=root/'logs';logs.mkdir()
            old=dict(ROOT=root,Path=Path,time=time,subprocess=subprocess,env={'PATH':'/usr/bin:/bin'},logs=logs,checks=[],output=root,
                     digest=lambda p:hashlib.sha256(p.read_bytes()).hexdigest(),canonical_json_bytes=namespace['canonical_json_bytes'],ReleaseError=RuntimeError)
            exec(compile(ast.Module(body=[original],type_ignores=[]),str(before),'exec'),old)
            out=old['run']('old-five-mib',[sys.executable,'-I','-B','-c','import os;os.write(1,b"x"*(5*1024*1024))'])
            self.assertEqual(len(out),5*1024*1024);self.assertEqual((logs/'old-five-mib.stdout').stat().st_size,len(out))
            # Persist old behavior receipt, without emitting captured payload.
            evidence=EVIDENCE
            (evidence/'predecessor-negative.stdout').write_bytes(out)
            (evidence/'predecessor-negative.json').write_bytes(namespace['canonical_json_bytes']({'accepted_bytes':len(out),'stdout_sha256':hashlib.sha256(out).hexdigest(),'exact_old_nested_run':True}))
    def test_partial_reader_startup_retains_failure_receipt(self):
        original=threading.Thread.start
        calls=[0]
        def fault(thread):
            calls[0]+=1
            if calls[0]==2:raise RuntimeError('synthetic startup failure')
            return original(thread)
        threading.Thread.start=fault
        try:
            _,row,_=self.invoke('import time;time.sleep(10)')
        finally:threading.Thread.start=original
        self.assertEqual(row['primary_error'],'RuntimeError');self.assertTrue(row['cleanup_complete']);self.assertFalse(namespace['RETAINED_COMMAND_OWNERS'])
    def test_writer_startup_failure_closes_unadopted_input(self):
        original=threading.Thread.start;calls=[0]
        def fault(thread):
            calls[0]+=1
            if calls[0]==3:raise RuntimeError('synthetic input startup failure')
            return original(thread)
        threading.Thread.start=fault
        try:_,row,_=self.invoke('import sys;sys.stdin.buffer.read()',input_bytes=b'input')
        finally:threading.Thread.start=original
        self.assertEqual(row['primary_error'],'RuntimeError');self.assertTrue(row['cleanup_complete']);self.assertFalse(namespace['RETAINED_COMMAND_OWNERS'])
    def test_real_input_short_writes_preserve_exact_bytes(self):
        original=subprocess.Popen
        class ShortInput:
            def __init__(self,stream):self.stream=stream
            def write(self,body):return self.stream.write(body[:3])
            def close(self):return self.stream.close()
            @property
            def closed(self):return self.stream.closed
        def spawn(*args,**kwargs):
            process=original(*args,**kwargs)
            if process.stdin is not None:process.stdin=ShortInput(process.stdin)
            return process
        subprocess.Popen=spawn
        try:out,row,_=self.invoke('import sys;sys.stdout.buffer.write(sys.stdin.buffer.read())',input_bytes=b'exact short write input'*100)
        finally:subprocess.Popen=original
        self.assertEqual(out,b'exact short write input'*100);self.assertIsNone(row['primary_error']);self.assertTrue(row['cleanup_complete'])
    def test_actual_output_short_writes_keep_log_digest_exact(self):
        original=Path.open
        class ShortLog:
            def __init__(self,stream):self.stream=stream
            def write(self,body):return self.stream.write(body[:3])
            def close(self):return self.stream.close()
            @property
            def closed(self):return self.stream.closed
        def open_log(path,*args,**kwargs):
            stream=original(path,*args,**kwargs)
            return ShortLog(stream) if path.name.endswith(('.stdout','.stderr')) and args and args[0]=='xb' else stream
        Path.open=open_log
        try:out,row,_=self.invoke('import os;os.write(1,b"out"*1000);os.write(2,b"err"*1000)')
        finally:Path.open=original
        self.assertEqual(out,b'out'*1000);self.assertEqual(row['captured_bytes'],[3000,3000]);self.assertIsNone(row['primary_error'])
    def test_final_registry_empty(self):
        self.assertFalse(namespace['RETAINED_COMMAND_OWNERS'])
if __name__=='__main__':unittest.main()
