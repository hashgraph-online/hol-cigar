"""One externally owned group; reusable only with explicit bounded inputs."""
from pathlib import Path
import json,os,selectors,signal,subprocess,time,tempfile
RETAINED=[]

def shared_failure(path,work_end,proposed):
    """Publish only a complete first-winner receipt; unreadable winners refuse."""
    path=Path(path);value=min(work_end+5_000_000_000,proposed)
    if type(work_end) is not int or type(proposed) is not int:raise ValueError('FailureBudgetType')
    body=(json.dumps({'work_end_ns':work_end,'failure_end_ns':value},sort_keys=True)+'\n').encode()
    fd,name=tempfile.mkstemp(prefix='.failure-budget-',dir=path.parent)
    try:
        with os.fdopen(fd,'wb') as f:f.write(body);f.flush()
        try:os.link(name,path)
        except FileExistsError:pass
    finally:os.unlink(name)
    # Never accept a partially published/foreign winner or choose a renewed end.
    with path.open('rb') as f:body=f.read(257)
    if len(body)>256:raise ValueError('FailureBudgetBound')
    row=json.loads(body)
    if type(row) is not dict or set(row)!= {'work_end_ns','failure_end_ns'} or type(row['work_end_ns']) is not int or row['work_end_ns']!=work_end or type(row['failure_end_ns']) is not int:raise ValueError('FailureBudgetIdentity')
    value=row['failure_end_ns']
    if value>work_end+5_000_000_000 or value>proposed:raise ValueError('FailureBudgetRenewal')
    return value


def group_disposition(group,end):
    """Only this owned PGID; direct observer inherits controller group."""
    if type(group) is not int or group<=1:raise ValueError('OwnedGroupIdentity')
    if time.monotonic_ns()>=end:raise TimeoutError('GroupObservationEnd')
    p=subprocess.Popen(['/bin/ps','-g',str(group),'-o','pid=,pgid=,uid=,stat='],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    RETAINED.append(p);sel=selectors.DefaultSelector();buffers=[bytearray(),bytearray()]
    for i,stream in enumerate((p.stdout,p.stderr)):
        os.set_blocking(stream.fileno(),False);sel.register(stream,selectors.EVENT_READ,i)
    try:
        while sel.get_map() or p.poll() is None:
            if time.monotonic_ns()>=end:raise TimeoutError('GroupObservationEnd')
            for key,_ in sel.select(min(.01,max(0,(end-time.monotonic_ns())/1e9))):
                data=os.read(key.fileobj.fileno(),4096)
                if not data:sel.unregister(key.fileobj);continue
                buffers[key.data].extend(data)
                if len(buffers[key.data])>(16384 if key.data==0 else 1024):raise ValueError('GroupObservationOverflow')
        rc=p.wait(timeout=max(.001,(end-time.monotonic_ns())/1e9))
        if buffers[1] or rc not in (0,1):raise ValueError('GroupObservationFailure')
        rows=[]
        for line in bytes(buffers[0]).decode('ascii').splitlines():
            fields=line.split()
            if len(fields)!=4:raise ValueError('GroupObservationSchema')
            pid,pgid,uid=map(int,fields[:3]);state=fields[3]
            if pid<=1 or pgid!=group or uid!=os.geteuid() or not state or not state[0].isalpha():raise ValueError('GroupObservationOwnership')
            rows.append({'pid':pid,'group':pgid,'uid':uid,'state':state})
        if len(rows)>64 or (rc==1 and rows):raise ValueError('GroupObservationSchema')
        return {'returncode':rc,'stdout_hex':bytes(buffers[0]).hex(),'stderr_hex':bytes(buffers[1]).hex(),'rows':rows,'running':any(not r['state'].startswith('Z') for r in rows),'observed_ns':time.monotonic_ns()}
    finally:
        if p.poll() is None:p.kill()
        try:p.wait(timeout=max(.001,(end-time.monotonic_ns())/1e9))
        finally:
            sel.close();p.stdout.close();p.stderr.close()
            if p.poll() is not None and p in RETAINED:RETAINED.remove(p)


def collect(command,root,started,end,*,env,stdout_limit=4194304,stderr_limit=4194304,monitor=None,borrowed_timer=False,group_journal=None):
    """All command descendants must inherit the command's single private group."""
    root=Path(root);process=None;selector=None;streams=[];logs=[];primary=None;secondary=[];failure_end=None;sizes=[0,0];code=None;group=None;dispositions=[]
    failure_path=root/'first-failure.json'
    previous=signal.getsignal(signal.SIGALRM)
    if signal.getitimer(signal.ITIMER_REAL)[0]!=0 and not borrowed_timer:raise ValueError('AlreadyArmedOwnerTimer')
    def check():
        if time.monotonic_ns()>=(failure_end if failure_end is not None else end):raise TimeoutError('OriginalNativeWindow')
    def alarm(*_):
        # A queued work alarm may arrive after cleanup has already latched.
        limit=failure_end if failure_end is not None else end
        remaining=(limit-time.monotonic_ns())/1e9
        if remaining>0:
            signal.setitimer(signal.ITIMER_REAL,remaining);return
        raise TimeoutError('OriginalNativeAlarm')
    def latch(error):
        nonlocal primary,failure_end
        first=primary is None
        if first:primary=type(error).__name__
        if failure_end is None:
            # Establish immutable cleanup end and replace work timer BEFORE IO.
            proposed=min(end+5_000_000_000,time.monotonic_ns()+5_000_000_000)
            failure_end=proposed
            signal.setitimer(signal.ITIMER_REAL,max(.000001,(failure_end-time.monotonic_ns())/1e9))
            try:failure_end=shared_failure(failure_path,end,proposed)
            except BaseException as exc:
                failure_end=min(proposed,end)
                secondary.append({'action':'failure-ledger','error':type(exc).__name__})
            signal.setitimer(signal.ITIMER_REAL,max(.000001,(failure_end-time.monotonic_ns())/1e9))
    def action(name,callback):
        try:check();callback();check()
        except BaseException as exc:latch(exc);secondary.append({'action':name,'error':type(exc).__name__})
    try:
        signal.signal(signal.SIGALRM,alarm);check();signal.setitimer(signal.ITIMER_REAL,(end-time.monotonic_ns())/1e9)
        for name in ('controller-stdout.log','controller-stderr.log'):
            f=(root/name).open('xb');logs.append(f);RETAINED.append(f);check()
        process=subprocess.Popen(command,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True)
        RETAINED.append(process);group=process.pid
        if group_journal is not None:
            with (Path(group_journal)/str(group)).open('x') as f:f.write(str(group)+'\n')
        streams=[process.stdout,process.stderr]
        RETAINED.extend(streams);check()
        selector=selectors.DefaultSelector();RETAINED.append(selector)
        for i,s in enumerate(streams):os.set_blocking(s.fileno(),False);selector.register(s,selectors.EVENT_READ,i)
        while selector.get_map() or process.poll() is None:
            check()
            if monitor is not None:monitor(end)
            for key,_ in selector.select(0.05):
                check();data=os.read(key.fileobj.fileno(),65536)
                if not data:selector.unregister(key.fileobj);continue
                i=key.data;sizes[i]+=len(data)
                if sizes[i]>(stdout_limit if i==0 else stderr_limit):raise ValueError('CaptureOverflow')
                logs[i].write(data);check()
        code=process.wait(timeout=max(.001,(end-time.monotonic_ns())/1e9));check()
        if code!=0:raise ValueError('OwnerNonzero')
    except BaseException as exc:latch(exc)
    finally:
        # Expiry at the first finally operation must latch before prechecked actions.
        try:check()
        except BaseException as exc:latch(exc)
        if process is not None:
            # Reap an already exited leader before scoped observation; this is
            # not a claim that adopted grandchildren have been reaped.
            process.poll()
            try:
                limit=failure_end if failure_end is not None else end
                before=group_disposition(group,limit);dispositions.append(before)
                if before['running']:
                    try:os.killpg(group,signal.SIGKILL)
                    except ProcessLookupError:pass
                    # A signal error is never erased by a later empty witness.
                    while True:
                        after=group_disposition(group,limit);dispositions.append(after)
                        if not after['running']:break
                        if time.monotonic_ns()>=limit:raise TimeoutError('GroupDispositionEnd')
                        time.sleep(min(.01,max(0,(limit-time.monotonic_ns())/1e9)))
            except BaseException as exc:
                latch(exc);secondary.append({'action':'owned-group-disposal','error':type(exc).__name__})
                # Failure to observe cannot prevent the emergency owned kill.
                try:os.killpg(group,signal.SIGKILL)
                except ProcessLookupError:pass
                except BaseException as e:secondary.append({'action':'owned-group-kill','error':type(e).__name__})
            def reap():
                nonlocal code
                code=process.wait(timeout=max(.001,((failure_end if failure_end is not None else end)-time.monotonic_ns())/1e9))
            action('leader-reap',reap)
        if selector is not None:action('selector-close',selector.close)
        for s in streams+logs:action('stream-close',s.close)
        # Timer/handler restoration is part of this same window; keep any error.
        if not borrowed_timer:action('timer-disable',lambda:signal.setitimer(signal.ITIMER_REAL,0))
        action('handler-restore',lambda:signal.signal(signal.SIGALRM,previous))
        for item in [process,selector,*streams,*logs]:
            if item is None:continue
            closed=(item is process and code is not None) or (item is selector and not item.get_map()) or (hasattr(item,'closed') and item.closed)
            if closed and item in RETAINED:RETAINED.remove(item)
    return dict(passed=primary is None and not secondary and code==0,primary_error=primary,cleanup_errors=secondary,original_started_ns=started,work_end_ns=end,
                first_failure_end_ns=failure_end,pid=None if process is None else process.pid,group=group,returncode=code,captured_bytes=sizes,
                streams_closed=all(s.closed for s in streams+logs),retained_owners=len(RETAINED),actual_terminal_ns=time.monotonic_ns(),group_dispositions=dispositions)
