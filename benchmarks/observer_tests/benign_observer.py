"""Benign SDK-free transport fixture, explicitly not an acceptance provider."""
import hashlib
import os
from pathlib import Path
import sys
import time
SOURCE_ROOT = Path(os.environ.get('CIGAR_OBSERVER_SOURCE_ROOT', str(Path(__file__).resolve().parents[2] / 'tools')))
HARNESS_ROOT = Path(os.environ.get('CIGAR_OBSERVER_HARNESS_ROOT', str(Path(__file__).resolve().parents[1])))

def _load_dependencies():
    sys.path.insert(0, str(HARNESS_ROOT))
    sys.path.insert(0, str(SOURCE_ROOT))
    from compact_workflow_observer import Frames, PROFILE, encoded, serve
    from durable_acceptance_controller import finish_protocol_gate, wait_protocol_gate
    from compact_workflow_control import config, control
    return (Frames, PROFILE, encoded, serve, finish_protocol_gate, wait_protocol_gate, config, control)
(Frames, PROFILE, encoded, serve, finish_protocol_gate, wait_protocol_gate, config, control) = _load_dependencies()
gate = wait_protocol_gate(Path(sys.argv[2]), development_observer=True)
mode = os.environ.get('CIGAR_SYNTHETIC_OBSERVER_MODE', 'production')
identity = {'pid': os.getpid(), 'parent_pid': os.getppid(), 'birth_id': gate['identity']['birth_id']}
frames = Frames(sys.stdin.fileno(), sys.stdout.fileno())

def fresh(request):
    config(Path(request['config']), request['config_sha256'])

def dispatch(request):
    if mode == 'delayed-extra':
        with (Path(gate['config']).parent / 'fixture-dispatch.jsonl').open('ab') as stream:
            stream.write(b'request\n')
    if mode == 'slow':
        time.sleep(1)
    if mode == 'huge':
        return {'body': 'x' * (4 * 1024 ** 2)}
    return control(request, observer=True)
if mode == 'delayed-extra':

    class ExtraFrames(Frames):

        def write(self, raw, at):
            super().write(raw, at)
            if b'"kind":"response"' in raw:
                time.sleep(0.05)
                os.write(self.outgoing, b'{}\n')
    frames.close()
    frames = ExtraFrames(sys.stdin.fileno(), sys.stdout.fileno())
try:
    if mode in ('bad-ready', 'eof', 'overflow', 'wrong-nonce', 'bool-serial'):
        ready = {'schema': PROFILE, 'kind': 'ready', **identity}
        if mode == 'bad-ready':
            ready['birth_id'] = '0' * 64
        frames.write(encoded(ready), time.monotonic() + 5)
        if mode == 'eof':
            frames.read(time.monotonic() + 5)
        elif mode == 'bad-ready':
            # Keep the original process observable until the parent rejects
            # the identity and terminates it. An early exit races the sampler.
            frames.read(time.monotonic() + 5)
            raise AssertionError("Unexpected work after rejected identity")
        elif mode == 'overflow':
            os.set_blocking(sys.stdout.fileno(), True)
            raw = frames.read(time.monotonic() + 5)
            assert raw
            for _ in range(65):
                os.write(sys.stdout.fileno(), b'x' * 65536)
        else:
            import json
            raw = frames.read(time.monotonic() + 5)
            request = json.loads(raw)
            reply = {'schema': PROFILE, 'kind': 'response', 'serial': request['serial'], 'nonce': '0' * 64, 'request_sha256': hashlib.sha256(raw).hexdigest(), **identity, 'body': {}}
            if mode == 'bool-serial':
                reply['serial'] = False
                reply['nonce'] = request['nonce']
            frames.write(encoded(reply), time.monotonic() + 5)
    else:
        serve(frames, identity, dispatch, fresh, lambda : finish_protocol_gate(gate), {'config': gate['config'], 'config_sha256': gate['config_sha256']})
finally:
    frames.close()
