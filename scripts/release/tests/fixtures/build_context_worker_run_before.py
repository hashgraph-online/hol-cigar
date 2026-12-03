"""Historical nested runner with its enclosing test-supplied bindings."""

import subprocess
import time
from pathlib import Path


def predecessor_runner(
    ROOT, env, logs, checks, output, digest, canonical_json_bytes, ReleaseError
):
    def run(
        name: str, command: list, *, cwd: Path = ROOT, input_bytes: bytes | None = None
    ) -> bytes:
        print(name, flush=True)
        started = time.monotonic()
        result = subprocess.run(
            [str(item) for item in command],
            cwd=cwd,
            env=env,
            input=input_bytes,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=1800,
        )
        stdout = logs / f"{name}.stdout"
        stderr = logs / f"{name}.stderr"
        stdout.write_bytes(result.stdout)
        stderr.write_bytes(result.stderr)
        checks.append(
            {
                "name": name,
                "argv": [str(item) for item in command],
                "exit_code": result.returncode,
                "elapsed_seconds": time.monotonic() - started,
                "stdout_sha256": digest(stdout),
                "stderr_sha256": digest(stderr),
            }
        )
        (output / "checks.json").write_bytes(canonical_json_bytes(checks))
        if result.returncode:
            raise ReleaseError(f"{name} failed; inspect {logs}")
        return result.stdout

    return run
