"""Offline development SDK archives with durable command receipts; never publishes."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import selectors
import shutil
import signal
import subprocess
import tarfile
import time
import zipfile
from pathlib import Path
from typing import Any


class BuildError(ValueError):
    pass


def binding(path: Path) -> dict[str, str]:
    path = path.resolve(strict=True)
    if not path.is_file():
        raise BuildError("RegularFileRequired")
    return {"path": str(path), "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}


def check_binding(value: dict[str, str]) -> Path:
    if set(value) != {"path", "sha256"} or binding(Path(value["path"])) != value:
        raise BuildError("InputIdentity")
    return Path(value["path"])


def atomic_json(path: Path, value: Any) -> None:
    temporary = path.with_suffix(".temporary")
    with temporary.open("w") as output:
        json.dump(value, output, indent=2)
        output.write("\n")
        output.flush()
        os.fsync(output.fileno())
    temporary.replace(path)


class Commands:
    def __init__(self, output: Path, receipt: dict[str, Any]) -> None:
        self.output, self.receipt = output, receipt

    def save(self) -> None:
        atomic_json(self.output / "receipt.json", self.receipt)

    def run(self, name: str, argv: list[str], cwd: Path, *, timeout: float = 180, log_limit: int = 8 * 1024 * 1024) -> None:
        step: dict[str, Any] = {"name": name, "argv": argv, "cwd": str(cwd), "status": "starting"}
        self.receipt["commands"].append(step)
        self.save()
        process = None
        log = self.output / f"{name}.log"
        try:
            with log.open("xb") as stream:
                process = subprocess.Popen(argv, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                           start_new_session=True, env={"PATH": os.defpath, "UV_OFFLINE": "1",
                                                                      "NPM_CONFIG_UPDATE_NOTIFIER": "false"})
                step.update(status="running", pid=process.pid)
                self.save()
                assert process.stdout
                retained = 0
                deadline = time.monotonic() + timeout
                with selectors.DefaultSelector() as observer:
                    observer.register(process.stdout, selectors.EVENT_READ)
                    while observer.get_map():
                        if time.monotonic() >= deadline:
                            raise BuildError("CommandTimeout")
                        for key, _ in observer.select(0.05):
                            chunk = os.read(key.fd, 65536)
                            if not chunk:
                                observer.unregister(key.fileobj)
                                continue
                            allowed = min(len(chunk), log_limit - retained)
                            stream.write(chunk[:allowed])
                            retained += allowed
                            if allowed != len(chunk):
                                raise BuildError("LogLimit")
                code = process.wait(timeout=max(0.01, deadline - time.monotonic()))
                step.update(status="completed", exit_code=code)
                if code:
                    raise BuildError("CommandFailed")
        except BaseException as error:
            step.update(status="failed", error=type(error).__name__)
            raise
        finally:
            original_failed = step["status"] == "failed"
            cleanup_errors: list[str] = []
            try:
                if process is not None:
                    step.update(group_signal_sent=False, pgid=None, cleanup_complete=False)
                    # Do not poll here: it could reap the group leader before
                    # signaling. Its unreaped PID reserves this private PGID.
                    if process.returncode is None:
                        try:
                            group = os.getpgid(process.pid)
                            step["pgid"] = group
                            if group != process.pid:
                                cleanup_errors.append("PrivateProcessGroupRequired")
                            else:
                                os.killpg(group, signal.SIGKILL)
                                step["group_signal_sent"] = True
                        except ProcessLookupError:
                            # Darwin cannot query an exited, unreaped leader.
                            # Successful start_new_session established this
                            # private PGID; the unreaped owner still reserves it.
                            step["pgid"] = process.pid
                            step["pgid_witness"] = "private-launch-exited-owner"
                            try:
                                os.killpg(process.pid, signal.SIGKILL)
                                step["group_signal_sent"] = True
                            except ProcessLookupError:
                                step["group_already_gone"] = True
                            except OSError as error:
                                cleanup_errors.append(type(error).__name__)
                        except OSError as error:
                            cleanup_errors.append(type(error).__name__)
                    try:
                        step["exit_code"] = process.wait(timeout=5)
                        step["cleanup_complete"] = not cleanup_errors
                    except (OSError, subprocess.TimeoutExpired) as error:
                        cleanup_errors.append(type(error).__name__)
                    if process.stdout:
                        process.stdout.close()
                if log.exists():
                    step["log"] = binding(log)
            except Exception as error:
                cleanup_errors.append(type(error).__name__)
            finally:
                step["cleanup_errors"] = cleanup_errors
                if cleanup_errors:
                    step["cleanup_complete"] = False
                if cleanup_errors and not original_failed:
                    step.update(status="failed", error="CommandCleanupFailed")
                self.save()
            if cleanup_errors and not original_failed:
                raise BuildError("CommandCleanupFailed")


def nearest_lock(names: list[str], directory: str, filename: str) -> str:
    current = Path(directory)
    while True:
        candidate = str(current / filename)
        if candidate in names:
            return candidate
        if current == Path("."):
            raise BuildError("CommittedLockMissing")
        current = current.parent


def verify_archives(output: Path, receipt: dict[str, Any]) -> dict[str, Any]:
    stage = output / "stage"
    for name, digest in receipt["inputs"].items():
        path = stage / name
        if Path(name).is_absolute() or ".." in Path(name).parts or not path.resolve().is_relative_to(stage.resolve()):
            raise BuildError("InputTraversal")
        if binding(path)["sha256"] != digest:
            raise BuildError("FrozenInputChanged")
    wheels = list((output / "archives").glob("*.whl"))
    packs = list((output / "archives").glob("*.tgz"))
    if len(wheels) != 1 or len(packs) != 1:
        raise BuildError("ArchiveInventory")
    if any(step["status"] != "completed" or step.get("exit_code") != 0 for step in receipt["commands"]):
        raise BuildError("CommandOutcomeNotSuccessful")
    produced = receipt.get("produced_archives", {})
    expected = {str(wheels[0].resolve()), str(packs[0].resolve())}
    if {entry["path"] for entry in produced.values()} != expected:
        raise BuildError("UnboundArchive")
    for entry in produced.values():
        check_binding(entry)
    platform = receipt["config"]["platform"]
    worker = receipt["config"]["worker"]["sha256"]
    with zipfile.ZipFile(wheels[0]) as archive:
        for member in ("broker.py", "_json_frame.py"):
            if archive.read("cigar_sdk/" + member) != (stage / "sdk/python/src/cigar_sdk" / member).read_bytes():
                raise BuildError("PythonSourceMismatch")
        if hashlib.sha256(archive.read(f"cigar_sdk/_native/{platform}/cigar-context-worker")).hexdigest() != worker:
            raise BuildError("WorkerMismatch")
    with tarfile.open(packs[0]) as archive:
        for member in ("broker.js", "json-frame.js"):
            entry = archive.extractfile("package/dist/" + member)
            if entry is None or entry.read() != (stage / "sdk/typescript/dist" / member).read_bytes():
                raise BuildError("NodeSourceMismatch")
        entry = archive.extractfile(f"package/native/{platform}/cigar-context-worker")
        if entry is None or hashlib.sha256(entry.read()).hexdigest() != worker:
            raise BuildError("WorkerMismatch")
    return {"wheel": binding(wheels[0]), "npm": binding(packs[0])}


def build(config: dict[str, Any], output: Path) -> None:
    required = {"repo", "source_commit", "native_build_commit", "worker", "platform", "python", "node", "uv", "npm_cli"}
    if set(config) != required or os.name != "posix" or any(
        not re.fullmatch(r"[0-9a-f]{40}", config[key]) for key in ("source_commit", "native_build_commit")
    ):
        raise BuildError("DevelopmentConfig")
    repo = Path(config["repo"]).resolve(strict=True)
    if output.exists() or output.resolve().is_relative_to(repo):
        raise BuildError("ProtectedNewOutputRequired")
    tools = {key: check_binding(config[key]) for key in ("worker", "python", "node", "uv", "npm_cli")}
    output.mkdir(mode=0o700, parents=True)
    receipt: dict[str, Any] = {"schema": "cigar.development-archives.v1", "config": config, "commands": [],
                               "builder": binding(Path(__file__)),
                               "status": "running", "release_qualified": False}
    runner = Commands(output, receipt)
    try:
        names = subprocess.check_output(["git", "ls-tree", "-r", "--name-only", config["source_commit"]], cwd=repo, text=True).splitlines()
        locks = [nearest_lock(names, "sdk/typescript", "pnpm-lock.yaml"), nearest_lock(names, "sdk/python", "uv.lock")]
        runner.run("freeze", ["git", "archive", "--prefix=stage/", f"--output={output / 'source.tar'}", config["source_commit"],
                              "sdk/python", "sdk/typescript", "sdk/fixtures", "sdk/native-platforms.v1.json", *locks], repo)
        with tarfile.open(output / "source.tar") as archive:
            for member in archive:
                parts = member.name.split("/")
                if parts[0] != "stage" or any(
                    part in ("", ".", "..") or "\\" in part for part in parts
                ):
                    raise BuildError("SourceMemberPath")
                path = output.joinpath(*parts)
                if member.isdir():
                    path.mkdir(mode=0o700, parents=True, exist_ok=True)
                    continue
                if not member.isfile():
                    raise BuildError("SourceSpecialMember")
                path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                reader = archive.extractfile(member)
                if reader is None:
                    raise BuildError("SourceMemberUnreadable")
                with reader, path.open("xb") as writer:
                    shutil.copyfileobj(reader, writer)
        stage = output / "stage"
        if any((repo / name).read_bytes() != (stage / name).read_bytes() for name in locks):
            raise BuildError("CurrentToolLockMismatch")
        inventory = json.loads((stage / "sdk/native-platforms.v1.json").read_text())
        platform = next(item for item in inventory["platforms"] if item["id"] == config["platform"])
        if platform["executable"] != "cigar-context-worker":
            raise BuildError("POSIXDevelopmentTargetRequired")
        release = json.loads((stage / "sdk/python/src/cigar_sdk/release.json").read_text())
        manifest = {"target": platform["target"], "protocol": release["local_context_protocol"],
                    "core_version": release["local_context_core_version"], "sdk_release": release["local_context_core_version"],
                    "sha256": config["worker"]["sha256"], "source_commit": config["source_commit"],
                    "development_native_build_commit": config["native_build_commit"], "development_only": True}
        for name in ("sdk/python/src/cigar_sdk/_native", "sdk/typescript/native"):
            directory = stage / name / config["platform"]
            directory.mkdir(parents=True)
            shutil.copy2(tools["worker"], directory / platform["executable"])
            atomic_json(directory / "manifest.json", manifest)
        receipt["inputs"] = {str(path.relative_to(stage)): binding(path)["sha256"] for path in stage.rglob("*") if path.is_file()}
        receipt["locks"] = locks
        runner.save()
        package = (repo / "sdk/typescript/node_modules/typescript").resolve(strict=True)
        metadata = json.loads((package / "package.json").read_text())
        cli = (package / metadata["bin"]["tsc"]).resolve(strict=True)
        receipt["compiler_cli"] = binding(cli)
        resolver = package / "lib/getExePath.js"
        if resolver.exists():
            code = f"import get from {json.dumps(resolver.as_uri())}; console.log(get());"
            runner.run("compiler-identity", [str(tools["node"]), "--input-type=module", "--eval", code], repo)
            receipt["compiler_native"] = binding(Path((output / "compiler-identity.log").read_text().strip()))
        (stage / "sdk/typescript/node_modules").symlink_to(repo / "sdk/typescript/node_modules", target_is_directory=True)
        (output / "archives").mkdir()
        for name in ("user.conf", "global.conf"):
            (output / name).write_text("")
        runner.run("compile", [str(tools["node"]), str(cli), "-p", "tsconfig.json", "--inlineSources", "false"], stage / "sdk/typescript")
        runner.run("wheel", [str(tools["uv"]), "build", "--offline", "--wheel", "--python", str(tools["python"]),
                             "--out-dir", str(output / "archives")], stage / "sdk/python")
        runner.run("pack", [str(tools["node"]), str(tools["npm_cli"]), "pack", "--offline", "--ignore-scripts",
                            "--pack-destination", str(output / "archives"), "--cache", str(output / "npm-cache"),
                            "--userconfig", str(output / "user.conf"), "--globalconfig", str(output / "global.conf")], stage / "sdk/typescript")
        receipt["produced_archives"] = {path.name: binding(path) for path in (output / "archives").iterdir()
                                        if path.suffix in {".whl", ".tgz"}}
        runner.save()
        receipt["archives"] = verify_archives(output, receipt)
        receipt["status"] = "completed"
    except BaseException as error:
        receipt.update(status="failed", error=type(error).__name__)
        raise
    finally:
        runner.save()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--verify-existing", action="store_true")
    args = parser.parse_args()
    if args.verify_existing:
        receipt = json.loads((args.output / "receipt.json").read_text())
        if receipt["status"] == "running":
            raise BuildError("LiveBuildRefused")
        # Read-only continuation never retries tools or relabels a failed receipt.
        print(json.dumps({"archives": verify_archives(args.output, receipt),
                          "original_status": receipt["status"], "release_qualified": False}))
    elif args.config:
        build(json.loads(args.config.read_text()), args.output.resolve())
    else:
        parser.error("--config is required for a new build")


if __name__ == "__main__":
    main()
