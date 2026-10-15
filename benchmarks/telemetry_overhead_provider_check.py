"""Real-provider functional contracts; synthetic events, no native workload."""

from __future__ import annotations

import multiprocessing.resource_tracker
import os
import signal
import sys
import time
from pathlib import Path


def main():
    # Root owns this command under the unchanged canonical30s/fixed5 owner.
    started = time.monotonic_ns()
    source, sdk_root, provider_root, output = map(Path, sys.argv[1:5])
    original_start, original_end = map(int, sys.argv[5:7])
    failure_ledger = Path(sys.argv[7])
    sys.path.insert(0, str(source))
    from telemetry_overhead import factory_file
    from telemetry_overhead_owner import shared_failure
    from telemetry_overhead_support import Budget, authenticate, own_identity, publish, read_json, require

    require(
        all(
            path.is_absolute() and len(str(path)) <= 4096
            for path in (source, sdk_root, provider_root, output, failure_ledger)
        )
    )
    active_row = None

    def first_failure(proposed):
        # Budget latched and armed this original cutoff BEFORE invoking callback.
        # Adopt/refuse any earlier canonical winner before diagnostic publication.
        existing = None
        try:
            failure_ledger.lstat()
        except FileNotFoundError:
            pass
        else:
            existing = read_json(failure_ledger, limit=256)
            require(type(existing) is dict and set(existing) == {"work_end_ns", "failure_end_ns"})
            require(type(existing["work_end_ns"]) is int and existing["work_end_ns"] == original_end)
            require(type(existing["failure_end_ns"]) is int and existing["failure_end_ns"] <= proposed)
            require(existing["failure_end_ns"] <= original_end + 5_000_000_000)
            proposed = existing["failure_end_ns"]
            budget.first["failure_end_ns"] = proposed
            signal.setitimer(signal.ITIMER_REAL, max(0.000001, (proposed - time.monotonic_ns()) / 1e9))
        budget.check()
        if output.is_dir():
            witness = {"step": "before-case", "frames": [], "source_point": "unknown"}
            if active_row is not None:
                witness = active_row.get("failure_witness", active_row.get("cleanup_failure_witness", witness))
            publish(
                output / "failure-source-witness.json",
                {
                    "schema": "cigar.telemetry-overhead.provider-source-failure.v1",
                    "witness": witness,
                    "case": None if active_row is None else active_row["case"],
                    "original_end_ns": original_end,
                    "failure_end_ns": proposed,
                    "earlier_winner_adopted": existing is not None,
                    "exception_text_retained": False,
                },
                limit=4096,
            )
        budget.check()
        # Only now may our canonical ledger notify the outer monitor.
        return proposed if existing is not None else shared_failure(failure_ledger, original_end, proposed)

    budget = Budget(original_start, original_end, first_failure)
    require(original_end - original_start == 30_000_000_000)
    budget.check()
    signal.signal(signal.SIGALRM, budget.alarm)
    signal.setitimer(signal.ITIMER_REAL, budget.seconds())
    from cigar_sdk import native_process
    from cigar_sdk.telemetry import LocalTelemetryBuffer
    from cigar_sdk.telemetry_isolation import IsolatedTelemetryExporter

    origins = {
        name: str(Path(module.__file__).resolve())
        for name, module in tuple(sys.modules.items())
        if name.startswith("cigar_sdk") and getattr(module, "__file__", None)
    }
    require(origins and all(Path(path).is_relative_to(sdk_root.resolve()) for path in origins.values()))
    require(not any(name.startswith("opentelemetry") for name in sys.modules))
    output.mkdir(mode=0o700)
    rows = []

    def wait(predicate):
        while True:
            budget.check()
            value = predicate()
            if value:
                return value
            time.sleep(0.01)

    def event(buffer):
        buffer.record(
            operation="compile", outcome="ok", dispatch="completed", total_ms=1, queue_us=2, service_us=3, pending=0
        )

    def aggregate_values(aggregate, count):
        metrics = {row["name"]: row for row in aggregate["metrics"]}
        expected = {
            "cigar.client.operations",
            "cigar.client.duration",
            "cigar.client.pending",
            "cigar.client.queue.duration",
            "cigar.client.service.duration",
        }
        require(len(metrics) == len(aggregate["metrics"]) and set(metrics) == expected)
        require(metrics["cigar.client.operations"]["value"] == count)
        for name, amount in (("duration", 1), ("pending", 0), ("queue.duration", 2), ("service.duration", 3)):
            metric = metrics["cigar.client." + name]
            require(metric["count"] == count and metric["sum"] == count * amount)

    def failure_witness(error, step):
        frames = []
        traceback = error.__traceback__
        roles = {
            "telemetry_overhead_provider_check.py": "functional-checker",
            "telemetry_overhead_support.py": "maintained-support",
            "telemetry_overhead.py": "maintained-coordinator",
            "telemetry_overhead_meter.py": "maintained-factory",
            "telemetry_isolation.py": "installed-isolation",
            "telemetry.py": "installed-buffer",
        }
        while traceback is not None and len(frames) < 16:
            frames.append(
                {
                    "file_role": roles.get(Path(traceback.tb_frame.f_code.co_filename).name, "other"),
                    "line": traceback.tb_lineno,
                }
            )
            traceback = traceback.tb_next
        return {
            "step": step,
            "frames": frames,
            "frames_capped": traceback is not None,
            "exception_type": type(error).__name__
            if type(error).__name__
            in {
                "ValueError",
                "TimeoutError",
                "OSError",
                "FileNotFoundError",
                "ProcessLookupError",
                "KeyError",
                "TypeError",
            }
            else "OtherException",
            "exception_text_retained": False,
        }

    for case in ("healthy", "outage", "provider-failure"):
        directory = output / case
        directory.mkdir(mode=0o700)
        require(4 * sum(len(repr(str(path)).encode()) for path in (source, provider_root, directory)) + 1024 <= 4096)
        application_path, application_pin = factory_file(
            directory,
            "outage" if case == "outage" else "healthy",
            "python",
            {"source": str(source), "python": {"provider_root": str(provider_root)}},
            budget.end_ns,
        )
        buffer = LocalTelemetryBuffer(256)
        consumer = IsolatedTelemetryExporter(
            buffer, meter_module=application_path, batch_size=64, interval_ms=250, timeout_ms=5000
        )
        pid = consumer._process.pid
        retained_popen = consumer._process._popen
        row = {
            "case": case,
            "source_step": "consumer-acquired",
            "factory": application_pin,
            "exporter_pid": pid,
            "exporter": None,
            "terminal_instrumentation": "read-only original multiprocessing _popen retained before Process.close",
            "synthetic_events": True,
            "native_observation": None,
        }
        active_row = row
        tracker_pid = multiprocessing.resource_tracker._resource_tracker._pid
        row["resource_tracker_pid"] = tracker_pid
        row["resource_tracker"] = None
        row["resource_tracker_scope"] = "observed SDK-created tracker only; no stop/reset/wait authority"
        primary = None
        try:
            row["source_step"] = "observe-exporter"
            row["exporter"] = own_identity(pid, end_ns=budget.end_ns)
            if tracker_pid is not None:
                row["resource_tracker"] = own_identity(tracker_pid, end_ns=budget.end_ns)
            row["source_step"] = "warmup-ready"
            wait(lambda consumer=consumer: consumer.diagnostics()["state"] == "ready")
            row["source_step"] = "warmup-submit"
            event(buffer)
            row["source_step"] = "warmup-flush"
            require(consumer.flush(max(1, int(budget.seconds(5) * 1000))))
            row["source_step"] = "warmup-request"
            publish(directory / "snapshot-warmup.request", {"functional": True})
            row["source_step"] = "warmup-aggregate-read"
            aggregate = wait(
                lambda directory=directory: (
                    read_json(directory / "aggregate.json", limit=256 * 1024, mutable_snapshot=True)
                    if (directory / "aggregate.json").exists()
                    else None
                )
            )
            row["source_step"] = "warmup-aggregate-read"
            aggregate = wait(
                lambda directory=directory: (
                    (value if value.get("request_ack") == "warmup" and value["metrics"] else None)
                    if (value := read_json(directory / "aggregate.json", limit=256 * 1024, mutable_snapshot=True))
                    else None
                )
            )
            row["source_step"] = "warmup-aggregate-values"
            aggregate_values(aggregate, 1)
            row["source_step"] = "warmup-provider-read"
            ready = read_json(directory / "provider-ready.json")
            row["source_step"] = "warmup-diagnostics"
            before = consumer.diagnostics()
            row["source_step"] = "warmup-resource-match"
            require(
                aggregate["resources"] and all(resource == before["resource"] for resource in aggregate["resources"])
            )
            row["source_step"] = "warmup-provider-version"
            require(ready["provider_version"] == "1.44.0" and ready["network_exporter"] is False)
            row["source_step"] = "warmup-provider-origins"
            require(all(Path(path).is_relative_to(provider_root.resolve()) for path in ready["origins"].values()))
            row["source_step"] = "warmup-no-flight"
            require(before["in_flight"] == 0 and before["buffer"]["queued"] == 0)
            row["source_step"] = "warmup-known-attributes"
            require(
                any(
                    metric["attributes"]
                    == {"cigar.operation": "compile", "cigar.outcome": "success", "cigar.dispatch": "completed"}
                    for metric in aggregate["metrics"]
                )
            )
            row["source_step"] = "warmup-metric-namespace"
            require(all(metric["name"].startswith("cigar.client.") for metric in aggregate["metrics"]))
            row["source_step"] = "warmup-finite-keys"
            require(
                all(
                    set(metric["attributes"]) <= {"cigar.operation", "cigar.outcome", "cigar.dispatch"}
                    for metric in aggregate["metrics"]
                )
            )
            row["source_step"] = "warmup-record"
            row.update(
                provider=ready,
                warmup_aggregate=aggregate,
                before=before,
                observer_scope="exporter and actor only; resource_tracker may exist, no complete process-RSS claim",
            )
            if case == "outage":
                publish(directory / "armed.json", {"functional": True})
                event(buffer)
                wait(lambda directory=directory: (directory / "blocked.json").exists())
                row["blocked"] = read_json(directory / "blocked.json")
                row["observed_block_ns"] = time.monotonic_ns()
                wait(lambda consumer=consumer: consumer.diagnostics()["state"] == "failed")
                after = consumer.diagnostics()
                require(after["reason"] == "timeout" and after["unknown"] >= 1)
            elif case == "provider-failure":
                # Exact owned synthetic collision forces the REAL exporter publication path to fail.
                fault_pin = publish(directory / "aggregate.json.pending", {"occupied_fixture": True})
                fault_before = authenticate(fault_pin, budget)
                wait(lambda directory=directory: (directory / "provider-failed.json").exists())
                first = read_json(directory / "provider-failed.json")
                stable_aggregate = read_json(directory / "aggregate.json", limit=256 * 1024, mutable_snapshot=True)
                require(authenticate(fault_pin, budget) == fault_before)
                retained_fault = directory / "retained-publication-fault.json"
                require(not retained_fault.exists())  # Closed sole-writer role in this private case directory.
                budget.check()
                os.link(directory / "aggregate.json.pending", retained_fault, follow_symlinks=False)
                link_parent = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                try:
                    os.fsync(link_parent)
                finally:
                    os.close(link_parent)
                source_link = authenticate(fault_pin, budget)
                retained_link = authenticate({**fault_pin, "path": str(retained_fault)}, budget)
                require(source_link["identity"] == retained_link["identity"])
                require(source_link["identity"][7] == 2)
                require(
                    all(
                        source_link["identity"][index] == fault_before["identity"][index]
                        for index in (0, 1, 2, 3, 5, 6)
                    )
                )
                budget.check()
                os.unlink(directory / "aggregate.json.pending")
                parent_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                try:
                    os.fsync(parent_fd)
                finally:
                    os.close(parent_fd)
                fault_after = authenticate({**fault_pin, "path": str(retained_fault)}, budget)
                require(
                    all(
                        fault_before["identity"][index] == fault_after["identity"][index]
                        for index in (0, 1, 2, 3, 5, 6, 7)
                    )
                )
                row["retained_fault"] = fault_after
                row["fault_clear_scope"] = (
                    "exclusive retained hardlink then exact injected source unlink; closed private sole-writer role"
                )
                require(not (directory / "aggregate.json.pending").exists())
                event(buffer)
                wait(lambda consumer=consumer: consumer.diagnostics()["state"] == "failed")
                after = consumer.diagnostics()
                require(after["reason"] == "meter")
                require(read_json(directory / "provider-failed.json") == first)
                row["provider_failure"] = first
                row["postfault_aggregate"] = read_json(
                    directory / "aggregate.json", limit=256 * 1024, mutable_snapshot=True
                )
                require(row["postfault_aggregate"] == stable_aggregate)
            else:
                event(buffer)
                row["source_step"] = "healthy-final-flush"
                require(consumer.flush(max(1, int(budget.seconds(5) * 1000))))
                publish(directory / "snapshot-final.request", {"functional": True})
                final = wait(
                    lambda directory=directory: (
                        value
                        if (
                            value := read_json(directory / "aggregate.json", limit=256 * 1024, mutable_snapshot=True)
                        ).get("request_ack")
                        == "final"
                        else None
                    )
                )
                after = consumer.diagnostics()
                require(after["recorded"] > before["recorded"] and after["state"] == "ready")
                aggregate_values(final, 2)
                row["final_aggregate"] = final
            row["after"] = after
        except BaseException as error:
            row["failure_witness"] = failure_witness(error, row["source_step"])
            primary = error
            budget.fail(error)
        finally:
            try:
                budget.check()
                row["source_step"] = "preclose-diagnostics"
                row["preclose_public"] = consumer.diagnostics()
                if case == "healthy" and primary is None:
                    require(row["preclose_public"]["state"] == "ready" and "final_aggregate" in row)
                    row["preclose_exporter"] = own_identity(pid, end_ns=budget.limit())
                    require(row["preclose_exporter"]["birth"] == row["exporter"]["birth"])
                row["source_step"] = "sdk-close"
                row["close_returned"] = consumer.close(max(1, int(budget.seconds(5) * 1000)))
                row["closed"] = consumer.diagnostics()
                row["actual_exporter_returncode"] = retained_popen.returncode
                require(type(row["actual_exporter_returncode"]) is int)
                require(row["actual_exporter_returncode"] in (0, -signal.SIGTERM, -signal.SIGKILL))
                row["disposition_contract"] = (
                    "SDK-owned normal/terminate/kill: pinned _cleanup always terminates a live exporter, "
                    "including healthy close"
                )

                require(row["close_returned"] and row["closed"]["cleanup_complete"])
                try:
                    observed_birth = native_process.ProcessObserver().birth(pid)
                    row["exporter_after"] = {
                        "status": "pid-observed",
                        "birth": observed_birth,
                        "same_birth": observed_birth == row["exporter"]["birth"],
                    }
                except ProcessLookupError, FileNotFoundError:
                    row["exporter_after"] = {"status": "absent", "birth": None}
                except Exception as observation_error:
                    row["exporter_after"] = {"status": "unknown", "error_type": type(observation_error).__name__}
            except BaseException as error:
                row["cleanup_failure_witness"] = failure_witness(error, row["source_step"])
                budget.fail(error)
                if primary is None:
                    primary = error
            if time.monotonic_ns() < budget.limit():
                row["first_failure"] = budget.first
                publish(directory / "functional-receipt.json", row, limit=1024 * 1024)
        if primary is not None:
            raise primary
        rows.append(row)
    budget.check()
    publish(
        output / "result.json",
        {
            "schema": "cigar.telemetry-overhead.provider-contracts.v1",
            "runtime": "python",
            "runtime_version": sys.version.split()[0],
            "passed": True,
            "cases": rows,
            "sdk_origins": origins,
            "code_entry_ns": started,
            "original_start_ns": original_start,
            "original_end_ns": budget.end_ns,
            "native_workload": False,
            "overhead_qualified": False,
            "release_qualified": False,
        },
        limit=1024 * 1024,
    )


if __name__ == "__main__":
    main()
