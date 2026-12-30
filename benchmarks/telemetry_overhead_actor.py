"""Versioned single-flight installed Python actor; raw samples and sidecar separate."""

from __future__ import annotations

import hashlib
import importlib
import json
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from telemetry_overhead_support import encoded, overlap, own_identity, publish, read_json, require, settle_receipt, tick


def check_context(result, expected, count, budget):
    snapshot = result["context"]["snapshot"]
    selected = {}
    for block in snapshot["blocks"]:
        for citation in block["citations"]:
            node = citation["node_id"]
            if node in selected or node not in expected:
                raise AssertionError("unexpected selected evidence")
            document = expected[node]
            if block["text"] != document["text"] or citation["source"] != document["source"]:
                raise AssertionError("source-bound text mismatch")
            selected[node] = citation["document_digest"]
    if (
        set(selected) != set(expected)
        or snapshot["stats"]["documents"] != count
        or snapshot["stats"]["rendered_tokens"] > budget
    ):
        raise AssertionError("scope or budget mismatch")
    return hashlib.sha256(result["rendered"].encode()).hexdigest()


class Actor:
    def __init__(self, config, sdk):
        self.config, self.sdk = config, sdk
        self.mode, self.slot = config["mode"], config["slot"]
        require(self.mode in ("disabled", "healthy", "outage") and self.slot % 2 == 0)
        self.directory = Path(config["directory"])
        self.end = tick(config["work_end_ns"])
        self.buffer = self.consumer = None
        self.intervals = []
        self.trace = {
            "schema": "cigar.telemetry-overhead.actor.v1",
            "version": 1,
            "slot": self.slot,
            "mode": self.mode,
            "clock": "python-time.monotonic_ns",
            "actor": own_identity(end_ns=self.end),
            "startup_begin_ns": time.monotonic_ns(),
            "snapshots": {},
            "last_no_flight_ns": None,
            "blocked": None,
            "overlap": False,
            "still_in_flight_ns": None,
            "sdk_origins": {},
            "cleanup_complete": False,
        }
        if self.mode != "disabled":
            telemetry = importlib.import_module("cigar_sdk.telemetry")
            isolation = importlib.import_module("cigar_sdk.telemetry_isolation")
            self.buffer = telemetry.LocalTelemetryBuffer(capacity=256)
            self.consumer = isolation.IsolatedTelemetryExporter(
                self.buffer, meter_module=config["meter_module"], batch_size=64, interval_ms=250, timeout_ms=5000
            )
        if self.consumer:
            # Read-only measurement references before SDK Process.close invalidates PID access.
            self.exporter_pid = self.consumer._process.pid
            self.exporter_popen = self.consumer._process._popen
            # spawn() returns before the child has finished loading Python.
            # Join the original process only after its provider is ready, within
            # the existing startup watchdog and coordinator deadline.
            while self.consumer.diagnostics()["state"] == "starting":
                self.check()
                time.sleep(0.005)
            require(self.consumer.diagnostics()["state"] == "ready")
            require(self.consumer._process.pid == self.exporter_pid)
            self.trace["exporter_acquisition"] = own_identity(self.exporter_pid, end_ns=self.end)
            self.trace["exporter_instrumentation"] = "read-only retained _popen.returncode; no competing wait/poll"
        self.client = sdk.LocalContextClient(
            sdk.LocalBrokerConnection.from_config(config["connection"]), timeout=5, max_pending=4, telemetry=self.buffer
        )
        self.request = config["request"]
        self.expected = {d["id"]: d for d in config["required_documents"]}
        self.count = config["scope_documents"]
        self.trace["sdk_origins"] = {
            name: module.__file__
            for name, module in tuple(sys.modules.items())
            if name == "cigar_sdk" or name.startswith("cigar_sdk.")
        }
        self.trace["startup_end_ns"] = time.monotonic_ns()
        self.trace["optional_provider_loaded_in_actor"] = any(name.startswith("opentelemetry") for name in sys.modules)
        require(not self.trace["optional_provider_loaded_in_actor"])

    def check(self):
        if time.monotonic_ns() >= self.end:
            raise TimeoutError("OverheadOriginalCellEnd")

    def timeout_ms(self):
        self.check()
        return max(1, min(5000, (self.end - time.monotonic_ns()) // 1_000_000))

    def compile(self):
        context = self.client.compile(self.request)
        try:
            digest = check_context(context, self.expected, self.count, self.request["max_tokens"])
        except BaseException:
            self.client.forget_ticket(context["ticket"])
            raise
        return context, digest

    def diagnostics(self):
        return None if self.consumer is None else self.consumer.diagnostics()

    def snapshot(self, name):
        value = {
            "observed_ns": time.monotonic_ns(),
            "consumer": self.diagnostics(),
            "capture": None if self.buffer is None else self.buffer.capture_diagnostics(),
            "client_hook": self.client.telemetry_diagnostics(),
            "client_lifecycle": self.client.diagnostics(),
        }
        self.trace["snapshots"][name] = value
        return value

    def warmup(self):
        for _ in range(2):
            self.check()
            context, _ = self.compile()
            self.client.forget_ticket(context["ticket"])
        return {"status": "ok"}

    def barrier(self):
        if self.consumer:
            require(self.consumer.flush(self.timeout_ms()), "OverheadWarmupFlush")
            publish(self.directory / "snapshot-warmup.request", {"requested_ns": time.monotonic_ns()})
            while True:
                self.check()
                if (self.directory / "aggregate.json").exists():
                    aggregate = read_json(self.directory / "aggregate.json", 256 * 1024, mutable_snapshot=True)
                    if aggregate.get("request_ack") == "warmup":
                        break
                time.sleep(0.01)
            require(bool(aggregate["metrics"]), "OverheadWarmupProviderUnused")
            self.trace["warmup_aggregate"] = aggregate
            self.trace["provider"] = read_json(self.directory / "provider-ready.json", 256 * 1024)
            diagnostic_begin = time.monotonic_ns()
            diagnostic = self.diagnostics()
            require(
                diagnostic["state"] == "ready" and diagnostic["in_flight"] == 0 and diagnostic["buffer"]["queued"] == 0
            )
            self.trace["last_no_flight_ns"] = diagnostic_begin
        self.snapshot("pre_timed")
        return {"status": "barrier", "receipt": self.trace}

    def arm(self):
        require("pre_timed" in self.trace["snapshots"])
        if self.consumer:
            diagnostic_begin = time.monotonic_ns()
            diagnostic = self.diagnostics()
            require(diagnostic["in_flight"] == 0 and diagnostic["buffer"]["queued"] == 0)
            self.trace["last_no_flight_ns"] = diagnostic_begin
            publish(self.directory / "armed.json", {"armed_ns": time.monotonic_ns()})
        self.trace["gate_arm_ns"] = time.monotonic_ns()
        return {"status": "armed"}

    def observed(self, operation, sequence, name):
        # Same original boundary: compile includes full context validation/hash.
        began = time.perf_counter_ns()
        try:
            value = operation()
            status = {"status": "ok"}
        except self.sdk.LocalBrokerError as error:
            value = None
            status = {"status": "error", "code": error.code, "dispatched": error.dispatched}
        except Exception as error:
            value = None
            status = {"status": "harness_error", "kind": type(error).__name__}
        ended = time.perf_counter_ns()
        # Public copy after validated _result and outside measured interval; one lane.
        last = self.client.diagnostics()["last_call"]
        timing = (
            None
            if last is None or last["queue_us"] is None
            else {"queue_us": last["queue_us"], "service_us": last["service_us"]}
        )
        self.intervals.append(
            {"sequence": sequence, "operation": name, "begin_ns": began, "end_ns": ended, "status": status["status"]}
        )
        diagnostic_begin = time.monotonic_ns()
        diagnostic = self.diagnostics()
        blocked = self.directory / "blocked.json"
        if diagnostic is not None:
            now = time.monotonic_ns()
            if not diagnostic["in_flight"] and self.trace["blocked"] is None:
                self.trace["last_no_flight_ns"] = diagnostic_begin
            if (self.directory / "blocked.ready").exists() and self.trace["blocked"] is None:
                self.trace["blocked"] = read_json(blocked)
                self.trace["observed_block_receipt_ns"] = time.monotonic_ns()
            if self.trace["blocked"] and diagnostic["state"] == "ready" and diagnostic["in_flight"]:
                self.trace["still_in_flight_ns"] = now
        if status["status"] != "ok":
            # Notify owning coordinator immediately; original row is still retained.
            publish(
                self.directory / "unexpected.json",
                {
                    "observed_ns": time.monotonic_ns(),
                    "operation": name,
                    "sequence": sequence,
                    "status": status["status"],
                },
            )
        return value, {**status, "elapsed_ms": (ended - began) / 1e6, "timing": timing}

    def measure(self, command):
        require(command["duration_ms"] == 3000 and command["parallelism"] == 1 and command["max_cycles"] == 10000)
        require("gate_arm_ns" in self.trace)
        delay = command["start_at_ms"] / 1000 - time.time()
        require(0 < delay <= 5)
        start_at = time.monotonic() + delay
        deadline = start_at + 3
        time.sleep(max(0, start_at - time.monotonic()))
        actual = time.time() * 1000
        samples = []
        while time.monotonic() < deadline and len(samples) < 10000:
            self.check()
            sequence = len(samples)
            value, compile_result = self.observed(self.compile, sequence, "compile")
            forget = digest = None
            if value is not None:
                context, digest = value
                _, forget = self.observed(
                    lambda context=context: self.client.forget_ticket(context["ticket"]), sequence, "forget"
                )
            samples.append(
                {
                    "sequence": sequence,
                    "lane": 0,
                    "compile": compile_result,
                    "forget": forget,
                    "rendered_sha256": digest,
                }
            )
            if (self.directory / "unexpected.json").exists():
                break
        raw = {
            "slot": self.slot,
            "runtime": "python",
            "status": "ok",
            "kind": "measure",
            "samples": samples,
            "actual_start_ms": actual,
            "finish_ms": time.time() * 1000,
            "monotonic_window_ms": (time.monotonic() - start_at) * 1000,
            "capped": len(samples) >= 10000,
            "duration_ms": 3000,
            "native_timing": "validated-reply",
            "attempted": len(samples),
        }
        self.trace["intervals"] = self.intervals
        if self.trace["blocked"]:
            blocked_ns = self.trace["observed_block_receipt_ns"]
            upper = self.trace["still_in_flight_ns"]
            self.trace["overlap"] = upper is not None and overlap(blocked_ns, self.intervals, upper)
            self.trace["watchdog_deadline_bounds_ns"] = [
                self.trace["last_no_flight_ns"] + 5_000_000_000,
                blocked_ns + 5_000_000_000,
            ]
        self.snapshot("post_timed")
        raw_pin = publish(self.config["raw_output"], raw, limit=16 * 1024 * 1024)
        self.measurement_pin = publish(self.directory / "measurement-receipt.json", self.trace)
        return {"status": "measured", "raw_pin": raw_pin, "measurement_pin": self.measurement_pin}

    def settle(self):
        if self.consumer:
            if self.mode == "healthy":
                require(self.consumer.flush(self.timeout_ms()), "OverheadFinalFlush")
                publish(self.directory / "snapshot-final.request", {"requested_ns": time.monotonic_ns()})
                while True:
                    self.check()
                    aggregate = read_json(self.directory / "aggregate.json", 256 * 1024, mutable_snapshot=True)
                    if aggregate.get("request_ack") == "final":
                        break
                    time.sleep(0.01)
                self.trace["final_aggregate"] = aggregate
            else:
                while self.diagnostics()["state"] not in ("failed", "closed"):
                    self.check()
                    time.sleep(0.01)
            self.snapshot("settled")
            require(self.consumer.close(self.timeout_ms()), "OverheadExporterCleanupIncomplete")
        else:
            self.snapshot("settled")
        if self.consumer:
            self.trace["exporter_terminal_returncode"] = self.exporter_popen.returncode
            self.trace["exporter_original_pid"] = self.exporter_pid
        self.snapshot("closed")
        before = self.trace["snapshots"]["pre_timed"]["consumer"]
        after = self.trace["snapshots"]["settled"]["consumer"]
        closed = self.trace["snapshots"]["closed"]["consumer"]
        self.trace["treatment_contract_satisfied"] = settle_receipt(
            self.mode, before, after, closed, self.trace["overlap"]
        )
        self.trace["cleanup_complete"] = self.mode == "disabled" or closed["cleanup_complete"]
        final = {key: value for key, value in self.trace.items() if key != "intervals"}
        final["measurement_pin"] = self.measurement_pin
        final_pin = publish(self.directory / "actor-receipt.json", final)
        require(self.trace["treatment_contract_satisfied"], "OverheadTreatmentContractFailed")
        return {"status": "settled", "receipt_pin": final_pin}


def emit(value):
    body = encoded(value)
    require(len(body) <= 1024 * 1024)
    sys.stdout.buffer.write(body)
    sys.stdout.buffer.flush()


def main():
    def frame():
        line = sys.stdin.buffer.readline(4 * 1024 * 1024 + 1)
        if not line:
            return None
        require(len(line) <= 4 * 1024 * 1024 and line.endswith(b"\n"))
        return json.loads(line)

    config = frame()
    require(config is not None)
    actor = Actor(config, importlib.import_module("cigar_sdk"))
    emit({"status": "ready", "pid": os.getpid(), "receipt": actor.trace})
    while (command := frame()) is not None:
        op = command["op"]
        if op == "warmup":
            value = actor.warmup()
        elif op == "barrier":
            value = actor.barrier()
        elif op == "arm":
            value = actor.arm()
        elif op == "measure":
            value = actor.measure(command)
        elif op == "settle":
            value = actor.settle()
        elif op == "close":
            emit({"status": "closed", "actor": own_identity()})
            return
        else:
            raise ValueError("OverheadUnknownOperation")
        emit(value)


def failure_frame(error):
    roles = {
        "telemetry_overhead_actor.py": "python-actor",
        "telemetry_overhead_support.py": "python-support",
        "native_process.py": "sdk-process",
        "telemetry_isolation.py": "sdk-isolation",
        "telemetry.py": "sdk-telemetry",
        "broker.py": "sdk-broker",
    }
    frames = []
    tb = error.__traceback__
    while tb is not None and len(frames) < 8:
        name = Path(tb.tb_frame.f_code.co_filename).name
        frames.append({"role": roles.get(name, "other"), "line": tb.tb_lineno})
        tb = tb.tb_next
    kind = type(error).__name__
    return {"status": "actor-failed", "witness": {
        "schema": "cigar.telemetry-overhead.actor-failure.v1", "phase": "unknown",
        "type": kind if kind in {"ValueError", "TimeoutError", "TypeError", "RuntimeError", "OSError"} else "Other",
        "frames": frames, "frames_capped": tb is not None, "source_scope": "sanitized-python-traceback",
    }}


if __name__ == "__main__":
    try:
        main()
    except BaseException as error:
        # No exception text, query, grant, ticket or arbitrary module output.
        emit(failure_frame(error))
        raise SystemExit(1) from None
