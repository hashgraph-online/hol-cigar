"""ROOT-owned actor/first-monitor connection in the existing study loop.

Development only. Eight-role completeness, physical admissions and numeric release
qualification remain unavailable. No actor receives an issuer key or ledger object.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import stat
import selectors
import socket
import subprocess
import sys
import threading
import time
from typing import Any, Callable, TypeVar, cast

import provider_actor_gate as gates
import provider_inventory as inventory
import provider_launch_transport as transport
import provider_process as observer
import provider_protocol_exchange as protocol
import provider_role_admission as roles
import provider_signed_bridge as bridge

T = TypeVar("T")

PROFILE = "cigar.root-study-actor-monitor.v1"
MISSING = sorted(roles.ROLES - {"actor", "resource-monitor"})


def admission_stage_details(error: BaseException) -> dict[str, Any] | None:
    value = getattr(error, "root_admission_stage", None)
    keys = {"schema", "stage", "requested_pid", "started_ns", "finished_ns", "original_end_ns", "guardian_returncode_observed", "terminal_observation"}
    if type(value) is not dict or set(value) != keys:
        return None
    if type(value["schema"]) is not str or type(value["stage"]) is not str or value["schema"] != "cigar.root-study-admission-stage.v1" or value["stage"] not in {"monitor-before-authorize", "monitor-authorize-role", "monitor-after-authorize", "delegate-observe"}:
        return None
    if type(value["requested_pid"]) is not int or not 0 < value["requested_pid"] < 2**31:
        return None
    for name in ("started_ns", "finished_ns", "original_end_ns"):
        if type(value[name]) is not str or not value[name].isascii() or not value[name].isdigit() or not 1 <= len(value[name]) <= 20 or int(value[name]) <= 0:
            return None
    if int(value["started_ns"]) > int(value["finished_ns"]):
        return None
    terminal = value["guardian_returncode_observed"]
    if terminal is not None and (type(terminal) is not int or not -2**31 <= terminal < 2**31):
        return None
    if value["terminal_observation"] != "existing-popen-returncode-no-poll":
        return None
    return dict(value)


def registered_protocol_modes(runtime: str, profile: str) -> list[str]:
    """ROOT derives the existing workload's launch modes; actor requests do not."""
    from durable_acceptance_phases import SCHEDULE, STDIO_COMPACT_SCHEDULE
    bridge.require(runtime in {"python", "node"} and profile in {SCHEDULE, STDIO_COMPACT_SCHEDULE},
                   "RootStudyRegisteredWorkflowProfileRequired")
    compact = profile == STDIO_COMPACT_SCHEDULE
    if runtime == "python":
        return ["--observe"] * (45 if compact else 42)
    modes = ["--state", "--observe"]
    for index in range(38):
        modes.append("--mutation")
        if index == 14:
            modes.extend(["--observe"] * (5 if compact else 1))
            modes.extend(["--mutation", "--observe"])
        modes.append("--observe")
    modes.extend(["--mutation", "--observe"])
    return modes


class RootStudySession:
    """One ROOT-only ledger across the original 256 case/role sequence."""
    def __init__(self, *, ledger: gates.ActorGateLedger, socket_directory: Path,
                 inventories: list[dict[str, Any]], paged_ledger: bool = False,
                 protocol_admission: bool = False, first_init_admission: bool = False,
                 native_reopen_admission: bool = False, compactor_admission: bool = False) -> None:
        bridge.require(sys.platform in {"darwin", "linux"}, "RootStudyPlatformUnsupported")
        bridge.require(type(ledger) is gates.ActorGateLedger and ledger.shared_cleanup_budget, "RootStudyOriginalLedgerRequired")
        metadata = socket_directory.lstat()
        bridge.require(socket_directory.is_absolute() and socket_directory.resolve(strict=True) == socket_directory
                       and stat.S_ISDIR(metadata.st_mode) and metadata.st_uid == os.getuid()
                       and stat.S_IMODE(metadata.st_mode) == 0o700, "RootStudySocketDirectoryRequired")
        bridge.require(type(inventories) is list and 0 < len(inventories) <= 16, "RootStudyInventoriesRequired")
        for pin in inventories:
            inventory.closed(pin, {"path", "bytes", "sha256", "profile"})
        bridge.require(type(paged_ledger) is bool, "RootStudyPagingSelectorRequired")
        bridge.require(type(protocol_admission) is bool, "RootStudyProtocolSelectorRequired")
        bridge.require(type(first_init_admission) is bool and (not first_init_admission or protocol_admission),
                       "FirstInitFrameProtocolProfileRequired")
        bridge.require(type(native_reopen_admission) is bool and (not native_reopen_admission or first_init_admission),
                       "FirstInitFrameReopenProfileRequired")
        bridge.require(type(compactor_admission) is bool and (not compactor_admission or protocol_admission),
                       "CompactorAdmissionProtocolProfileRequired")
        self.compactor_admission = compactor_admission
        self.native_reopen_admission = native_reopen_admission
        self.first_init_admission = first_init_admission
        self.registered_manifest: dict[str, Any] | None = None
        self.protocol_admission = protocol_admission
        self.paged_ledger = paged_ledger or protocol_admission
        self.ledger = ledger
        self.socket_directory = socket_directory
        self.inventories = bridge.decode(bridge.canonical(inventories))
        self.schedule_profile: str | None = None
        self.expected: list[dict[str, Any]] | None = None
        self.cases: list[RootStudyCase] = []
        self.failed = False

    def bind_execution(self, path: Path, manifest: dict[str, Any]) -> None:
        bridge.require(self.expected is None and not self.failed and not self.cases,
                       "RootStudySessionAlreadyConsumed")
        from durable_acceptance import binding
        from durable_acceptance_fixture import encoded
        bridge.require(binding(path) == self.ledger.registration and manifest["mode"] == "development"
                       and len(manifest["cases"]) == 256, "RootStudyDevelopmentRegistrationRequired")
        from provider_study_ledger import read
        end = bridge.caller_deadline(None)
        registered = read(self.ledger.registration, end, maximum=4 * 1024 * 1024, ordinary=True)
        annotations = {"authentication_verified", "acceptance_eligible"}
        bridge.require(not annotations.intersection(registered), "RootStudyRegisteredAnnotationsForbidden")
        if manifest != registered:
            bridge.require(set(manifest) == set(registered) | annotations
                           and manifest.get("authentication_verified") is False
                           and manifest.get("acceptance_eligible") is False
                           and {key: manifest[key] for key in registered} == registered,
                           "RootStudyAdmittedManifestAnnotationsRequired")
        self.registered_manifest = registered
        self.schedule_profile = registered["schedule_profile"]
        if self.compactor_admission:
            from durable_acceptance_phases import STDIO_COMPACT_SCHEDULE
            bridge.require(self.schedule_profile == STDIO_COMPACT_SCHEDULE and "compactor" in registered,
                           "CompactorAdmissionRegisteredScheduleRequired")
        if self.paged_ledger:
            self.ledger.bind_study(registered, end=end)
        self.expected = [dict(item) for item in registered["cases"]]
        bridge.require(len({hashlib.sha256(encoded(item["prepared_config"])).hexdigest()
                            for item in self.expected}) == 256, "RootStudyUniqueCaseRegistrationRequired")

    def prepare_case(self, *, index: int, case: dict[str, Any], command: list[str], python: dict[str, Any],
                     source_pins: list[dict[str, Any]], runtime: str) -> RootStudyCase:
        bridge.require(not self.failed and self.expected is not None and index == len(self.cases)
                       and type(index) is int and 0 <= index < 256
                       and case == self.expected[index], "RootStudyOriginalCaseOrderRequired")
        bridge.require(runtime in {"python", "node"}, "RootStudyRuntimeRequired")
        if self.paged_ledger:
            from durable_acceptance_fixture import encoded
            self.ledger.begin_study_case(index, hashlib.sha256(encoded(case["prepared_config"])).hexdigest())
        original = RootStudyCase(self, index=index, case=case, command=command,
                                 python=python, source_pins=source_pins, runtime=runtime)
        self.cases.append(original)
        return original

    def disposition(self) -> dict[str, Any]:
        protocol_released = self.protocol_admission and any(
            row.get("role") == "protocol" and row.get("released") is True for row in self.ledger.records)
        connected = ["actor", "resource-monitor"] + (["protocol"] if protocol_released else [])
        missing = [role for role in MISSING if role != "protocol" or not protocol_released]
        native_roles = ("native-initial", "native-maintenance", "native-final") if self.native_reopen_admission else ("native-initial",)
        for native_role in native_roles:
            native_released = self.first_init_admission and any(
                row.get("role") == native_role and row.get("role_ordinal") == 0
                and row.get("released") is True for row in self.ledger.records)
            if native_released:
                connected.append(native_role)
                missing = [role for role in missing if role != native_role]
        if self.compactor_admission:
            for role in ("compactor-preflight", "compactor-copy"):
                released = any(role in case.compactor_routes and len(case.compactor_routes[role].exchanges) == 2
                               and case.compactor_routes[role].done.is_set() and not case.compactor_routes[role].errors
                               for case in self.cases)
                if released:
                    connected.append(role)
                    missing = [item for item in missing if item != role]
        return {"profile": PROFILE, "attempted_cases": len(self.cases), "registered_cases": 256,
                "connected_roles": connected, "missing_roles": missing,
                "acceptance_authenticated": False, "numeric_acceptance": False,
                "release_qualified": False, "full_role_study_complete": False}


class RootAuthenticatedStudySession(RootStudySession):
    """Versioned ROOT-local live gates over immutable original workload metadata.

    Legacy development registration remains descriptive. This concrete session
    mandates every ordinary live role and authenticates each through the existing
    owned transport/issuer/public verifier before work release. Recorded terminal,
    physical and numerical qualification still belongs to independent reduction.
    Neither a parent callback nor registration booleans can select this profile.
    """
    def __init__(self, *, ledger: gates.ActorGateLedger, socket_directory: Path,
                 inventories: list[dict[str, Any]]) -> None:
        super().__init__(ledger=ledger, socket_directory=socket_directory, inventories=inventories,
                         paged_ledger=True, protocol_admission=True, first_init_admission=True,
                         native_reopen_admission=True, compactor_admission=False)

    def bind_execution(self, path: Path, manifest: dict[str, Any]) -> None:
        # The supplementary compact route has no authenticated Node delegation
        # yet. Refuse before any case/actor rather than inventing those launches.
        bridge.require(manifest.get("schema") in ("cigar.acceptance-execution-registration.v3",
                                                 "cigar.acceptance-execution-registration.v6"),
                       "AuthenticatedNodeCompactorTransportUnavailable")
        super().bind_execution(path, manifest)
        assert self.registered_manifest is not None
        self.ledger.bind_registered_roles(self.registered_manifest, end=bridge.caller_deadline(None))

    def disposition(self) -> dict[str, Any]:
        value = super().disposition()
        plan = self.ledger.actual_role_plan
        expected = set() if plan is None else {
            (case["case"], role, ordinal) for case in plan["cases"]
            for role, count in case["roles"].items() for ordinal in range(count)}
        complete = (plan is not None and len(self.cases) == 256 and not self.failed
                    and self.ledger.paging is not None and not self.ledger.paging.failed
                    and expected == self.ledger.attempted
                    and self.ledger.paging.count == len(expected))
        return {**value, "profile": "cigar.root-local-authenticated-study.v2",
                "required_live_windows": len(expected), "all_required_live_admissions": complete,
                "independent_signatures_and_terminals_pending": True,
                "acceptance_authenticated": False, "release_qualified": False}


class RootStudyCase:
    """Original guardian retained by ROOT; actor retains its original monitor."""
    def __init__(self, session: RootStudySession, *, index: int, case: dict[str, Any], command: list[str],
                 python: dict[str, Any], source_pins: list[dict[str, Any]], runtime: str) -> None:
        from durable_acceptance_fixture import encoded
        bridge.require(not session.first_init_admission or runtime in {"python", "node"},
                       "FirstInitFramePythonRouteRequired")
        self.bootstrap_binding: dict[str, Any] | None = None
        self.first_init: Any = None
        self.first_init_reopens: dict[str, Any] = {}
        self.compactor_routes: dict[str, Any] = {}
        bridge.require(not session.compactor_admission or runtime == "python", "CompactorAdmissionPythonRouteRequired")
        self.session = session
        self.index = index
        self.case_id = hashlib.sha256(encoded(case["prepared_config"])).hexdigest()
        self.case = case
        self.command = list(command)
        self.runtime = runtime
        self.python = dict(python)
        self.ledger = session.ledger
        self.actor_cancellation = threading.Event()
        self.reservation: protocol.RootGuardianReservation | None = None
        self.thread: threading.Thread | None = None
        self.errors: list[BaseException] = []
        self.exchanges: list[dict[str, Any]] = []
        self.admission_stages: list[dict[str, Any]] = []
        self.admission_timeline_secondary: list[str] = []
        self.protocol_exchanges: list[dict[str, Any]] = []
        self.observations: list[dict[str, Any]] = []
        self.cleanup_end: float | None = None
        self.role_end: float | None = None
        self.nonce = os.urandom(32).hex()
        self.open_nonce = os.urandom(32).hex()
        pins = {Path(pin["path"]).name: pin for pin in source_pins}
        bridge.require(len(pins) == len(source_pins), "RootStudyUniqueSourceNamesRequired")
        names = ("durable_acceptance_resources.py", "provider_study_resource.py",
                 "provider_study_resource_delegate.py", "provider_study_resource_client.py", "provider_study_resource_client.mjs",
                 "provider_recorded_verify.mjs")
        bridge.require(all(name in pins for name in names), "RootStudyResourceSourceClosureRequired")
        protocol_names = ("provider_study_protocol_client.py", "provider_study_protocol_client.mjs",
                          "provider_study_protocol_delegate.py", "provider_node_protocol_client.mjs")
        if session.protocol_admission:
            bridge.require(all(name in pins for name in (*protocol_names, "durable_acceptance_protocol.py")),
                           "RootStudyProtocolSourceClosureRequired")
        setup_end = bridge.caller_deadline(None)
        for name in names:
            bridge.require(pins[name]["path"] == str(Path(__file__).resolve().with_name(name))
                           and bridge.binding(Path(pins[name]["path"]), setup_end) == pins[name],
                           "RootStudyResourceSourceDrift")
        directory = Path(case["output"]) / "resources"
        self.monitor_command = [python["path"], "-I", "-B", pins["durable_acceptance_resources.py"]["path"],
                                "--signed-monitor", str(directory)]
        self.delegate_command = [python["path"], "-I", "-B", pins["provider_study_resource_delegate.py"]["path"]]
        self.cancelled = threading.Event()
        self.wake_reader, self.wake_writer = socket.socketpair()
        self.server: transport.RootPeerTransport
        created: transport.RootPeerTransport | None = None
        try:
            self.wake_reader.setblocking(False)
            self.wake_writer.setblocking(False)
            created = transport.RootPeerTransport(session.socket_directory / (f"c{index:03d}.sock"))
            self.server = created
            self.bootstrap = {"schema": PROFILE, "execution_registration": self.ledger.registration,
                "case_config": case["prepared_config"], "case": self.case_id, "role": "resource-monitor", "ordinal": 0,
                "runtime": runtime, "socket": str(self.server.path), "socket_pin": list(self.server.pin),
                "root_identity": bridge.identity_fields(observer.observe(os.getpid(), original_deadline=setup_end)),
                "nonce": self.nonce, "open_nonce": self.open_nonce, "monitor_command": self.monitor_command, "python": self.python,
                "delegate_command": self.delegate_command, "sources": [pins[name] for name in names]}
            if session.protocol_admission:
                self.bootstrap["protocol"] = {"schema": "cigar.study-protocol-bootstrap.v1", "seed": os.urandom(32).hex(),
                    "source": pins["durable_acceptance_protocol.py"],
                    "delegate_command": [python["path"], "-I", "-B", pins["provider_study_protocol_delegate.py"]["path"]],
                    "sources": [pins[name] for name in protocol_names],
                    "modes": registered_protocol_modes(runtime, session.schedule_profile if session.schedule_profile is not None else "")}
                for name in protocol_names:
                    bridge.require(bridge.binding(Path(pins[name]["path"]), setup_end) == pins[name],
                                   "RootStudyProtocolSourceDrift")
            if session.first_init_admission:
                from provider_study_first_init import RootFirstInitFrame
                from provider_study_ledger import CASE_CONFIG_LIMIT, read
                bridge.require(session.registered_manifest is not None, "FirstInitFrameExecutionRequired")
                assert session.registered_manifest is not None
                config = read(case["prepared_config"], setup_end, maximum=CASE_CONFIG_LIMIT, ordinary=True)
                worker = session.registered_manifest["inventory"]["variants"][config["variant"]]["worker"]
                bridge.require("provider_study_first_init.py" in pins, "FirstInitFrameSourceClosureRequired")
                native_sources = [pins["provider_study_first_init.py"], pins["provider_recorded_verify.mjs"]]
                if runtime == "node":
                    bridge.require({"provider_node_first_init.mjs", "provider_node_first_init_delegate.py"} <= pins.keys(),
                                   "FirstInitNodeSourceClosureRequired")
                    native_sources += [pins[name] for name in ("provider_node_first_init.mjs", "provider_node_first_init_delegate.py", "provider_node_protocol_client.mjs", "durable_acceptance_actor.mjs")]
                self.first_init = RootFirstInitFrame(self, worker, native_sources, setup_end,
                    node_python=self.python if runtime == "node" else None)
                self.bootstrap["first_init"] = self.first_init.bootstrap
                if session.native_reopen_admission:
                    for role in ("native-maintenance", "native-final"):
                        self.first_init_reopens[role] = RootFirstInitFrame(self, worker,
                            native_sources, setup_end, role=role, node_python=self.python if runtime == "node" else None)
                    self.bootstrap["first_init_reopens"] = {role.removeprefix("native-"): route.bootstrap for role, route in self.first_init_reopens.items()}
            if session.compactor_admission:
                from provider_study_compactor import RootCompactorAdmission
                bridge.require(session.registered_manifest is not None, "CompactorAdmissionExecutionRequired")
                assert session.registered_manifest is not None
                worker = session.registered_manifest["compactor"]["worker"]
                bridge.require("provider_study_compactor.py" in pins, "CompactorAdmissionSourceClosureRequired")
                for role in ("compactor-preflight", "compactor-copy"):
                    self.compactor_routes[role] = RootCompactorAdmission(self, worker,
                        [pins["provider_study_compactor.py"], pins["provider_recorded_verify.mjs"]], setup_end, role=role)
                self.bootstrap["compactor_routes"] = {role.removeprefix("compactor-"): route.bootstrap
                                                      for role, route in self.compactor_routes.items()}
            if runtime == "node":
                from provider_study_ledger import publish
                self.bootstrap_binding = publish(Path(case["output"]) / "study-bootstrap.json", self.bootstrap, setup_end)
            inventory.deadline(setup_end)
        except BaseException as primary:
            cleanup_errors: list[str] = []
            for route in ([self.first_init] if self.first_init is not None else []) + list(self.first_init_reopens.values()) + list(self.compactor_routes.values()):
                try:
                    route.finish(setup_end)
                except BaseException as cleanup:
                    cleanup_errors.append(type(cleanup).__name__)
            setattr(primary, "study_constructor_socket", None if created is None else {"path": str(created.path), "pin": list(created.pin)})
            for owned in (created, self.wake_reader, self.wake_writer):
                if owned is not None:
                    try:
                        owned.close()
                    except BaseException as cleanup:
                        cleanup_errors.append(type(cleanup).__name__)
            setattr(primary, "study_constructor_cleanup_errors", cleanup_errors)
            raise

    def _admission_stage(self, stage: str, pid: int, end: float, call: Callable[[], T]) -> T:
        """Retain bounded success/failure chronology; no poll, retry, or identity inference."""
        started: int | None = None
        initial_diagnostic_secondary: str | None = None
        stage_error: BaseException | None = None
        try:
            started = time.monotonic_ns()
        except BaseException as diagnostic_error:
            initial_diagnostic_secondary = type(diagnostic_error).__name__[:128]
        try:
            return call()
        except BaseException as error:
            stage_error = error
            if initial_diagnostic_secondary is not None:
                try:
                    setattr(error, "root_admission_diagnostic_secondary_class", initial_diagnostic_secondary)
                except BaseException:
                    pass
                raise
            try:
                reservation = self.reservation
                guardian_returncode = None if reservation is None else reservation.guardian.returncode
                setattr(error, "root_admission_stage", {
                    "schema": "cigar.root-study-admission-stage.v1", "stage": stage,
                    "requested_pid": pid, "started_ns": str(started),
                    "finished_ns": str(time.monotonic_ns()), "original_end_ns": str(int(end * 10**9)),
                    "guardian_returncode_observed": guardian_returncode,
                    "terminal_observation": "existing-popen-returncode-no-poll"})
            except BaseException as diagnostic_error:
                try:
                    setattr(error, "root_admission_diagnostic_secondary_class", type(diagnostic_error).__name__[:128])
                except BaseException:
                    pass
            raise

        finally:
            # Optional content-free chronology; never replaces the original call/result.
            try:
                if started is None:
                    raise ValueError("AdmissionTimelineStartUnavailable")
                finished = time.monotonic_ns()
                bridge.require(len(self.admission_stages) < 32, "AdmissionTimelineBound")
                self.admission_stages.append({"schema": "cigar.root-study-admission-timeline.v1",
                    "stage": stage, "requested_pid": pid, "started_ns": str(started),
                    "finished_ns": str(finished), "original_end_ns": str(int(end * 10**9)),
                    "outcome": "returned" if stage_error is None else "raised",
                    "error_class": None if stage_error is None else type(stage_error).__name__})
            except BaseException as diagnostic_error:
                classification = type(diagnostic_error).__name__[:128]
                try:
                    if len(self.admission_timeline_secondary) < 8:
                        self.admission_timeline_secondary.append(classification)
                    if stage_error is not None:
                        setattr(stage_error, "root_admission_timeline_secondary_class", classification)
                except BaseException:
                    pass

    def authorize_actor(self, birth: dict[str, Any], end: float) -> dict[str, Any]:
        return self.ledger.authorize_actor(birth, case=self.case_id, inventories=self.session.inventories, end=end)

    def reserve(self, guardian: subprocess.Popen[bytes], birth: dict[str, Any], proof: dict[str, Any],
                actor_end: float, workflow_end: float) -> None:
        bridge.require(self.reservation is None, "RootStudyCaseAlreadyReserved")
        records = [record for record, pin in zip(self.ledger.records, self.ledger.record_pins)
                   if pin == proof and record.get("released") is True and record.get("role") == "actor"
                   and record.get("case") == self.case_id]
        bridge.require(len(records) == 1 and records[0]["request"]["child"]["argv"] == self.command,
                       "RootStudyPreviouslyAdmittedActorRequired")
        actor = records[0]["request"]["child"]
        reservation = protocol.RootGuardianReservation(guardian, birth, actor, proof,
                                                       end=actor_end, workflow_deadline=workflow_end)
        self.reservation = reservation
        if self.first_init is not None:
            self.first_init.reserve(reservation, workflow_end)
        for route in list(self.first_init_reopens.values()) + list(self.compactor_routes.values()):
            route.reserve(reservation, workflow_end)

        def handler(frame: dict[str, Any], actual_end: float) -> str:
            request = bridge.decode(frame["payload"].encode("ascii") + b"\n")
            inventory.closed(request, {"schema", "case", "child_pid", "ordinal"})
            bridge.require(request["schema"] == "cigar.original-study-monitor-launch.v1"
                           and request["case"] == self.case_id and type(request["ordinal"]) is int
                           and request["ordinal"] == 0, "RootStudyOriginalMonitorRequestRequired")
            observed = self._admission_stage("monitor-before-authorize", request["child_pid"], actual_end,
                lambda: reservation.observe_descendant(request["child_pid"], actual_end))
            original = bridge.identity_fields(observed["child"])
            bridge.require(bridge.identity_fields(observed["parent"]) == reservation.actor
                           and original["argv"] == self.monitor_command and original["executable"] == self.python,
                           "RootStudyOriginalMonitorCommandOrParentRequired")
            pin = self._admission_stage("monitor-authorize-role", original["pid"], actual_end, lambda: self.ledger.authorize_role(original["pid"], reservation.actor["pid"],
                case=self.case_id, role="resource-monitor", ordinal=0, inventories=self.session.inventories,
                end=actual_end, root_nonce=self.nonce))
            after = self._admission_stage("monitor-after-authorize", original["pid"], actual_end,
                lambda: reservation.observe_descendant(original["pid"], actual_end))
            bridge.require(bridge.identity_fields(after["child"]) == original
                           and bridge.identity_fields(after["parent"]) == reservation.actor,
                           "RootStudyMonitorChangedBeforeReply")
            return protocol.canonical_text(pin)

        def derive(pid: int, actual_end: float) -> dict[str, Any]:
            observed = self._admission_stage("delegate-observe", pid, actual_end,
                lambda: reservation.observe_descendant(pid, actual_end))
            bridge.require(len(self.observations) < 4, "RootStudyDelegateBoundaryBound")
            self.observations.append(observed)
            peer = bridge.identity_fields(observed["child"])
            bridge.require(peer["argv"] == self.delegate_command and peer["executable"] == self.python
                           and bridge.identity_fields(observed["parent"]) == reservation.actor,
                           "RootStudyRegisteredOriginalDelegateRequired")
            for pin in self.bootstrap["sources"]:
                bridge.require(bridge.binding(Path(pin["path"]), actual_end) == pin,
                               "RootStudyResourceSourceDrift")
            return peer

        def serve() -> None:
            try:
                # Waiting for the admitted actor's pre-spawn request uses the
                # original workflow reservation, not a renewable role authority.
                with selectors.DefaultSelector() as selected:
                    selected.register(self.server.listener, selectors.EVENT_READ, "listener")
                    selected.register(self.wake_reader, selectors.EVENT_READ, "cancel")
                    ready = selected.select(max(0, workflow_end - time.monotonic()))
                    bridge.require(bool(ready), "RootStudyWorkflowOpenDeadline")
                    bridge.require(not self.cancelled.is_set() and all(key.data != "cancel" for key, _ in ready),
                                   "RootStudyCaseCancelledBeforeOpen")
                inventory.deadline(workflow_end)
                self.role_end = min(time.monotonic() + 5, workflow_end)
                end = self.role_end

                def open_handler(frame: dict[str, Any], actual_end: float) -> str:
                    request = bridge.decode(frame["payload"].encode("ascii") + b"\n")
                    inventory.closed(request, {"schema", "case"})
                    bridge.require(request == {"schema": "cigar.study-monitor-open.v1", "case": self.case_id},
                                   "RootStudyOriginalOpenRequestRequired")
                    reservation.validate(actual_end)
                    return protocol.canonical_text({"schema": "cigar.study-monitor-window.v1",
                        "case": self.case_id, "nonce": self.nonce,
                        "original_deadline_ns": str(int(end * 1_000_000_000))})

                if self.runtime == "python":
                    self.server.exchange(reservation.actor, self.open_nonce, original_deadline=end, handler=open_handler)
                else:
                    self.server.exchange_delegate(reservation.actor, self.open_nonce, original_deadline=end,
                                                  handler=open_handler, derive=derive)
                bridge.require(self.server.last_exchange is not None, "RootStudyOpenReceiptRequired")
                self.exchanges.append({**cast(dict[str, Any], self.server.last_exchange), "phase": "open",
                                       "delegate_observations": list(self.observations)})
                # No deadline renewal: this second exchange and monitor readiness
                # consume the same original role window opened before spawn.
                self.observations.clear()
                if self.runtime == "python":
                    self.server.exchange(reservation.actor, self.nonce, original_deadline=end, handler=handler)
                else:
                    self.server.exchange_delegate(reservation.actor, self.nonce, original_deadline=end,
                                                  handler=handler, derive=derive)
                bridge.require(self.server.last_exchange is not None, "RootStudyExchangeReceiptRequired")
                self.exchanges.append({**cast(dict[str, Any], self.server.last_exchange),
                                       "delegate_observations": list(self.observations), "phase": "admit"})
                if self.session.protocol_admission:
                    self.serve_protocols(reservation, workflow_end)
            except BaseException as error:
                self.errors.append(error)
                self.session.failed = True
        self.thread = threading.Thread(target=serve)
        self.thread.start()
        inventory.deadline(actor_end)


    def serve_protocols(self, reservation: protocol.RootGuardianReservation, workflow_end: float) -> None:
        import provider_study_protocol_client as client
        if self.first_init is not None:
            bridge.require(self.first_init.done.wait(max(0, workflow_end - time.monotonic())),
                           "FirstInitFrameWorkflowDeadline")
            if self.cancelled.is_set():
                return
            bridge.require(not self.first_init.errors and len(self.first_init.exchanges) == 2,
                           "FirstInitFrameOriginalCompletionRequired")
        bootstrap = client.selected_bootstrap(self.bootstrap)
        delegate_command = bootstrap["protocol_delegate_command"]
        for ordinal, registered_mode in enumerate(bootstrap["protocol"]["modes"]):
            with selectors.DefaultSelector() as selected:
                selected.register(self.server.listener, selectors.EVENT_READ, "listener")
                selected.register(self.wake_reader, selectors.EVENT_READ, "cancel")
                ready = selected.select(max(0, workflow_end - time.monotonic()))
                if self.cancelled.is_set() or any(key.data == "cancel" for key, _ in ready):
                    return
                bridge.require(bool(ready), "RootStudyProtocolWorkflowDeadline")
            end = min(time.monotonic() + 5, workflow_end)
            observations: list[dict[str, Any]] = []
            chronology = protocol.ProtocolChronology("root")
            window: dict[str, Any] | None = None
            def derive(pid: int, actual_end: float) -> dict[str, Any]:
                def original() -> dict[str, Any]:
                    for source in bootstrap["protocol"]["sources"]:
                        bridge.require(bridge.binding(Path(source["path"]), actual_end) == source,
                                       "RootStudyProtocolSourceDrift")
                    actual = reservation.observe_descendant(pid, actual_end)
                    identity = bridge.identity_fields(actual["child"])
                    bridge.require(identity["argv"] == delegate_command and identity["executable"] == self.python,
                                   "RootStudyOriginalProtocolDelegateRequired")
                    observations.append(actual)
                    return identity
                return chronology.run("derive", actual_end, original)
            def opened(frame: dict[str, Any], actual_end: float) -> str:
                nonlocal window
                value = bridge.decode(frame["payload"].encode("ascii") + b"\n")
                inventory.closed(value, {"schema", "case", "ordinal", "mode"})
                bridge.require(value["schema"] == "cigar.study-protocol-open.v1" and value["case"] == self.case_id
                               and type(value["ordinal"]) is int and value["ordinal"] == ordinal
                               and value["mode"] == registered_mode, "RootStudyRegisteredProtocolWindowRequired")
                reservation.validate(actual_end)
                source = bootstrap["protocol_source"]
                bridge.require(bridge.binding(Path(source["path"]), actual_end) == source, "RootStudyProtocolSourceDrift")
                window = {"schema": "cigar.study-protocol-window.v1", "case": self.case_id,
                    "ordinal": ordinal, "mode": value["mode"],
                    "nonce": client.protocol_nonce(bootstrap["protocol_seed"], ordinal, "admit"),
                    "source": source, "executable": self.python, "original_deadline_ns": str(int(end * 1_000_000_000)),
                    "command": client.registered_command(self.python, source, value["mode"], str(int(end * 1_000_000_000)), closing_source=client.closing_source_pin(bootstrap))}
                return protocol.canonical_text(window)
            nonce = client.protocol_nonce(bootstrap["protocol_seed"], ordinal, "open")
            if self.runtime == "python":
                self.server.exchange(reservation.actor, nonce, original_deadline=end, handler=opened)
            else:
                self.server.exchange_delegate(reservation.actor, nonce, original_deadline=end, handler=opened, derive=derive)
            bridge.require(window is not None and self.server.last_exchange is not None, "RootStudyProtocolWindowReceiptRequired")
            assert window is not None
            self.protocol_exchanges.append({**cast(dict[str, Any], self.server.last_exchange), "phase": "protocol-open",
                                   "ordinal": ordinal, "delegate_observations": list(observations), "chronology": chronology.receipt()})
            observations.clear()
            handler = protocol.RootProtocolHandler(reservation=reservation, ledger=self.ledger,
                case=self.case_id, ordinal=ordinal, command=window["command"], executable=self.python,
                inventories=self.session.inventories, chronology=chronology)
            try:
                if self.runtime == "python":
                    self.server.exchange(reservation.actor, window["nonce"], original_deadline=end, handler=handler)
                else:
                    self.server.exchange_delegate(reservation.actor, window["nonce"], original_deadline=end, handler=handler, derive=derive)
            finally:
                self.protocol_exchanges[-1]["chronology"] = chronology.receipt()
            bridge.require(self.server.last_exchange is not None, "RootStudyProtocolAdmissionReceiptRequired")
            self.protocol_exchanges.append({**cast(dict[str, Any], self.server.last_exchange), "phase": "protocol-admit",
                                   "ordinal": ordinal, "delegate_observations": list(observations)})
        return

    def finish(self) -> None:
        if self.cleanup_end is None:
            self.cleanup_end = time.monotonic() + 5
        primary: BaseException | None = None
        self.cancelled.set()
        try:
            self.wake_writer.send(b"C")
        except BlockingIOError:
            pass  # A previously buffered cancellation already wakes select.
        except BaseException as error:
            primary = error
        for route in ([self.first_init] if self.first_init is not None else []) + list(self.first_init_reopens.values()) + list(self.compactor_routes.values()):
            try:
                route.finish(self.cleanup_end)
            except BaseException as error:
                if primary is None:
                    primary = error
        if self.thread is not None:
            self.thread.join(max(0, self.cleanup_end - time.monotonic()))
            if self.thread.is_alive() and primary is None:
                primary = ValueError("RootStudyOriginalServerUnjoined")
        for owned in (self.server, self.wake_reader, self.wake_writer):
            try:
                owned.close()
            except BaseException as error:
                if primary is None:
                    primary = error
        if primary is not None:
            self.session.failed = True
            raise primary

    def retain(self, directory: Path) -> dict[str, Any]:
        from process_observer import birth_failure_details
        end = bridge.caller_deadline(None)
        failures: list[dict[str, Any]] = []
        for index, error in enumerate(self.errors):
            row: dict[str, Any] = {"class": type(error).__name__, "message": str(error)[:256]}
            command_secondary = getattr(error, "darwin_command_diagnostic_secondary_class", None)
            if type(command_secondary) is str and 0 < len(command_secondary) <= 128 and command_secondary.isascii() and command_secondary.isidentifier():
                row["command_diagnostic_secondary_class"] = command_secondary
            command_observation = observer.command_failure_details(error)
            if command_observation is not None:
                row["command_observation"] = command_observation
            stage = admission_stage_details(error)
            if stage is not None:
                row["admission_stage"] = stage
            secondary = getattr(error, "root_admission_diagnostic_secondary_class", None)
            if type(secondary) is str and 0 < len(secondary) <= 128 and secondary.isascii() and secondary.isidentifier():
                row["admission_diagnostic_secondary_class"] = secondary
            observation = birth_failure_details(error)
            if observation is not None:
                row["process_observation"] = observation
            if isinstance(error, bridge.OwnedFailure):
                streams = {}
                for name, raw in (("stdout", error.stdout), ("stderr", error.stderr)):
                    path = directory / f"study-role-{index}-{name}.raw"
                    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                    with os.fdopen(fd, "wb") as stream:
                        stream.write(raw[:bridge.LIMIT])
                    inventory.deadline(end)
                    streams[name] = bridge.binding(path, end)
                row.update(receipt=error.receipt, streams=streams)
                if error.original_verifier_packet is not None:
                    try:
                        packet = error.original_verifier_packet
                        bridge.require(len(packet) <= bridge.LIMIT, "FailedOriginalVerifierPacketBound")
                        expected = error.receipt["verifier_packet"]
                        bridge.require(expected["bytes"] == len(packet)
                            and expected["sha256"] == hashlib.sha256(packet).hexdigest()
                            and expected["delivery"] == "attempted", "FailedOriginalVerifierPacketIdentity")
                        path = directory / f"study-role-{index}-verifier-packet.raw"
                        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                        with os.fdopen(fd, "wb") as stream:
                            stream.write(packet)
                        inventory.deadline(end)
                        row["verifier_packet"] = bridge.binding(path, end)
                    except BaseException as secondary:
                        row["packet_retention_error_class"] = type(secondary).__name__
            failures.append(row)
        value = {"schema": "cigar.root-study-case-evidence.v1", "profile": PROFILE,
                 "execution_registration": self.ledger.registration, "case_config": self.case["prepared_config"],
                 "case": self.case_id, "bootstrap": self.bootstrap, "exchanges": self.exchanges,
                 "failures": failures, "admission_stages": list(self.admission_stages),
                 "admission_timeline_secondary": list(self.admission_timeline_secondary), "connected_roles": ["actor", "resource-monitor"],
                 "missing_roles": MISSING, "acceptance_authenticated": False,
                 "numeric_acceptance": False, "release_qualified": False}
        if self.session.protocol_admission:
            previous: dict[str, Any] | None = None
            cursor = 0
            while cursor < len(self.protocol_exchanges):
                opened = self.protocol_exchanges[cursor]
                admitted = None
                cursor += 1
                if cursor < len(self.protocol_exchanges) and self.protocol_exchanges[cursor]["phase"] == "protocol-admit":
                    admitted = self.protocol_exchanges[cursor]
                    cursor += 1
                previous = gates.publish(directory / f"study-protocol-{opened['ordinal']:03d}.json",
                    {"schema": "cigar.study-protocol-exchange-pair.v1", "ordinal": opened["ordinal"],
                     "open": opened, "admit": admitted, "previous": previous,
                     "acceptance_authenticated": False}, original_deadline=end)
            value["protocol_exchanges"] = {"count": len(self.protocol_exchanges), "last": previous}
            released = any(row.get("case") == self.case_id and row.get("role") == "protocol"
                           and row.get("released") is True for row in self.ledger.records)
            value["connected_roles"] = ["actor", "resource-monitor"] + (["protocol"] if released else [])
            value["missing_roles"] = [role for role in MISSING if role != "protocol" or not released]
        if self.first_init is not None:
            value["first_init"] = {"profile": "before-original-broker-init-frame",
                "exchanges": self.first_init.exchanges,
                "finish": getattr(self.first_init, "finish_receipt", None),
                "before_process_startup": False}
            released = any(row.get("case") == self.case_id and row.get("role") == "native-initial"
                           and row.get("released") is True for row in self.ledger.records)
            if released:
                value["connected_roles"].append("native-initial")
                value["missing_roles"] = [role for role in value["missing_roles"] if role != "native-initial"]
        if self.first_init_reopens:
            value["first_init_reopens"] = {}
            for role, route in self.first_init_reopens.items():
                released = any(row.get("case") == self.case_id and row.get("role") == role
                               and row.get("role_ordinal") == 0 and row.get("released") is True
                               for row in self.ledger.records)
                value["first_init_reopens"][role.removeprefix("native-")] = {"exchanges": route.exchanges,
                    "finish": getattr(route, "finish_receipt", None), "released": released,
                    "before_process_startup": False}
                if released:
                    value["connected_roles"].append(role)
                    value["missing_roles"] = [missing for missing in value["missing_roles"] if missing != role]
        if self.compactor_routes:
            value["compactor_routes"] = {}
            for role, route in self.compactor_routes.items():
                released = any(row.get("case") == self.case_id and row.get("role") == role
                               and row.get("role_ordinal") == 0 and row.get("released") is True
                               for row in self.ledger.records)
                completed = released and len(route.exchanges) == 2 and route.done.is_set() and not route.errors
                value["compactor_routes"][role.removeprefix("compactor-")] = {"exchanges": route.exchanges,
                    "finish": getattr(route, "finish_receipt", None), "released": released,
                    "admission_ack_completed": completed, "before_process_startup": False}
                if completed:
                    value["connected_roles"].append(role)
                    value["missing_roles"] = [missing for missing in value["missing_roles"] if missing != role]
        if self.session.paged_ledger:
            value["case_ledger"] = self.ledger.retain_study_case(directory / "study-role-case-ledger.json", end=end)
        return gates.publish(directory / "study-role-evidence.json", value, original_deadline=end)


def validate_bootstrap(value: dict[str, Any], execution_pin: dict[str, Any], case_pin: dict[str, Any],
                       runtime: str, end: float) -> dict[str, Any]:
    inventory.closed(value, {"schema", "execution_registration", "case_config", "case", "role", "ordinal",
        "runtime", "socket", "socket_pin", "root_identity", "nonce", "open_nonce", "monitor_command", "python",
        "delegate_command", "sources"} | ({"protocol"} if "protocol" in value else set())
        | ({"first_init"} if "first_init" in value else set())
        | ({"first_init_reopens"} if "first_init_reopens" in value else set())
        | ({"compactor_routes"} if "compactor_routes" in value else set()))
    bridge.require(value["schema"] == PROFILE and value["execution_registration"] == execution_pin
                   and value["case_config"] == case_pin and value["runtime"] == runtime
                   and value["role"] == "resource-monitor" and type(value["ordinal"]) is int
                   and value["ordinal"] == 0, "RootStudyBootstrapRegistrationRequired")
    from durable_acceptance_fixture import encoded
    bridge.require(value["case"] == hashlib.sha256(encoded(case_pin)).hexdigest(), "RootStudyCaseIdentityRequired")
    bridge.checksum(value["nonce"])
    bridge.checksum(value["open_nonce"])
    bridge.identity_fields(value["root_identity"])
    bridge.require(type(value["sources"]) is list and len(value["sources"]) == 6,
                   "RootStudyBootstrapSourcesRequired")
    expected_names = {"durable_acceptance_resources.py", "provider_study_resource.py",
                      "provider_study_resource_client.py", "provider_study_resource_delegate.py",
                      "provider_study_resource_client.mjs", "provider_recorded_verify.mjs"}
    pins = {Path(pin["path"]).name: pin for pin in value["sources"]}
    bridge.require(set(pins) == expected_names and len(pins) == len(value["sources"]),
                   "RootStudyExactSourceNamesRequired")
    for name, pin in pins.items():
        bridge.require(pin["path"] == str(Path(__file__).resolve().with_name(name))
                       and bridge.binding(Path(pin["path"]), end) == pin, "RootStudyResourceSourceDrift")
    from durable_acceptance_controller import execution_case
    registered = execution_case(Path(execution_pin["path"]), case_pin)
    bridge.require(value["python"] == registered["runtime_bindings"]["python"]
                   and value["monitor_command"] == [value["python"]["path"], "-I", "-B",
                       pins["durable_acceptance_resources.py"]["path"], "--signed-monitor",
                       str(Path(registered["output"]) / "resources")]
                   and value["delegate_command"] == [value["python"]["path"], "-I", "-B",
                       pins["provider_study_resource_delegate.py"]["path"]],
                   "RootStudyOriginalCommandsRequired")
    if "compactor_routes" in value:
        from provider_study_compactor import checked_bootstrap as checked_compactor, selected_role as compactor_role
        bridge.require(runtime == "python" and "compactor" in registered,
                       "CompactorAdmissionOriginalExecutionRequired")
        routes = inventory.closed(value["compactor_routes"], {"preflight", "copy"})
        nonces = {value["nonce"], value["open_nonce"]}
        sockets = {value["socket"]}
        for key, selected_compactor in routes.items():
            checked_compactor(selected_compactor, end)
            bridge.require(compactor_role(selected_compactor) == "compactor-" + key
                           and selected_compactor["execution_registration"] == execution_pin
                           and selected_compactor["case"] == value["case"]
                           and selected_compactor["root_identity"] == value["root_identity"]
                           and selected_compactor["worker"] == registered["compactor"]["worker"]
                           and selected_compactor["socket"] not in sockets
                           and selected_compactor["nonce"] not in nonces
                           and selected_compactor["open_nonce"] not in nonces
                           and selected_compactor["nonce"] != selected_compactor["open_nonce"],
                           "CompactorAdmissionOriginalBootstrapJoinRequired")
            sockets.add(selected_compactor["socket"])
            nonces.update((selected_compactor["nonce"], selected_compactor["open_nonce"]))
    if "first_init" in value:
        from provider_study_first_init import checked_bootstrap
        bridge.require(runtime in {"python", "node"}, "FirstInitFrameRuntimeRouteRequired")
        selected_first = value["first_init"]
        checked_bootstrap(selected_first, end)
        bridge.require(("node_delegate" in selected_first) == (runtime == "node"), "FirstInitRuntimeProfileRequired")
        bridge.require(selected_first["execution_registration"] == execution_pin
                       and selected_first["case"] == value["case"]
                       and selected_first["root_identity"] == value["root_identity"],
                       "FirstInitFrameOriginalBootstrapJoinRequired")
    if "first_init_reopens" in value:
        from provider_study_first_init import checked_bootstrap, selected_role
        bridge.require(runtime in {"python", "node"} and "first_init" in value, "FirstInitFramePythonReopensRequired")
        routes = inventory.closed(value["first_init_reopens"], {"maintenance", "final"})
        nonces = {value["first_init"]["nonce"], value["first_init"]["open_nonce"]}
        sockets = {value["first_init"]["socket"]}
        for key, selected_first in routes.items():
            role = {"maintenance": "native-maintenance", "final": "native-final"}[key]
            checked_bootstrap(selected_first, end)
            bridge.require(("node_delegate" in selected_first) == (runtime == "node"), "FirstInitRuntimeProfileRequired")
            bridge.require(selected_role(selected_first) == role
                           and selected_first["execution_registration"] == execution_pin
                           and selected_first["case"] == value["case"]
                           and selected_first["root_identity"] == value["root_identity"]
                           and selected_first["worker"] == value["first_init"]["worker"]
                           and selected_first["socket"] not in sockets
                           and selected_first["nonce"] not in nonces
                           and selected_first["open_nonce"] not in nonces
                           and selected_first["nonce"] != selected_first["open_nonce"],
                           "FirstInitFrameOriginalReopenBootstrapJoinRequired")
            sockets.add(selected_first["socket"])
            nonces.update((selected_first["nonce"], selected_first["open_nonce"]))
    if "protocol" in value:
        selected = inventory.closed(value["protocol"], {"schema", "seed", "source", "delegate_command", "sources", "modes"})
        bridge.require(selected["schema"] == "cigar.study-protocol-bootstrap.v1", "RootStudyProtocolProfileRequired")
        bridge.checksum(selected["seed"])
        bridge.require(selected["modes"] == registered_protocol_modes(runtime, registered["schedule_profile"]),
                       "RootStudyRegisteredProtocolModesRequired")
        bridge.require(selected["source"] == bridge.binding(Path(__file__).resolve().with_name("durable_acceptance_protocol.py"), end), "RootStudyProtocolSourceRegistrationRequired")
        expected_protocol_names = {"provider_study_protocol_client.py", "provider_study_protocol_client.mjs",
                                   "provider_study_protocol_delegate.py", "provider_node_protocol_client.mjs"}
        sources = {Path(pin["path"]).name: pin for pin in selected["sources"]}
        bridge.require(len(sources) == 4 and set(sources) == expected_protocol_names
                       and selected["delegate_command"] == [value["python"]["path"], "-I", "-B",
                           sources["provider_study_protocol_delegate.py"]["path"]], "RootStudyProtocolSourcesRequired")
        for name, pin in sources.items():
            bridge.require(pin["path"] == str(Path(__file__).resolve().with_name(name))
                           and bridge.binding(Path(pin["path"]), end) == pin, "RootStudyProtocolSourceDrift")
    return value
