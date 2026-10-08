"""ROOT-derived Node delegate route, with actual actor-owned protocol parent."""
from __future__ import annotations

import subprocess
from pathlib import Path
import threading
import time
from typing import Any, cast

import provider_actor_replay as replay
import provider_inventory as inventory
import provider_protocol_exchange as protocol
import provider_signed_bridge as bridge


class RootNodeProtocolRoute(protocol.RootProtocolRoute):
    """One diagnostic protocol window; all enrollment authority stays ROOT."""
    def reserve(self, guardian: subprocess.Popen[bytes], birth: dict[str, Any], proof: dict[str, Any],
                actor_end: float, workflow_end: float) -> None:
        bridge.require(self.thread is None, "OriginalProtocolRouteAlreadyReserved")
        registration = replay.read(self.ledger.registration, actor_end)
        bridge.require(registration["schema"] == "cigar.signed-protocol-diagnostic.v1"
                       and registration["payload"].get("transport_profile") == "node-owned-delegate.v1",
                       "RootNodeDiagnosticProfileRequired")
        matches = [record for record, pin in zip(self.ledger.records, self.ledger.record_pins)
                   if pin == proof and record.get("role") == "actor" and record.get("released") is True]
        bridge.require(len(matches) == 1, "PreviouslyRootAdmittedOriginalActorRequired")
        actor = bridge.identity_fields(matches[0]["request"]["child"])
        reservation = protocol.RootGuardianReservation(guardian, birth, actor, proof,
                                                       end=actor_end, workflow_deadline=workflow_end)
        self.reservation = reservation
        payload = registration["payload"]
        for name, expected_path in (("actor_source", Path(__file__).resolve().with_name("provider_node_protocol_actor.mjs")),
                                    ("client_source", Path(__file__).resolve().with_name("provider_node_protocol_client.mjs")),
                                    ("verification_source", Path(__file__).resolve().with_name("provider_recorded_verify.mjs"))):
            bridge.descriptor(payload[name])
            bridge.require(payload[name]["path"] == str(expected_path)
                           and bridge.binding(expected_path, actor_end) == payload[name], "RootRegisteredNodeSourceRequired")
        bridge.require(actor["argv"] == [actor["executable"]["path"], payload["actor_source"]["path"]],
                       "RootRegisteredNodeActorCommandRequired")
        delegate = payload["delegate"]
        inventory.closed(delegate, {"command", "executable", "source"})
        bridge.descriptor(delegate["executable"])
        bridge.descriptor(delegate["source"])
        source = Path(__file__).resolve().with_name("provider_node_protocol_delegate.py")
        bridge.require(delegate["command"] == [delegate["executable"]["path"], "-I", "-B", str(source)]
                       and bridge.binding(source, actor_end) == delegate["source"], "RootRegisteredDelegateSourceRequired")
        specifications = payload["protocols"]
        bridge.require(type(specifications) is list and len(specifications) == 1, "SingleNodeProtocolWindowRequired")
        specification = specifications[0]
        inventory.closed(specification, {"ordinal", "command", "executable", "nonce"})
        bridge.require(type(specification["ordinal"]) is int and specification["ordinal"] == 0,
                       "FirstNodeProtocolOrdinalRequired")
        handler = protocol.RootProtocolHandler(reservation=reservation, ledger=self.ledger,
            case=registration["case"], ordinal=0, command=specification["command"],
            executable=specification["executable"], inventories=registration["inventories"])
        delegate_observations: list[dict[str, Any]] = []
        boundaries: list[dict[str, str]] = []
        def mark(stage: str) -> None:
            bridge.require(len(boundaries) < 128, "DiagnosticBoundaryBound")
            boundaries.append({"stage": stage, "monotonic_ns": str(time.monotonic_ns())})
        def derive(pid: int, end: float) -> dict[str, Any]:
            # Fresh actor/guardian and delegate/actor share one observation below.
            for name in ("actor_source", "client_source", "verification_source"):
                mark(name + ".begin")
                bridge.require(bridge.binding(Path(payload[name]["path"]), end) == payload[name],
                               "RootRegisteredNodeSourceDrift")
                mark(name + ".end")
            mark("lineage.begin")
            observed = reservation.observe_descendant(pid, end)
            mark("lineage.end")
            bridge.require(len(delegate_observations) < 8, "DelegateObservationBound")
            delegate_observations.append(observed)
            mark("delegate_validation.begin")
            peer = bridge.identity_fields(observed["child"])
            bridge.require(bridge.identity_fields(observed["parent"]) == actor
                           and peer["argv"] == delegate["command"] and peer["executable"] == delegate["executable"]
                           and bridge.binding(source, end) == delegate["source"], "RootRegisteredOriginalDelegateRequired")
            mark("delegate_validation.end")
            return peer
        original_window_started = time.monotonic_ns()
        original_end = min(time.monotonic() + 5, workflow_end)
        def observed_handler(request: dict[str, Any], end: float) -> str:
            mark("handler.begin")
            reply = handler(request, end)
            mark("handler.end")
            return reply
        def serve() -> None:
            try:
                mark("exchange.begin")
                self.server.exchange_delegate(actor, specification["nonce"], original_deadline=original_end,
                                               derive=derive, handler=observed_handler)
                mark("exchange.end")
                bridge.require(self.server.last_exchange is not None, "OriginalExchangeReceiptRequired")
                self.exchanges.append(bridge.decode(bridge.canonical({**cast(dict[str, Any], self.server.last_exchange),
                    "delegate_observations": delegate_observations,
                    "original_window_started_ns": str(original_window_started)})))
            except BaseException as error:
                frames: list[dict[str, Any]] = []
                trace = error.__traceback__
                while trace is not None and len(frames) < 32:
                    frames.append({"function": trace.tb_frame.f_code.co_name[:128], "line": trace.tb_lineno})
                    trace = trace.tb_next
                self.failure_diagnostics.append({"schema": "cigar.node-route-failure-diagnostic.v1",
                    "original_window_started_ns": str(original_window_started),
                    "original_window_end_ns": str(int(original_end * 1_000_000_000)),
                    "failure_ns": str(time.monotonic_ns()), "boundaries": boundaries,
                    "delegate_observations": delegate_observations, "trace": frames,
                    "trace_truncated": trace is not None, "acceptance_authenticated": False})
                self.errors.append(error)
        self.thread = threading.Thread(target=serve)
        self.thread.start()
        inventory.deadline(actor_end)
