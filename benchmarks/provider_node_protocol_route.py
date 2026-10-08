"""ROOT-derived Node delegate route, with actual actor-owned protocol parent."""
from __future__ import annotations

import subprocess
from pathlib import Path
import threading
import time
from typing import Any

import provider_actor_replay as replay
import provider_inventory as inventory
import provider_lineage as lineage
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
        def derive(pid: int, end: float) -> dict[str, Any]:
            reservation.validate(end)
            for name in ("actor_source", "client_source", "verification_source"):
                bridge.require(bridge.binding(Path(payload[name]["path"]), end) == payload[name],
                               "RootRegisteredNodeSourceDrift")
            observed = lineage.observe_lineage(pid, actor["pid"], original_deadline=end)
            peer = bridge.identity_fields(observed["child"])
            bridge.require(bridge.identity_fields(observed["parent"]) == actor
                           and peer["argv"] == delegate["command"] and peer["executable"] == delegate["executable"]
                           and bridge.binding(source, end) == delegate["source"], "RootRegisteredOriginalDelegateRequired")
            return peer
        original_end = min(time.monotonic() + 5, workflow_end)
        def serve() -> None:
            try:
                self.server.exchange_delegate(actor, specification["nonce"], original_deadline=original_end,
                                               derive=derive, handler=handler)
                bridge.require(self.server.last_exchange is not None, "OriginalExchangeReceiptRequired")
                self.exchanges.append(bridge.decode(bridge.canonical(self.server.last_exchange)))
            except BaseException as error:
                self.errors.append(error)
        self.thread = threading.Thread(target=serve)
        self.thread.start()
        inventory.deadline(actor_end)
