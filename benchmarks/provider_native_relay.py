"""ROOT-owned native issuance relay; original actor owns the actual native child.

This is a diagnostic prerequisite component, not SDK/endurance acceptance.
"""
from __future__ import annotations

import base64
import os
from pathlib import Path
import sys
import threading
import time
from typing import Any, cast

import provider_actor_gate as gates
import provider_actor_replay as replay
import provider_inventory as inventory
import provider_issuer
import provider_launch_transport as transport
import provider_protocol_exchange as protocol
import provider_process as observer
import provider_signed_bridge as bridge


class RootNativeRelay:
    """A fresh RAM-only key is ROOT-owned BEFORE registered native argv exists.

    Preparation has its own bounded setup clock. begin() opens the actual native
    window once; neither actor/delegate frames nor issuer lease can renew it.
    """
    def __init__(self, ledger: gates.ActorGateLedger, server: transport.RootPeerTransport) -> None:
        bridge.require(type(ledger) is gates.ActorGateLedger and type(server) is transport.RootPeerTransport,
                       "RootOwnedNativeRelayRequired")
        bridge.require(sys.platform in ("darwin", "linux"), "NativeRelayPlatformUnsupported")
        self.ledger, self.server = ledger, server
        self.issuer = provider_issuer.OriginalIssuer(node=ledger.node, program=ledger.program, shared_cleanup_budget=True)
        self.reservation: protocol.RootGuardianReservation | None = None
        self.end = 0.0
        self.end_ns = 0
        self.posix_end_ns = 0
        self.bootstrap: dict[str, Any] | None = None
        self.registration: dict[str, Any] | None = None
        self.errors: list[BaseException] = []
        self.exchanges: list[dict[str, Any]] = []
        self.observations: list[dict[str, Any]] = []
        self.thread: threading.Thread | None = None
        self.closed = False
        self.claimed = False
        self.token: object | None = None
        self.cleanup_errors: list[str] = []
        self.cleanup_end: float | None = None
        self.cleanup_lock = threading.Lock()

    def begin(self, reservation: protocol.RootGuardianReservation, *, end: float,
              delegate: dict[str, Any] | None = None) -> dict[str, Any]:
        try:
            return self._begin(reservation, end=end, delegate=delegate)
        except BaseException as error:
            self.closed = True
            self.errors.append(error)
            self.dispose_issuer()
            raise

    def _begin(self, reservation: protocol.RootGuardianReservation, *, end: float,
              delegate: dict[str, Any] | None = None) -> dict[str, Any]:
        """ROOT supplies the admitted actor reservation and registered peer variant."""
        bridge.require(self.bootstrap is None and not self.closed and type(reservation) is protocol.RootGuardianReservation,
                       "RootNativeWindowAlreadyOpenedOrMissingReservation")
        end = bridge.caller_deadline(end)
        reservation.validate(end)
        registration = replay.read(self.ledger.registration, end)
        inventory.closed(registration["payload"]["native"], {"worker", "mode", "ordinal"})
        specification = registration["payload"]["native"]
        bridge.require(specification["mode"] in ("--graph", "--broker") and type(specification["ordinal"]) is int
                       and specification["ordinal"] == 0, "RootNativeInitialSpecificationRequired")
        bridge.descriptor(specification["worker"])
        bridge.require(bridge.binding(Path(specification["worker"]["path"]), end) == specification["worker"],
                       "RootRegisteredNativeWorkerOrigin")
        records = [record for record, pin in zip(self.ledger.records, self.ledger.record_pins)
                   if pin == reservation.actor_proof and record.get("role") == "actor" and record.get("released") is True]
        bridge.require(len(records) == 1 and records[0]["case"] == registration["case"]
                       and records[0]["request"]["child"] == reservation.actor, "RootAdmittedOriginalActorRequired")
        if delegate is not None:
            inventory.closed(delegate, {"command", "source", "executable"})
            bridge.descriptor(delegate["source"])
            bridge.descriptor(delegate["executable"])
            bridge.require(registration["payload"].get("native_delegate") == delegate,
                           "RootRegisteredNativeDelegateRequired")
            bridge.require(bridge.binding(Path(delegate["source"]["path"]), end) == delegate["source"],
                           "RootRegisteredNativeDelegateSourceDrift")
        self.issuer.revalidate_original_input(end)
        key = base64.b64decode(self.issuer.ready["public_spki"], validate=True)
        bridge.require(len(key) == 44 and key[:12].hex() == "302a300506032b6570032100", "RootNativeKeyRequired")
        root_identity = bridge.identity_fields(observer.observe(os.getpid(), original_deadline=end))
        self.reservation, self.registration = reservation, registration
        # Once-opened native clocks start AFTER prior key/setup validation.
        started = time.monotonic_ns()
        self.end_ns = min(started + 5_000_000_000, int(reservation.workflow_deadline * 1_000_000_000))
        self.end = self.end_ns / 1_000_000_000
        posix_started = time.clock_gettime_ns(time.CLOCK_MONOTONIC)
        self.posix_end_ns = posix_started + min(5_000_000_000, max(0, self.end_ns - time.monotonic_ns()))
        self.token, nonce = self.ledger.reserve_native(registration["case"], self.issuer)
        argv = [specification["worker"]["path"], "--native-initial-root-signed-v1", key[12:].hex(),
                registration["case"], nonce, "posix-clock-monotonic.v1", str(self.posix_end_ns), specification["mode"]]
        self.bootstrap = {"schema": "cigar.root-native-window-bootstrap.v1", "scope": "signed-observation-only",
            "acceptance_enabled": False, "case": registration["case"], "nonce": nonce, "ordinal": 0,
            "command": argv, "worker": specification["worker"], "actor": reservation.actor,
            "framework_started_ns": str(started), "framework_deadline_ns": str(self.end_ns),
            "posix_started_ns": str(posix_started), "posix_deadline_ns": str(self.posix_end_ns),
            "public_spki": self.issuer.ready["public_spki"], "key_sha256": self.issuer.ready["key_sha256"],
            "provider_identity": self.issuer.original, "provider_program": self.issuer.program, "provider_node": self.issuer.node,
            "socket": str(self.server.path), "socket_pin": list(self.server.pin), "root_identity": root_identity}
        def derive(pid: int, original_end: float) -> dict[str, Any]:
            if delegate is None:
                raise ValueError("RootNativeDelegateNotRegistered")
            actual = reservation.observe_descendant(pid, original_end)
            peer = bridge.identity_fields(actual["child"])
            bridge.require(peer["argv"] == delegate["command"] and peer["executable"] == delegate["executable"]
                           and bridge.binding(Path(delegate["source"]["path"]), original_end) == delegate["source"],
                           "RootOriginalNativeDelegateRequired")
            self.observations.append(actual)
            bridge.require(len(self.observations) <= 4, "NativeDelegateBoundaryBound")
            return peer
        def serve() -> None:
            try:
                if delegate is None:
                    self.server.exchange(reservation.actor, nonce, original_deadline=self.end, handler=self.handle)
                else:
                    self.server.exchange_delegate(reservation.actor, nonce, original_deadline=self.end,
                                                  derive=derive, handler=self.handle)
                bridge.require(self.server.last_exchange is not None, "NativeRootExchangeReceiptRequired")
                self.exchanges.append(bridge.decode(bridge.canonical(cast(dict[str, Any], self.server.last_exchange))))
            except BaseException as error:
                self.errors.append(error)
            finally:
                self.dispose_issuer()
        self.thread = threading.Thread(target=serve, name="cigar-root-native-relay")
        try:
            self.thread.start()
        except BaseException:
            self.dispose_issuer()
            self.closed = True
            raise
        self.check()
        public = bridge.decode(bridge.canonical(self.bootstrap))
        bridge.require(type(public) is dict, "ClosedNativeBootstrapRequired")
        return cast(dict[str, Any], public)

    def check(self) -> None:
        inventory.deadline(self.end)
        bridge.require(time.monotonic_ns() < self.end_ns
                       and time.clock_gettime_ns(time.CLOCK_MONOTONIC) < self.posix_end_ns,
                       "RootOriginalNativeWindowExpired")

    def handle(self, frame: dict[str, Any], end: float) -> str:
        bridge.require(not self.claimed and not self.closed and end <= self.end,
                       "RootNativeWindowReplayOrDeadline")
        self.claimed = True
        self.check()
        request = bridge.decode(frame["payload"].encode("ascii") + b"\n")
        inventory.closed(request, {"schema", "case", "child_pid", "ordinal"})
        bootstrap, reservation, registration = self.bootstrap, self.reservation, self.registration
        bridge.require(bootstrap is not None and reservation is not None and registration is not None,
                       "RootNativeWindowNotOpened")
        assert bootstrap is not None and reservation is not None and registration is not None
        bridge.require(request["schema"] == "cigar.original-native-initial-launch.v1"
                       and request["case"] == bootstrap["case"] and type(request["ordinal"]) is int
                       and request["ordinal"] == 0 and frame["nonce"] == bootstrap["nonce"],
                       "RootOriginalNativeLaunchScopeRequired")
        inventory.integer(request["child_pid"], 1, 2**31 - 1)
        actual = reservation.observe_descendant(request["child_pid"], end)
        child = bridge.identity_fields(actual["child"])
        bridge.require(child["argv"] == bootstrap["command"] and child["executable"] == bootstrap["worker"]
                       and bridge.identity_fields(actual["parent"]) == reservation.actor,
                       "RootOriginalNativeParentCommandRequired")
        proof = self.ledger.authorize_role(request["child_pid"], reservation.actor["pid"],
            case=bootstrap["case"], role="native-initial", ordinal=0, inventories=registration["inventories"],
            end=end, root_nonce=bootstrap["nonce"], native_issuer=self.issuer, native_token=self.token)
        self.check()
        final = reservation.observe_descendant(request["child_pid"], end)
        bridge.require(bridge.identity_fields(final["child"]) == child
                       and bridge.identity_fields(final["parent"]) == reservation.actor,
                       "RootOriginalNativeChangedBeforeReply")
        self.check()
        return protocol.canonical_text(proof)

    def dispose_issuer(self) -> None:
        try:
            with self.cleanup_lock:
                if self.cleanup_end is None:
                    self.cleanup_end = self.issuer.begin_cleanup()
                self.issuer.dispose(original_cleanup_deadline=self.cleanup_end)
        except BaseException as error:
            self.cleanup_errors.append(type(error).__name__)

    def close(self) -> None:
        self.closed = True
        with self.cleanup_lock:
            if self.cleanup_end is None:
                self.cleanup_end = self.issuer.begin_cleanup()
            cleanup_end = self.cleanup_end
        try:
            if self.thread is not None:
                self.thread.join(max(0, cleanup_end - time.monotonic()))
                bridge.require(not self.thread.is_alive(), "OriginalNativeRelayThreadUnjoined")
        finally:
            # Never race stream ownership with a still-running server handler.
            if self.thread is None or not self.thread.is_alive():
                self.dispose_issuer()


class RootNativeRoute:
    """Opaque ROOT callback joined to real guardian-owned actor startup.

    The actor receives only a pathname/public window and an independently
    ROOT-supplied root identity in its already registered work payload.
    """
    def __init__(self, relay: RootNativeRelay, bootstrap_path: Path) -> None:
        bridge.require(type(relay) is RootNativeRelay and bootstrap_path.is_absolute()
                       and bootstrap_path.parent.resolve() == bootstrap_path.parent
                       and not bootstrap_path.exists(), "RootNativeBootstrapDestinationRequired")
        self.relay = relay
        self.bootstrap_path = bootstrap_path
        self.bootstrap_pin: dict[str, Any] | None = None

    def reserve(self, guardian: Any, birth: dict[str, Any], proof: dict[str, Any],
                actor_end: float, workflow_end: float) -> None:
        matches = [record for record, pin in zip(self.relay.ledger.records, self.relay.ledger.record_pins)
                   if pin == proof and record.get("role") == "actor" and record.get("released") is True]
        bridge.require(len(matches) == 1, "PreviouslyRootAdmittedActorRequired")
        registration = replay.read(self.relay.ledger.registration, actor_end)
        payload = registration["payload"]
        bridge.require(payload["window_path"] == str(self.bootstrap_path), "RootNativeWindowDestinationRequired")
        reservation = protocol.RootGuardianReservation(guardian, birth, matches[0]["request"]["child"], proof,
                                                       end=actor_end, workflow_deadline=workflow_end)
        public = self.relay.begin(reservation, end=actor_end, delegate=payload.get("native_delegate"))
        bridge.require(public["root_identity"] == payload["root_identity"], "IndependentRootOriginJoinRequired")
        self.bootstrap_pin = gates.publish(self.bootstrap_path, public, original_deadline=self.relay.end)

    def finish(self) -> None:
        self.relay.close()

    def retain(self, output: Path) -> dict[str, Any]:
        end = time.monotonic() + 5
        errors = [{"error_class": type(error).__name__, "error": str(error)[:128]}
                  for error in self.relay.errors]
        record = {"schema": "cigar.root-native-relay-evidence.v1", "acceptance_authenticated": False,
                  "release_qualified": False, "bootstrap": self.bootstrap_pin,
                  "delegate_observations": self.relay.observations, "exchanges": self.relay.exchanges,
                  "errors": errors, "cleanup_errors": self.relay.cleanup_errors,
                  "issuer_receipt": self.relay.issuer.receipt}
        failed = {}
        for index, error in enumerate(self.relay.errors):
            if isinstance(error, bridge.OwnedFailure):
                streams = {}
                for name, body in (("stdout", error.stdout), ("stderr", error.stderr)):
                    bridge.require(len(body) <= bridge.LIMIT, "NativeRelayFailureStreamBound")
                    path = output / f"native-verifier-{index}-{name}.log"
                    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                    with os.fdopen(fd, "wb") as stream:
                        stream.write(body)
                    streams[name] = bridge.binding(path, end)
                failed[str(index)] = {"receipt": error.receipt, "streams": streams}
        record["failed_verifiers"] = failed
        return gates.publish(output / "root-native-evidence.json", record, original_deadline=end)
