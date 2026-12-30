"""Explicit same-host broker. No discovery, public binds, provider calls or automatic retries."""

from __future__ import annotations

import copy
import errno
import hashlib
import hmac
import json
import math
import os
import secrets
import select
import socket
import threading
import time
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal, Self, cast

import cigar_sdk.native_admission as _native_admission
from cigar_sdk._json_frame import FrameEncodingError, encode_frame
from cigar_sdk.broker_types import (
    LocalBrokerAgentLimits,
    LocalBrokerAgentQueueLimits,
    LocalBrokerCapabilities,
    LocalBrokerConnectionConfig,
    LocalBrokerContext,
    LocalBrokerExecutionBinding,
    LocalBrokerExecutionHandoff,
    LocalBrokerExecutionReview,
    LocalBrokerLimits,
    LocalBrokerNegotiatedConnectionConfig,
    LocalBrokerPressureDiagnostics,
    LocalBrokerProposal,
    LocalBrokerProposalStatus,
    LocalBrokerQueueLimits,
    LocalBrokerSourceDeltaIdentity,
    LocalBrokerSourceDeltaStatus,
    LocalBrokerSourceProvenance,
    LocalBrokerSourceReceipt,
    LocalBrokerSourceRevision,
    LocalBrokerSourceTransaction,
    LocalBrokerStorageDiagnostics,
    LocalBrokerStorageOptions,
    LocalBrokerSubmission,
    LocalBrokerTransportLimits,
    LocalBudgetPreflight,
    LocalModelBudget,
    LocalRankedExplanation,
)
from cigar_sdk.context import _WorkerChannel, _WorkerTransportError
from cigar_sdk.context_types import (
    LocalAnswerDraft,
    LocalAnswerPolicy,
    LocalCitation,
    LocalClaimReview,
    LocalContextLimits,
    LocalContextRequest,
    LocalDocument,
    LocalEdgeKind,
    LocalRankedContextRequest,
    LocalSelectionExplanation,
    LocalViewAssessment,
    LocalViewSpec,
)
from cigar_sdk.local_runtime import LOCAL_CONTEXT_CORE_VERSION, LocalContextError
from cigar_sdk.telemetry import LocalTelemetryBuffer

_REQUEST_ENCODING_ERRORS = (ValueError, TypeError, UnicodeError, RecursionError)
_PROTOCOL = "cigar.context-broker.v1"
_MAX_FRAME = 2 * 1024 * 1024
_MAX_RESPONSE = 8 * 1024 * 1024
_MAX_HANDSHAKE = 1024
_ERRORS = frozenset(
    {
        "AccessDenied",
        "Stale",
        "Conflict",
        "Quota",
        "InvalidInput",
        "Unavailable",
        "LimitExceeded",
        "RequiredUnavailable",
        "BudgetUnsatisfiable",
        "Tokenizer",
        "Integrity",
        "BaseMismatch",
        "Expired",
        "Cancelled",
        "Closed",
    }
)


class LocalBrokerError(LocalContextError):
    """Content-free failure. dispatched=None means the sent operation's outcome is unknown.

    False proves no operation was dispatched; True accompanies a known server failure.
    No outcome causes this library to retry a command automatically.
    """

    def __init__(self, code: str, *, dispatched: bool | None = False) -> None:
        self.dispatched = dispatched
        super().__init__(code)


def _hex(value: object) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


def _strict_loads(frame: bytes) -> Any:
    def members(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError
            result[key] = value
        return result

    def nonfinite(_: str) -> Any:
        raise ValueError

    return json.loads(frame.decode("utf-8"), object_pairs_hook=members, parse_constant=nonfinite)


def _result(reply: Any, request_id: int, timing_sink: dict[str, int] | None = None) -> Any:
    if (
        not isinstance(reply, dict)
        or set(reply) != {"protocol", "id", "outcome", "timing"}
        or reply["protocol"] != _PROTOCOL
        or type(reply["id"]) is not int
        or reply["id"] != request_id
    ):
        raise ValueError
    timing = reply["timing"]
    if not isinstance(timing, dict) or set(timing) != {"queue_us", "service_us"}:
        raise ValueError
    if any(type(value) is not int or not 0 <= value <= 9_007_199_254_740_991 for value in timing.values()):
        raise ValueError
    outcome = reply["outcome"]
    if not isinstance(outcome, dict):
        raise ValueError
    if timing_sink is not None:
        timing_sink.update(timing)
    if outcome.get("status") == "ok" and set(outcome) == {"status", "result"}:
        return outcome["result"]
    if (
        set(outcome) != {"status", "error", "dispatched"}
        or outcome["status"] != "error"
        or outcome["error"] not in _ERRORS
        or type(outcome["dispatched"]) is not bool
    ):
        raise ValueError
    raise LocalBrokerError(outcome["error"], dispatched=outcome["dispatched"])


@dataclass(frozen=True, slots=True, repr=False)
class LocalBrokerConnection:
    """One host-issued grant. Repr is redacted; export() is sensitive protected-IPC material."""

    port: int
    epoch: str
    secret: str
    agent_capabilities_supported: bool | None = field(default=None, repr=False, compare=False, kw_only=True)

    def __post_init__(self) -> None:
        if self.agent_capabilities_supported is not None and type(self.agent_capabilities_supported) is not bool:
            raise LocalBrokerError("InvalidInput")
        if (
            type(self.port) is not int
            or not 1 <= self.port <= 65535
            or type(self.epoch) is not str
            or type(self.secret) is not str
            or not _hex(self.epoch)
            or not _hex(self.secret)
        ):
            raise LocalBrokerError("InvalidInput")

    def __repr__(self) -> str:
        return "LocalBrokerConnection(<redacted>)"

    def export(self) -> LocalBrokerConnectionConfig:
        """Copy credentials for protected IPC to one agent. Never log the returned dictionary."""
        return {
            "schema": "cigar.broker-client.v1",
            "host": "127.0.0.1",
            "port": self.port,
            "epoch": self.epoch,
            "secret": self.secret,
        }

    def export_negotiated(self) -> LocalBrokerNegotiatedConnectionConfig:
        """Opt-in trusted IPC declaration, not a remotely authenticated capability proof."""
        return {
            "schema": "cigar.broker-client.v2",
            "host": "127.0.0.1",
            "port": self.port,
            "epoch": self.epoch,
            "secret": self.secret,
            "agent_capabilities_supported": self.agent_capabilities_supported,
        }

    @classmethod
    def from_config(cls, config: LocalBrokerConnectionConfig | LocalBrokerNegotiatedConnectionConfig) -> Self:
        if type(config) is not dict or len(config) not in {5, 6}:
            raise LocalBrokerError("InvalidInput")
        if any(type(key) is not str for key in config):
            raise LocalBrokerError("InvalidInput")
        if (
            any(type(config.get(name)) is not str for name in ("schema", "host", "epoch", "secret"))
            or type(config.get("port")) is not int
        ):
            raise LocalBrokerError("InvalidInput")
        schema = config.get("schema")
        expected = {"schema", "host", "port", "epoch", "secret"}
        if schema == "cigar.broker-client.v2":
            expected.add("agent_capabilities_supported")
        elif schema != "cigar.broker-client.v1":
            raise LocalBrokerError("InvalidInput")
        if set(config) != expected or config.get("host") != "127.0.0.1":
            raise LocalBrokerError("InvalidInput")
        declaration = config.get("agent_capabilities_supported")
        if declaration is not None and type(declaration) is not bool:
            raise LocalBrokerError("InvalidInput")
        return cls(config["port"], config["epoch"], config["secret"], agent_capabilities_supported=declaration)


class LocalContextBroker(_WorkerChannel):
    """Trusted owner of one shared graph. Keep this object and its pipes outside agent control.

    Uses the existing PID guard and bounded, non-masking process cleanup. A host transport
    failure closes the broker because the host mutation may have completed. No restart/retry.
    """

    def __init__(
        self,
        domain: str,
        *,
        worker_path: str | Path | None = None,
        timeout: float = 30.0,
        native_admission: _native_admission.NativeAdmissionOptions | None = None,
        graph: LocalContextLimits | None = None,
        retention: LocalBrokerLimits | None = None,
        queues: LocalBrokerQueueLimits | None = None,
        transport: LocalBrokerTransportLimits | None = None,
        storage: LocalBrokerStorageOptions | None = None,
        storage_mode: Literal["sqlite-checkpoint.v1", "sqlite-rows.v1"] = "sqlite-checkpoint.v1",
    ) -> None:
        if storage_mode not in {"sqlite-checkpoint.v1", "sqlite-rows.v1"} or (
            storage_mode == "sqlite-rows.v1" and storage is None
        ):
            raise LocalBrokerError("InvalidInput")
        try:
            super().__init__(worker_path, timeout, ("--broker",), native_admission)
        except LocalContextError as error:
            raise LocalBrokerError(error.code) from None
        try:
            hello = self._call(
                {
                    "op": "init_rows" if storage_mode == "sqlite-rows.v1" else "init",
                    "domain": domain,
                    "graph": graph or {},
                    "retention": retention or {},
                    "queues": queues or {},
                    "transport": transport or {},
                    **({"storage": storage} if storage is not None else {}),
                }
            )
            if (
                not isinstance(hello, dict)
                or hello.get("protocol") != _PROTOCOL
                or hello.get("core_version") != LOCAL_CONTEXT_CORE_VERSION
                or hello.get("host") != "127.0.0.1"
                or type(hello.get("port")) is not int
                or not 1 <= hello["port"] <= 65535
                or not _hex(hello.get("epoch"))
                or hello.get("max_frame_bytes") != _MAX_FRAME
                or hello.get("max_response_bytes") != _MAX_RESPONSE
                or hello.get("host_max_frame_bytes") != 32 * 1024 * 1024
                or hello.get("host_max_response_bytes") != 64 * 1024 * 1024
                or hello.get("requires_hol_services") is not False
                or hello.get("execution") != "single-owner-fair-dispatch"
            ):
                raise LocalBrokerError("IncompatibleWorker", dispatched=None)
            features = hello.get("capabilities")
            if (
                not isinstance(features, list)
                or len(features) > 64
                or any(type(value) is not str or len(value) > 128 for value in features)
                or "mutual_grant_proof.v1" not in features
            ):
                raise LocalBrokerError("IncompatibleWorker", dispatched=None)
            self._hello = cast(LocalBrokerCapabilities, copy.deepcopy(hello))
            if storage is not None:
                stored = hello.get("storage")
                if (
                    not isinstance(stored, dict)
                    or set(stored) != {"mode", "restored"}
                    or stored["mode"] != storage_mode
                    or type(stored["restored"]) is not bool
                ):
                    raise LocalBrokerError("IncompatibleWorker", dispatched=None)
                if storage_mode == "sqlite-rows.v1" and "storage.sqlite-rows.v1" not in features:
                    raise LocalBrokerError("IncompatibleWorker", dispatched=None)
        except BaseException:
            self.close()
            raise

    def _load_reply(self, value: bytes) -> Any:
        return _strict_loads(value)

    def _decode_reply(self, reply: Any, request_id: int) -> Any:
        return _result(reply, request_id)

    def _call(self, command: dict[str, Any]) -> Any:
        try:
            return super()._call(command)
        except LocalBrokerError:
            raise
        except LocalContextError as error:
            uncertain = error.code in {"Transport", "Timeout"}
            dispatched = error.dispatched if isinstance(error, _WorkerTransportError) else None if uncertain else False
            raise LocalBrokerError(error.code, dispatched=dispatched) from None

    def close_gracefully(self, *, timeout_seconds: float = 5.0) -> None:
        """Drain host work, acknowledge close and join the original worker.

        Failure is sticky: no close command is retried. Abortive close remains
        available for cleanup; a failed acknowledgement does not prove rollback.
        """
        try:
            self._close_gracefully(timeout_seconds)
        except LocalBrokerError:
            raise
        except LocalContextError as error:
            dispatched = error.dispatched if isinstance(error, _WorkerTransportError) else False
            raise LocalBrokerError(error.code, dispatched=dispatched) from None

    def capabilities(self) -> LocalBrokerCapabilities:
        self._ensure_process_owner()
        if self._closed:
            raise LocalBrokerError("Closed")
        return copy.deepcopy(self._hello)

    def storage_diagnostics(self) -> LocalBrokerStorageDiagnostics:
        """Host-only fixed-size persistence phases; no content or source identifiers."""
        if "storage_diagnostics.v1" not in self.capabilities()["capabilities"]:
            raise LocalBrokerError("IncompatibleWorker")
        return cast(LocalBrokerStorageDiagnostics, self._call({"op": "storage_diagnostics"}))

    def pressure_diagnostics(self) -> LocalBrokerPressureDiagnostics:
        """Aggregate native host accounting, without retained identifiers or content."""
        if "pressure_diagnostics.v1" not in self.capabilities()["capabilities"]:
            raise LocalBrokerError("IncompatibleWorker", dispatched=False)
        return cast(LocalBrokerPressureDiagnostics, self._call({"op": "pressure_diagnostics"}))

    def grant(
        self,
        view: LocalViewSpec,
        *,
        limits: LocalBrokerAgentLimits | None = None,
        queue: LocalBrokerAgentQueueLimits | None = None,
        lease_ms: int = 300_000,
    ) -> LocalBrokerConnection:
        result = self._call(
            {"op": "grant", "spec": {"view": view, "limits": limits or {}, "lease_ms": lease_ms}, "queue": queue or {}}
        )
        try:
            if (
                not isinstance(result, dict)
                or set(result) != {"epoch", "secret"}
                or result["epoch"] != self._hello["epoch"]
            ):
                raise ValueError
            return LocalBrokerConnection(
                self._hello["port"],
                result["epoch"],
                result["secret"],
                agent_capabilities_supported="agent_capabilities.v1" in self._hello["capabilities"],
            )
        except (ValueError, TypeError, KeyError, LocalBrokerError):  # fmt: skip
            self.close()
            raise LocalBrokerError("Transport", dispatched=None) from None

    def revoke(self, agent: str) -> bool:
        return cast(bool, self._call({"op": "revoke", "agent": agent}))

    def source_revision(self, source: str) -> LocalBrokerSourceRevision:
        return cast(LocalBrokerSourceRevision, self._call({"op": "source_revision", "source": source}))

    def replace_source(
        self,
        source: str,
        expected: LocalBrokerSourceRevision,
        documents: list[LocalDocument],
        provenance: LocalBrokerSourceProvenance,
    ) -> LocalBrokerSourceReceipt:
        return cast(
            LocalBrokerSourceReceipt,
            self._call(
                {
                    "op": "replace_source",
                    "source": source,
                    "expected": expected,
                    "documents": documents,
                    "provenance": provenance,
                }
            ),
        )

    def patch_source(
        self,
        source: str,
        expected: LocalBrokerSourceRevision,
        documents: list[LocalDocument],
        removed: list[str],
        provenance: LocalBrokerSourceProvenance,
    ) -> LocalBrokerSourceReceipt:
        """Host-only named document delta; exact CAS, no retry or cross-source deletion."""
        if "source_delta.v1" not in self.capabilities()["capabilities"]:
            raise LocalBrokerError("IncompatibleWorker", dispatched=False)
        return cast(
            LocalBrokerSourceReceipt,
            self._call(
                {
                    "op": "patch_source",
                    "source": source,
                    "expected": expected,
                    "documents": documents,
                    "removed": removed,
                    "provenance": provenance,
                }
            ),
        )

    def _require_delta_receipts(self) -> None:
        if "source_delta_receipts.v1" not in self.capabilities()["capabilities"]:
            raise LocalBrokerError("IncompatibleWorker", dispatched=False)

    def prepare_source_delta(
        self,
        source: str,
        expected: LocalBrokerSourceRevision,
        documents: list[LocalDocument],
        removed: list[str],
        provenance: LocalBrokerSourceProvenance,
        *,
        nonce: str | None = None,
    ) -> LocalBrokerSourceDeltaIdentity:
        """Read-only identity. Retain it before checked dispatch; it grants no admission authority."""
        self._require_delta_receipts()
        nonce = secrets.token_hex(32) if nonce is None else nonce
        value = self._call(
            {
                "op": "identify_source_delta",
                "source": source,
                "expected": expected,
                "documents": documents,
                "removed": removed,
                "provenance": provenance,
                "nonce": nonce,
            }
        )
        if (
            not isinstance(value, dict)
            or set(value) != {"request_key", "nonce", "payload_sha256"}
            or not all(_hex(value[key]) for key in value)
            or value["nonce"] != nonce
        ):
            raise LocalBrokerError("Transport", dispatched=None)
        return cast(LocalBrokerSourceDeltaIdentity, value)

    def patch_source_checked(
        self,
        identity: LocalBrokerSourceDeltaIdentity,
        source: str,
        expected: LocalBrokerSourceRevision,
        documents: list[LocalDocument],
        removed: list[str],
        provenance: LocalBrokerSourceProvenance,
        *,
        receipt_lifetime_ms: int = 300_000,
    ) -> LocalBrokerSourceReceipt:
        """One checked dispatch. Uncertainty requires explicit receipt lookup; never retries."""
        self._require_delta_receipts()
        return cast(
            LocalBrokerSourceReceipt,
            self._call(
                {
                    "op": "patch_source_checked",
                    "identity": identity,
                    "source": source,
                    "expected": expected,
                    "documents": documents,
                    "removed": removed,
                    "provenance": provenance,
                    "receipt_lifetime_ms": receipt_lifetime_ms,
                }
            ),
        )

    def source_delta_receipt(self, identity: LocalBrokerSourceDeltaIdentity) -> LocalBrokerSourceDeltaStatus:
        """Return retained proof or unknown; a source revision alone is never proof."""
        self._require_delta_receipts()
        value = self._call({"op": "source_delta_receipt", "identity": identity})
        valid = isinstance(value, dict) and value.get("schema") == "cigar.source-delta-receipt.v1"
        if valid and value.get("status") == "unknown":
            valid = set(value) == {"schema", "status"}
        elif valid and value.get("status") == "admitted":
            receipt = value.get("receipt")
            valid = (
                set(value) == {"schema", "status", "receipt"}
                and isinstance(receipt, dict)
                and set(receipt) == {"identity", "admitted_revision", "recorded_at_ms", "expires_at_ms"}
                and receipt["identity"] == identity
            )
            if valid:
                revision = receipt["admitted_revision"]
                recorded, expires = receipt["recorded_at_ms"], receipt["expires_at_ms"]
                valid = (
                    isinstance(revision, dict)
                    and set(revision) == {"epoch", "version"}
                    and _hex(revision["epoch"])
                    and isinstance(revision["version"], str)
                    and revision["version"].isascii()
                    and revision["version"].isdigit()
                    and len(revision["version"]) <= 20
                    and str(int(revision["version"])) == revision["version"]
                    and int(revision["version"]) <= 2**64 - 1
                    and type(recorded) is int
                    and type(expires) is int
                    and 0 <= recorded <= 2**53 - 1
                    and 0 <= expires <= 2**53 - 1
                    and 1 <= expires - recorded <= 300_000
                )
        else:
            valid = False
        if not valid:
            raise LocalBrokerError("Transport", dispatched=None)
        return cast(LocalBrokerSourceDeltaStatus, value)

    def begin_source_replace(
        self,
        source: str,
        expected: LocalBrokerSourceRevision,
        provenance: LocalBrokerSourceProvenance,
        *,
        lease_ms: int = 60_000,
    ) -> LocalBrokerSourceTransaction:
        """Stage an atomic replacement privately; old evidence remains visible until commit."""
        self._require_source_batches()
        return cast(
            LocalBrokerSourceTransaction,
            self._call(
                {
                    "op": "begin_source_replace",
                    "source": source,
                    "expected": expected,
                    "provenance": provenance,
                    "lease_ms": lease_ms,
                }
            ),
        )

    def append_source_documents(self, transaction: LocalBrokerSourceTransaction, documents: list[LocalDocument]) -> int:
        """Append a nonempty batch atomically; return the total staged document count."""
        self._require_source_batches()
        return cast(
            int,
            self._call({"op": "append_source_documents", "transaction": transaction, "documents": documents}),
        )

    def commit_source_replace(self, transaction: LocalBrokerSourceTransaction) -> LocalBrokerSourceReceipt:
        """Consume staging and recheck source CAS/provenance before one atomic replacement."""
        self._require_source_batches()
        return cast(LocalBrokerSourceReceipt, self._call({"op": "commit_source_replace", "transaction": transaction}))

    def abort_source_replace(self, transaction: LocalBrokerSourceTransaction) -> bool:
        """Discard staging without changing evidence. An absent or wrong-epoch handle returns False."""
        self._require_source_batches()
        return cast(bool, self._call({"op": "abort_source_replace", "transaction": transaction}))

    def replace_source_batches(
        self,
        source: str,
        expected: LocalBrokerSourceRevision,
        batches: Iterable[list[LocalDocument]],
        provenance: LocalBrokerSourceProvenance,
        *,
        lease_ms: int = 60_000,
    ) -> LocalBrokerSourceReceipt:
        """Consume bounded batches then commit once. An empty iterable withdraws the source.

        Staging shares retention with tickets/proposals and expires within five minutes.
        On failure, best-effort abort preserves the primary exception. No automatic retry;
        a lost commit acknowledgement still has an unknown outcome and closes the owner.
        """
        transaction = self.begin_source_replace(source, expected, provenance, lease_ms=lease_ms)
        try:
            for batch in batches:
                self.append_source_documents(transaction, batch)
            return self.commit_source_replace(transaction)
        except BaseException:
            try:
                self.abort_source_replace(transaction)
            except BaseException:
                # Cleanup must never mask a caller failure or an uncertain commit outcome.
                pass
            raise

    def _require_source_batches(self) -> None:
        if "source_batches.v1" not in self.capabilities()["capabilities"]:
            raise LocalBrokerError("IncompatibleWorker")

    def provenance(self, source: str) -> LocalBrokerSourceProvenance | None:
        return cast(LocalBrokerSourceProvenance | None, self._call({"op": "provenance", "source": source}))

    def chunks_at_lines(self, document: LocalDocument, starts: list[int]) -> list[LocalDocument]:
        """Host-only preprocessing; does not admit evidence or change its provenance."""
        if "document_boundaries.v1" not in self.capabilities()["capabilities"]:
            raise LocalBrokerError("IncompatibleWorker")
        return cast(list[LocalDocument], self._call({"op": "chunks_at_lines", "document": document, "starts": starts}))

    def set_edge(
        self,
        from_id: str,
        to_id: str,
        kind: LocalEdgeKind,
        present: bool,
        expected: dict[str, LocalBrokerSourceRevision],
    ) -> dict[str, LocalBrokerSourceRevision]:
        return cast(
            dict[str, LocalBrokerSourceRevision],
            self._call(
                {"op": "set_edge", "from": from_id, "to": to_id, "kind": kind, "present": present, "expected": expected}
            ),
        )

    def proposal(self, proposal_id: str) -> LocalBrokerProposal:
        return cast(LocalBrokerProposal, self._call({"op": "proposal", "proposal_id": proposal_id}))

    def admit_proposal(self, proposal_id: str, provenance: LocalBrokerSourceProvenance) -> LocalBrokerSourceReceipt:
        return cast(
            LocalBrokerSourceReceipt,
            self._call({"op": "admit_proposal", "proposal_id": proposal_id, "provenance": provenance}),
        )

    def reject_proposal(self, proposal_id: str) -> None:
        self._call({"op": "reject_proposal", "proposal_id": proposal_id})

    def submission(self, ticket: str) -> LocalBrokerSubmission:
        return cast(LocalBrokerSubmission, self._call({"op": "submission", "ticket": ticket}))

    def check_answer(
        self, ticket: str, submission_id: str, reviews: list[LocalClaimReview], policy: LocalAnswerPolicy | None = None
    ) -> LocalViewAssessment:
        return cast(
            LocalViewAssessment,
            self._call(
                {
                    "op": "check_answer",
                    "ticket": ticket,
                    "submission_id": submission_id,
                    "reviews": reviews,
                    "policy": policy or {},
                }
            ),
        )

    def bind_execution(
        self, ticket: str, submission_id: str, effect_id: str, intent_digest: str, review: LocalBrokerExecutionReview
    ) -> LocalBrokerExecutionBinding:
        """Bind the exact existing effect intent to current reviewed context. Does not authorize or send."""
        self._require_execution_handoff()
        return cast(
            LocalBrokerExecutionBinding,
            self._call(
                {
                    "op": "bind_execution",
                    "ticket": ticket,
                    "submission_id": submission_id,
                    "effect_id": effect_id,
                    "intent_digest": intent_digest,
                    "review": review,
                }
            ),
        )

    def take_execution_handoff(
        self, binding: LocalBrokerExecutionBinding, review: LocalBrokerExecutionReview
    ) -> LocalBrokerExecutionHandoff:
        """Consume once with current host review authority. Uncertain outcomes require effect reconciliation."""
        self._require_execution_handoff()
        return cast(
            LocalBrokerExecutionHandoff,
            self._call(
                {
                    "op": "take_execution_handoff",
                    "binding": binding,
                    "review": review,
                }
            ),
        )

    def _require_execution_handoff(self) -> None:
        if "execution_handoff.v1" not in self.capabilities()["capabilities"]:
            raise LocalBrokerError("IncompatibleWorker")


class LocalContextClient:
    """Restricted per-agent client. One fresh mutually authenticated connection per operation.

    Requests have a total deadline and bounded concurrency. No persistent socket or worker is
    owned by the client. Construct a fresh client after fork; send only its connection export
    through protected IPC. Losing one client does not close the host's graph.
    """

    def __init__(
        self,
        connection: LocalBrokerConnection,
        *,
        timeout: float = 30.0,
        queue_timeout_ms: int = 30_000,
        max_pending: int = 4,
        telemetry: LocalTelemetryBuffer | None = None,
    ) -> None:
        if (
            not isinstance(connection, LocalBrokerConnection)
            or type(timeout) not in {int, float}
            or not 0 < timeout <= 300
            or not math.isfinite(timeout)
            or type(queue_timeout_ms) is not int
            or not 1 <= queue_timeout_ms <= 86_400_000
            or type(max_pending) is not int
            or not 1 <= max_pending <= 128
            or (telemetry is not None and type(telemetry) is not LocalTelemetryBuffer)
        ):
            raise LocalBrokerError("InvalidInput")
        self._connection = connection
        self._timeout = timeout
        self._queue_timeout = queue_timeout_ms
        self._owner_pid = os.getpid()
        self._slots = threading.BoundedSemaphore(max_pending)
        self._max_pending = max_pending
        self._diagnostic_lock = threading.Lock()
        self._pending = 0
        self._cleanup_failures = 0
        self._telemetry_hook_closed = False
        self._telemetry_unconfirmed = 0
        self._telemetry_suppressed = 0
        self._last_cleanup_code: str | None = None
        self._last_call: dict[str, Any] | None = None
        self._capabilities: list[str] | None = None
        self._telemetry = telemetry

    def _call(
        self,
        command: dict[str, Any],
        *,
        timeout: float | None = None,
        cancel_event: threading.Event | None = None,
        _omit_policy: object | None = None,
        _known_unsupported: bool = False,
    ) -> Any:
        call_timeout = self._timeout if timeout is None else timeout
        if (
            type(call_timeout) not in {int, float}
            or not 0 < call_timeout <= 300
            or not math.isfinite(call_timeout)
            or (cancel_event is not None and not isinstance(cancel_event, threading.Event))
        ):
            raise LocalBrokerError("InvalidInput")
        if os.getpid() != self._owner_pid:
            raise LocalBrokerError("ForkedProcess")
        if cancel_event is not None and cancel_event.is_set():
            self._admission(command, "Cancelled")
            raise LocalBrokerError("Cancelled")
        if not self._slots.acquire(blocking=False):
            self._admission(command, "Busy")
            raise LocalBrokerError("Busy")
        with self._diagnostic_lock:
            self._pending += 1
        sent = False
        dispatch = "not_sent"
        started = time.perf_counter()
        outcome = "ok"
        timing: dict[str, int] = {}
        deadline = time.monotonic() + call_timeout
        try:

            def encoding_poll() -> None:
                if cancel_event is not None and cancel_event.is_set():
                    raise LocalBrokerError("Cancelled")
                _remaining(deadline)

            try:
                frame = encode_frame(
                    {"protocol": _PROTOCOL, "id": 1, "wait_ms": self._queue_timeout, "command": command},
                    _MAX_FRAME,
                    encoding_poll,
                    omit_policy=_omit_policy,
                )
            except FrameEncodingError as error:
                raise LocalBrokerError(error.code) from None
            except (ValueError, TypeError, UnicodeError, RecursionError):  # fmt: skip
                raise LocalBrokerError("InvalidInput") from None
            if len(frame) > _MAX_FRAME:
                raise LocalBrokerError("LimitExceeded")
            encoding_poll()
            if _known_unsupported:
                raise LocalBrokerError("IncompatibleWorker")
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as stream:
                stream.settimeout(_remaining(deadline))
                stream.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                if cancel_event is None:
                    stream.connect(("127.0.0.1", self._connection.port))
                else:
                    _connect(stream, self._connection.port, deadline, cancel_event)
                self._authenticate(stream, deadline, cancel_event)
                if cancel_event is not None and cancel_event.is_set():
                    raise LocalBrokerError("Cancelled")
                _remaining(deadline)
                # Mark uncertain before sending any command bytes, including a partial prefix.
                sent = True
                dispatch = "unknown"
                _send(stream, frame, deadline, cancel_event)
                result = _result(_strict_loads(_read(stream, _MAX_RESPONSE, deadline, cancel_event)), 1, timing)
                dispatch = "completed"
                return result
        except LocalBrokerError as error:
            outcome = error.code
            if timing:
                dispatch = (
                    "completed" if error.dispatched is True else "not_sent" if error.dispatched is False else "unknown"
                )
            if error.code == "Cancelled":
                raise LocalBrokerError("Cancelled", dispatched=None if sent else False) from None
            raise
        except TimeoutError:
            outcome = "Cancelled" if cancel_event is not None and cancel_event.is_set() else "Timeout"
            if outcome == "Cancelled":
                raise LocalBrokerError("Cancelled", dispatched=None if sent else False) from None
            raise LocalBrokerError("Timeout", dispatched=None if sent else False) from None
        except (OSError, ValueError, TypeError, KeyError, UnicodeError, RecursionError):  # fmt: skip
            outcome = "Cancelled" if cancel_event is not None and cancel_event.is_set() else "Transport"
            if outcome == "Cancelled":
                raise LocalBrokerError("Cancelled", dispatched=None if sent else False) from None
            raise LocalBrokerError("Transport", dispatched=None if sent else False) from None
        finally:
            with self._diagnostic_lock:
                self._pending -= 1
                self._last_call = {
                    "operation": command["op"],
                    "outcome": outcome,
                    "total_ms": (time.perf_counter() - started) * 1000,
                    "queue_us": timing.get("queue_us"),
                    "service_us": timing.get("service_us"),
                }
                diagnostic = self._last_call
                pending = self._pending
            self._slots.release()
            self._record_telemetry(diagnostic, dispatch, pending)

    def _admission(self, command: dict[str, Any], outcome: str) -> None:
        with self._diagnostic_lock:
            self._last_call = {
                "operation": command["op"],
                "outcome": outcome,
                "total_ms": 0,
                "queue_us": None,
                "service_us": None,
            }
            diagnostic = self._last_call
            pending = self._pending
        self._record_telemetry(diagnostic, "not_sent", pending)

    def _record_telemetry(self, diagnostic: dict[str, Any], dispatch: str, pending: int) -> None:
        if self._telemetry is not None:
            with self._diagnostic_lock:
                if self._telemetry_hook_closed:
                    self._telemetry_suppressed = min(9_007_199_254_740_991, self._telemetry_suppressed + 1)
                    return
            # No user callback, Meter, exporter or serialization on this path.
            try:
                LocalTelemetryBuffer.record(self._telemetry, **diagnostic, dispatch=dispatch, pending=pending)
            except Exception:
                # May have retained an event before failing: never guess or count it twice.
                with self._diagnostic_lock:
                    self._telemetry_unconfirmed = min(9_007_199_254_740_991, self._telemetry_unconfirmed + 1)
                    self._telemetry_hook_closed = True

    def telemetry_diagnostics(self) -> dict[str, Any]:
        """Fixed hook-fault counters. Unknown capture is separate from known buffer drops."""
        if os.getpid() != self._owner_pid:
            raise LocalBrokerError("ForkedProcess")
        with self._diagnostic_lock:
            return {
                "schema": "cigar.client-telemetry.v1",
                "enabled": self._telemetry is not None,
                "hook_circuit_open": self._telemetry_hook_closed,
                "unconfirmed_captures": self._telemetry_unconfirmed,
                "suppressed": self._telemetry_suppressed,
            }

    def _authenticate(
        self, stream: socket.socket, deadline: float, cancel_event: threading.Event | None = None
    ) -> None:
        connection = self._connection
        grant = hashlib.sha256(
            b"cigar.broker-grant-id.v1\0" + connection.epoch.encode() + connection.secret.encode()
        ).hexdigest()
        nonce = secrets.token_hex(32)
        hello = {"protocol": _PROTOCOL, "epoch": connection.epoch, "grant_id": grant, "nonce": nonce}
        _send(stream, json.dumps(hello, separators=(",", ":")).encode(), deadline, cancel_event)
        server = _strict_loads(_read(stream, _MAX_HANDSHAKE, deadline, cancel_event))
        if (
            not isinstance(server, dict)
            or set(server) != {"protocol", "epoch", "grant_id", "client_nonce", "server_nonce", "proof"}
            or server["protocol"] != _PROTOCOL
            or server["epoch"] != connection.epoch
            or server["grant_id"] != grant
            or server["client_nonce"] != nonce
            or not _hex(server["server_nonce"])
            or not _hex(server["proof"])
        ):
            raise LocalBrokerError("Authentication")
        transcript = (connection.epoch + grant + nonce + server["server_nonce"]).encode("ascii")
        key = bytes.fromhex(connection.secret)
        expected = hmac.digest(key, b"cigar.broker-server-proof.v1\0" + transcript, "sha256").hex()
        if not hmac.compare_digest(expected, server["proof"]):
            raise LocalBrokerError("Authentication")
        proof = hmac.digest(key, b"cigar.broker-client-proof.v1\0" + transcript, "sha256").hex()
        _send(
            stream,
            json.dumps({"protocol": _PROTOCOL, "proof": proof}, separators=(",", ":")).encode(),
            deadline,
            cancel_event,
        )

    @staticmethod
    def _negotiation_remaining(deadline: float) -> float:
        try:
            return _remaining(deadline)
        except TimeoutError:
            raise LocalBrokerError("Timeout", dispatched=False) from None

    def _validate_before_negotiation(
        self, command: dict[str, Any], deadline: float, cancel_event: threading.Event | None
    ) -> None:
        if cancel_event is not None and not isinstance(cancel_event, threading.Event):
            raise LocalBrokerError("InvalidInput")
        if os.getpid() != self._owner_pid:
            raise LocalBrokerError("ForkedProcess")
        if not self._slots.acquire(blocking=False):
            self._admission(command, "Busy")
            raise LocalBrokerError("Busy")
        try:

            def poll() -> None:
                if cancel_event is not None and cancel_event.is_set():
                    raise LocalBrokerError("Cancelled")
                if time.monotonic() >= deadline:
                    raise LocalBrokerError("Timeout")

            try:
                encode_frame(
                    {"protocol": _PROTOCOL, "id": 1, "wait_ms": self._queue_timeout, "command": command},
                    _MAX_FRAME,
                    poll,
                )
            except FrameEncodingError as error:
                raise LocalBrokerError(error.code) from None
            except _REQUEST_ENCODING_ERRORS:
                raise LocalBrokerError("InvalidInput") from None
        finally:
            self._slots.release()

    def compile(
        self, request: LocalContextRequest, *, timeout: float | None = None, cancel_event: threading.Event | None = None
    ) -> LocalBrokerContext:
        if type(request) is not dict:
            raise LocalBrokerError("InvalidInput")
        omit_policy = request if request.get("selection_policy") == "legacy" else None
        if isinstance(request, dict) and request.get("selection_policy") == "ranked":
            if timeout is not None and (
                type(timeout) not in {int, float} or not 0 < timeout <= 300 or not math.isfinite(timeout)
            ):
                raise LocalBrokerError("InvalidInput")
            deadline = time.monotonic() + (self._timeout if timeout is None else timeout)
            self._validate_before_negotiation({"op": "compile_selection", "request": request}, deadline, cancel_event)
            if self._capabilities is None:
                self.capabilities(timeout=self._negotiation_remaining(deadline), cancel_event=cancel_event)
            if self._capabilities is None or "selection_policy.ranked.v1" not in self._capabilities:
                raise LocalBrokerError("IncompatibleWorker")
            try:
                timeout = _remaining(deadline)
            except TimeoutError:
                raise LocalBrokerError("Timeout") from None
        return cast(
            LocalBrokerContext,
            self._call(
                {
                    "op": "compile_selection"
                    if isinstance(request, dict) and request.get("selection_policy") == "ranked"
                    else "compile",
                    "request": request,
                },
                timeout=timeout,
                cancel_event=cancel_event,
                _omit_policy=omit_policy,
            ),
        )

    def compile_ranked_checked(
        self,
        request: LocalRankedContextRequest,
        expected: dict[str, LocalBrokerSourceRevision],
        *,
        timeout: float | None = None,
        cancel_event: threading.Event | None = None,
    ) -> LocalBrokerContext:
        """Atomically bind supplied ranks to the complete readable source revision set."""
        if type(request) is not dict or request.get("selection_policy") != "ranked" or type(expected) is not dict:
            raise LocalBrokerError("InvalidInput", dispatched=False)
        if timeout is not None and (
            type(timeout) not in {int, float} or not 0 < timeout <= 300 or not math.isfinite(timeout)
        ):
            raise LocalBrokerError("InvalidInput", dispatched=False)
        deadline = time.monotonic() + (self._timeout if timeout is None else timeout)
        self._validate_before_negotiation(
            {"op": "compile_ranked_checked", "request": request, "expected": expected}, deadline, cancel_event
        )
        if self._capabilities is None:
            self.capabilities(timeout=self._negotiation_remaining(deadline), cancel_event=cancel_event)
        if self._capabilities is None or "compile_ranked_checked.v1" not in self._capabilities:
            raise LocalBrokerError("IncompatibleWorker", dispatched=False)
        try:
            remaining = _remaining(deadline)
        except TimeoutError:
            raise LocalBrokerError("Timeout", dispatched=False) from None
        return cast(
            LocalBrokerContext,
            self._call(
                {"op": "compile_ranked_checked", "request": request, "expected": expected},
                timeout=remaining,
                cancel_event=cancel_event,
            ),
        )

    def preflight_budget(
        self,
        request: LocalContextRequest,
        budget: LocalModelBudget,
        *,
        timeout: float | None = None,
        cancel_event: threading.Event | None = None,
    ) -> LocalBudgetPreflight:
        """Observe mandatory evidence size; never allocates a ticket or reserves admission."""
        if type(request) is not dict or type(budget) is not dict:
            raise LocalBrokerError("InvalidInput", dispatched=False)
        if timeout is not None and (
            type(timeout) not in {int, float} or not 0 < timeout <= 300 or not math.isfinite(timeout)
        ):
            raise LocalBrokerError("InvalidInput")
        deadline = time.monotonic() + (self._timeout if timeout is None else timeout)
        self._validate_before_negotiation(
            {"op": "preflight_budget", "request": request, "budget": budget}, deadline, cancel_event
        )
        if self._capabilities is None:
            self.capabilities(timeout=self._negotiation_remaining(deadline), cancel_event=cancel_event)
        if self._capabilities is None or "budget_preflight.v1" not in self._capabilities:
            raise LocalBrokerError("IncompatibleWorker", dispatched=False)
        if request.get("selection_policy") == "ranked" and "selection_policy.ranked.v1" not in self._capabilities:
            raise LocalBrokerError("IncompatibleWorker", dispatched=False)
        try:
            remaining = _remaining(deadline)
        except TimeoutError:
            raise LocalBrokerError("Timeout", dispatched=False) from None
        return cast(
            LocalBudgetPreflight,
            self._call(
                {"op": "preflight_budget", "request": request, "budget": budget},
                timeout=remaining,
                cancel_event=cancel_event,
            ),
        )

    def capabilities(self, *, timeout: float | None = None, cancel_event: threading.Event | None = None) -> list[str]:
        try:
            value = self._call(
                {"op": "capabilities"},
                timeout=timeout,
                cancel_event=cancel_event,
                _known_unsupported=self._connection.agent_capabilities_supported is False,
            )
        except LocalBrokerError as error:
            if error.code == "InvalidInput" and error.dispatched is True:
                raise LocalBrokerError("IncompatibleWorker", dispatched=True) from None
            raise
        if (
            not isinstance(value, dict)
            or set(value) != {"schema", "capabilities"}
            or value["schema"] != "cigar.agent-capabilities.v1"
            or not isinstance(value["capabilities"], list)
            or len(value["capabilities"]) > 64
            or any(not isinstance(item, str) or len(item) > 128 for item in value["capabilities"])
        ):
            raise LocalBrokerError("IncompatibleWorker", dispatched=True)
        self._capabilities = list(value["capabilities"])
        return list(self._capabilities)

    @contextmanager
    def scoped_context(
        self, request: LocalContextRequest, *, timeout: float | None = None, cancel_event: threading.Event | None = None
    ) -> Iterator[LocalBrokerContext]:
        """Release the compiled ticket on exit, preserving an application exception.

        Cleanup failure is recorded without content; on successful body exit it is raised.
        Broker retention bounds cleanup that is unavailable after revocation or shutdown.
        """
        context = self.compile(request, timeout=timeout, cancel_event=cancel_event)
        failed = False
        try:
            yield context
        except BaseException:
            failed = True
            raise
        finally:
            try:
                self.forget_ticket(context["ticket"], timeout=min(self._timeout, 30.0))
            except Exception as error:
                with self._diagnostic_lock:
                    self._cleanup_failures = min(9_007_199_254_740_991, self._cleanup_failures + 1)
                    self._last_cleanup_code = error.code if isinstance(error, LocalBrokerError) else "Transport"
                if not failed:
                    raise

    def diagnostics(self) -> dict[str, Any]:
        """Fixed-size, content-free local lifecycle state; no raw tickets or credentials."""
        with self._diagnostic_lock:
            return {
                "schema": "cigar.client-lifecycle.v1",
                "pending": self._pending,
                "max_pending": self._max_pending,
                "cleanup_failures": self._cleanup_failures,
                "last_cleanup_code": self._last_cleanup_code,
                "last_call": None if self._last_call is None else dict(self._last_call),
            }

    def consume_ticket(
        self, ticket: str, *, timeout: float | None = None, cancel_event: threading.Event | None = None
    ) -> None:
        """Revalidate and consume one owned ticket in a single broker operation.

        A lost reply leaves the outcome unknown. The client never retries consumption.
        """
        self._call({"op": "consume_ticket", "ticket": ticket}, timeout=timeout, cancel_event=cancel_event)

    def revalidate(
        self, ticket: str, *, timeout: float | None = None, cancel_event: threading.Event | None = None
    ) -> None:
        self._call({"op": "revalidate", "ticket": ticket}, timeout=timeout, cancel_event=cancel_event)

    def explain(
        self, ticket: str, *, timeout: float | None = None, cancel_event: threading.Event | None = None
    ) -> LocalSelectionExplanation:
        """Explain own selected evidence after current grant, provenance and ticket checks."""
        return cast(
            LocalSelectionExplanation,
            self._call({"op": "explain", "ticket": ticket}, timeout=timeout, cancel_event=cancel_event),
        )

    def explain_ranked(
        self, ticket: str, *, timeout: float | None = None, cancel_event: threading.Event | None = None
    ) -> LocalRankedExplanation:
        """Observe authorized supplied roots after current own-ticket validation."""
        if timeout is not None and (
            type(timeout) not in {int, float} or not 0 < timeout <= 300 or not math.isfinite(timeout)
        ):
            raise LocalBrokerError("InvalidInput", dispatched=False)
        deadline = time.monotonic() + (self._timeout if timeout is None else timeout)
        if self._capabilities is None:
            self.capabilities(timeout=timeout, cancel_event=cancel_event)
        if self._capabilities is None or "ranked_explanation.v1" not in self._capabilities:
            raise LocalBrokerError("IncompatibleWorker", dispatched=False)
        try:
            remaining = _remaining(deadline)
        except TimeoutError:
            raise LocalBrokerError("Timeout", dispatched=False) from None
        return cast(
            LocalRankedExplanation,
            self._call({"op": "explain_ranked", "ticket": ticket}, timeout=remaining, cancel_event=cancel_event),
        )

    def citations(
        self, ticket: str, node_id: str, *, timeout: float | None = None, cancel_event: threading.Event | None = None
    ) -> list[LocalCitation]:
        return cast(
            list[LocalCitation],
            self._call(
                {"op": "citations", "ticket": ticket, "node_id": node_id}, timeout=timeout, cancel_event=cancel_event
            ),
        )

    def source_revision(
        self, source: str, *, timeout: float | None = None, cancel_event: threading.Event | None = None
    ) -> LocalBrokerSourceRevision:
        return cast(
            LocalBrokerSourceRevision,
            self._call({"op": "source_revision", "source": source}, timeout=timeout, cancel_event=cancel_event),
        )

    def propose_source(
        self,
        request_key: str,
        source: str,
        expected: LocalBrokerSourceRevision,
        documents: list[LocalDocument],
        *,
        timeout: float | None = None,
        cancel_event: threading.Event | None = None,
    ) -> LocalBrokerProposalStatus:
        return cast(
            LocalBrokerProposalStatus,
            self._call(
                {
                    "op": "propose_source",
                    "request_key": request_key,
                    "source": source,
                    "expected": expected,
                    "documents": documents,
                },
                timeout=timeout,
                cancel_event=cancel_event,
            ),
        )

    def proposal_status(
        self, request_key: str, *, timeout: float | None = None, cancel_event: threading.Event | None = None
    ) -> LocalBrokerProposalStatus:
        return cast(
            LocalBrokerProposalStatus,
            self._call(
                {"op": "proposal_status", "request_key": request_key}, timeout=timeout, cancel_event=cancel_event
            ),
        )

    def forget_proposal(
        self, request_key: str, *, timeout: float | None = None, cancel_event: threading.Event | None = None
    ) -> None:
        self._call({"op": "forget_proposal", "request_key": request_key}, timeout=timeout, cancel_event=cancel_event)

    def forget_ticket(
        self, ticket: str, *, timeout: float | None = None, cancel_event: threading.Event | None = None
    ) -> None:
        self._call({"op": "forget_ticket", "ticket": ticket}, timeout=timeout, cancel_event=cancel_event)

    def submit_answer(
        self,
        ticket: str,
        draft: LocalAnswerDraft,
        *,
        timeout: float | None = None,
        cancel_event: threading.Event | None = None,
    ) -> str:
        return cast(
            str,
            self._call(
                {"op": "submit_answer", "ticket": ticket, "draft": draft}, timeout=timeout, cancel_event=cancel_event
            )["submission_id"],
        )


def _remaining(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError
    return remaining


def _poll_timeout(deadline: float, cancel_event: threading.Event | None) -> float:
    if cancel_event is not None and cancel_event.is_set():
        raise LocalBrokerError("Cancelled")
    remaining = _remaining(deadline)
    return remaining if cancel_event is None else min(remaining, 0.01)


def _connect(stream: socket.socket, port: int, deadline: float, cancel_event: threading.Event) -> None:
    _poll_timeout(deadline, cancel_event)
    stream.setblocking(False)
    status = stream.connect_ex(("127.0.0.1", port))
    if status not in {0, errno.EINPROGRESS, errno.EWOULDBLOCK, errno.EALREADY, 10035, 10036, 10037}:
        raise OSError(status, "connect failed")
    while status:
        _, ready, errors = select.select([], [stream], [stream], _poll_timeout(deadline, cancel_event))
        if ready or errors:
            status = stream.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
            if status:
                raise OSError(status, "connect failed")
    _poll_timeout(deadline, cancel_event)
    stream.setblocking(True)


def _send(stream: socket.socket, frame: bytes, deadline: float, cancel_event: threading.Event | None = None) -> None:
    if cancel_event is None:
        stream.settimeout(_remaining(deadline))
        stream.sendall(len(frame).to_bytes(4, "big") + frame)
        return
    view = memoryview(len(frame).to_bytes(4, "big") + frame)
    offset = 0
    while offset < len(view):
        stream.settimeout(_poll_timeout(deadline, cancel_event))
        try:
            count = stream.send(view[offset:])
        except TimeoutError:
            continue
        if count == 0:
            raise OSError("closed stream")
        offset += count


def _read(stream: socket.socket, limit: int, deadline: float, cancel_event: threading.Event | None = None) -> bytes:
    def exact(length: int) -> bytearray:
        data = bytearray(length)
        view = memoryview(data)
        read = 0
        while read < length:
            stream.settimeout(_poll_timeout(deadline, cancel_event))
            try:
                count = stream.recv_into(view[read:])
            except TimeoutError:
                if cancel_event is None:
                    raise
                continue
            if count == 0:
                raise OSError
            read += count
        return data

    length = int.from_bytes(exact(4), "big")
    if not 0 < length <= limit:
        raise ValueError
    return bytes(exact(length))
