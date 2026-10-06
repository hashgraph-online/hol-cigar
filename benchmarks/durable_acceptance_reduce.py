"""Offline raw-case verification for checkpoint-maintenance-resume.v2.

No SDK imports, live admission, clock/boot queries or volume allocation. Historical
leases are evidence inputs, never authenticated by their hashes. Numeric results
remain descriptive until a separate reviewed trust interface admits their origin.
"""
from __future__ import annotations

import hashlib
import json
import math
import re
from pathlib import Path
from typing import Any, cast

from durable_acceptance import MAX_RUNTIME_FILE, binding, decode, strict_binding
from durable_acceptance_fixture import encoded, expected_state, intents, recipe, corpus
from durable_acceptance_protocol import validate_saved_capture
from durable_acceptance_trust import executable_binding
from durable_logical_write_evidence import Ledger, account_pair, copy_binding
from store_state_evidence import MAX_FILE, file_identity
from durable_update_evidence import observations, ratio_summary, within_bounds, validate_plan, schedule, first_variant

PROFILE = "checkpoint-maintenance-resume.v2"
RULES = {
    "schema": "cigar.acceptance-analysis-rules.v1",
    "profile": PROFILE,
    "warmups": 2,
    "measured_updates_per_phase": 12,
    "minimum_overlapping_reads_per_phase": 32,
    "cohorts_per_cell": 8,
    "ack_statistic": "within-process median, paired-process median ratios",
    "blob_statistic": "within-process arithmetic mean of all 36 measured writes",
    "read_statistic": "registered quantile .99 of successful overlapping compile calls",
    "reader_identity": "public reader index 0..3, exactly one per measured update; historical unindexed reads unsupported",
    "nonoverlap_policy": "retained supplemental, never erase failed started reads",
    "bootstrap": "seeded 10000 draws of whole paired process cohorts",
    "benefit_cells": "small-source/5000,10000",
    "ack_ratio_maximum": .5,
    "blob_ratio_maximum": .2,
    "read_restore_ratio_maximum": 1.2,
    "interval_policy": "descriptive; intervals are not gate substitutes",
    "maintenance": "checkpoint close/load/reopen/Resume; compaction unsupported",
}
RULES_SHA256 = hashlib.sha256(encoded(RULES)).hexdigest()


def require(value: bool, code: str) -> None:
    if not value:
        raise ValueError(code)


def bound_record(record: dict[str, Any], maximum: int) -> dict[str, Any]:
    strict_binding(record)
    require(record["bytes"] <= maximum, "RawEvidenceBound")
    path = Path(record["path"])
    require(binding(path) == record, "RawEvidenceChanged")
    return cast(dict[str, Any], decode(path.read_bytes(), maximum=maximum))


def stamp(value: Any) -> int:
    require(type(value) is str and value.isascii() and value.isdecimal() and
            str(int(value)) == value and 0 <= int(value) < 2**63, "CanonicalMonotonicStampRequired")
    return int(value)


def duration(record: dict[str, Any]) -> float:
    start, end = stamp(record.get("started_ns")), stamp(record.get("finished_ns"))
    require(end > start, "PositivePrimaryDurationRequired")
    return (end - start) / 1_000_000


def check_authority(record: dict[str, Any]) -> None:
    old, fresh = record.get("old_revision"), record.get("revision")
    require(type(old) is dict and type(fresh) is dict and
            type(old.get("version")) is str and fresh.get("version") == old["version"] and
            type(old.get("epoch")) is str and type(fresh.get("epoch")) is str and
            fresh["epoch"] != old["epoch"], "FreshEqualVersionAuthorityRequired")
    for field, code, dispatched in (("old_cas", "Conflict", True),
                                    ("old_grant", "Transport", False),
                                    ("old_ticket", "AccessDenied", True)):
        witness = record.get(field)
        require(type(witness) is dict and set(witness) == {"code", "dispatched"} and
                witness["code"] == code and witness["dispatched"] is dispatched,
                "RetiredAuthorityRawDispositionRequired")


def duplicate_bridge(before: Any, duplicate: Any) -> None:
    fields = ("schema", "sequence", "anchor", "head", "previous", "epoch", "projection", "event", "event_blob", "main_blob", "sources", "documents", "expectation_sha256", "expectation_blob")
    require(all(getattr(before, field) == getattr(duplicate, field) for field in fields), "MaintenanceDuplicatePayloadMismatch")


def read_policy(updates: list[dict[str, Any]], reads: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    require(len(updates) == 38 and len(reads) == 144, "RawObservationCountsRequired")
    counts = {index: 0 for index in range(2, 38)}
    identities: set[tuple[int, int]] = set()
    included: list[dict[str, Any]] = []
    supplemental: list[dict[str, Any]] = []
    for record in reads:
        require(type(record) is dict and record.get("status") == "ok", "EveryStartedReadMustSucceed")
        index = record.get("update_index")
        require(type(index) is int and index in counts, "RegisteredReaderIndexRequired")
        index = cast(int, index)
        reader = record.get("reader_index")
        require(type(reader) is int and 0 <= reader < 4 and (index, reader) not in identities, "FourDistinctReaderSlotsRequired")
        reader = cast(int, reader)
        identities.add((index, reader))
        counts[index] += 1
        duration(record)
        update = updates[index]
        overlaps = stamp(record["started_ns"]) < stamp(update["finished_ns"]) and stamp(record["finished_ns"]) > stamp(update["started_ns"])
        phase = ("steady", "maintenance", "pressure")[(index - 2) // 12]
        require(record.get("overlaps_primary") is overlaps and
                record.get("sampling_class") == ("measured-overlap" if overlaps else "nonoverlap-supplemental"),
                "RawReadInclusionMismatch")
        row = {"phase": phase, "status": "ok", "duration_ms": duration(record),
               "started_ns": stamp(record["started_ns"]), "finished_ns": stamp(record["finished_ns"])}
        (included if overlaps else supplemental).append(row)
    require(all(value == 4 for value in counts.values()), "FourStartedReadersPerWriteRequired")
    require(all(sum(item["phase"] == phase for item in included) >= 32 for phase in ("steady", "maintenance", "pressure")), "ActualPhaseOverlapMinimumRequired")
    return included, supplemental


def replay_copies(directory: Path, config: dict[str, Any], actor: dict[str, Any]) -> list[dict[str, Any]]:
    value = recipe(config["documents"], config["workload"])
    ordered = [("seeded", 0, 6)]
    for applied in range(1, 39):
        ordered.append((f"ack-{applied:02d}", applied, 6 + applied + int(applied > 14)))
        if applied == 14:
            ordered.extend((("maintenance-before", 14, 20), ("maintenance-after", 14, 21)))
    ordered.append(("restored-closed", 38, 46))
    raw_snapshots = actor.get("snapshots")
    require(type(raw_snapshots) is list and len(raw_snapshots) == 40, "CompleteRawCaptureRecordsRequired")
    raw_snapshots = cast(list[dict[str, Any]], raw_snapshots)
    by_label: dict[str, dict[str, Any]] = {}
    for item in raw_snapshots:
        require(type(item) is dict and type(item.get("label")) is str and item["label"] not in by_label, "UniqueRawCaptureLabelsRequired")
        by_label[item["label"]] = item
    actions = [item for item in actor.get("phase_actions", []) if item.get("phase") == "maintenance"]
    require(len(actions) == 1, "SingleMaintenanceBridgeRequired")
    for key, label in (("before", "maintenance-before"), ("after", "maintenance-after")):
        by_label[label] = actions[0][key]
    ledger = Ledger()
    previous = None
    bridge = None
    records: list[dict[str, Any]] = []
    for label, applied, sequence in ordered:
        prefix = directory / ("snapshot-" + label)
        record = decode((prefix / "result.json").read_bytes(), maximum=4 * 1024 * 1024)
        copied = validate_saved_capture(record, prefix, expected_state(value, config["domain"], applied), sequence, 3)
        prefix, request = protocol_capture(directory, label, config)
        raw_protocol = decode(Path(str(prefix) + ".stdout").read_bytes(), maximum=4 * 1024 * 1024)
        require(encoded(raw_protocol.get("snapshot")) == encoded(record) and raw_protocol.get("label") == label,
                "RawSnapshotRecordMismatch")
        raw_item = dict(by_label[label])
        stamp(raw_item.pop("observer_elapsed_ns"))
        require(encoded(raw_item) == encoded(raw_protocol) and raw_protocol.get("schedule_profile") == PROFILE, "RawHostProtocolCaptureFidelity")
        if label.startswith("ack-"):
            index = applied - 1
            actual_revision = actor["updates"][index].get("revision")
            target = intents(value)[index]["source"]
            source = next(item for item in copied.projection["sources"] if item["source"] == target)
            require(encoded(actual_revision) == encoded({"epoch": copied.epoch, "version": str(source["version"])}), "AckRevisionCopyMismatch")
        if label in ("maintenance-after", "restored-closed"):
            require(previous is not None, "ResumeOriginCopyRequired")
            authority = actions[0]["authority"] if label == "maintenance-after" else actor["restore"]
            authority_copy_join(authority, previous, copied, value["target_source"])
        if previous is not None and label != "maintenance-before":
            counter = None
            if config["variant"] == "candidate":
                claimed = raw_protocol.get("ledger")
                require(type(claimed) is dict and claimed.get("native_counter_crosschecked") is True and
                        type(claimed.get("application_blob_bytes")) is int, "CandidateCounterWitnessRequired")
                counter = request.get("native_application_bytes")
                require(type(counter) is int and counter >= 0, "ActualCandidateCounterRequired")
            entry = ledger.append(previous, copied, outcome="ok", native_application_bytes=counter)
            observed_entry = account_pair(bridge, copied, outcome="ok", native_application_bytes=counter) if label == "maintenance-after" and bridge is not None else entry
            require(encoded(observed_entry) == encoded(raw_protocol.get("ledger")), "IndependentLedgerRecordMismatch")
            records.append(entry)
        elif previous is not None:
            duplicate_bridge(previous, copied)
            bridge = copied
        if label != "maintenance-before":
            previous = copied
    require(len(records) == 40 and len(ordered) == 42, "CompleteCopyLedgerScheduleRequired")
    # Thirty-eight primary writes, two nonprimary resumes. The duplicate bridge
    # is independently reloaded but does not enter the consecutive Ledger.
    require(sum(item["primary_update_eligible"] is True for item in records) == 38,
            "PrimaryLedgerOperationMismatch")
    return records


def metrics(updates: list[dict[str, Any]], reads: list[dict[str, Any]], ledger: list[dict[str, Any]], restore: dict[str, Any], peak: int) -> dict[str, float]:
    """Conditional scorer input; public adapter must first replay raw evidence."""
    require(len(ledger) == 40 and type(peak) is int and peak > 0, "VerifiedLedgerAndRssRequired")
    primary = [item for item in ledger if item["primary_update_eligible"] is True]
    require(len(primary) == 38, "AllPrimaryWritesRequired")
    rows: list[dict[str, Any]] = []
    for index, (update, entry) in enumerate(zip(updates, primary, strict=True)):
        phase = "warmup" if index < 2 else ("steady", "maintenance", "pressure")[(index - 2) // 12]
        require(type(update.get("index")) is int and update["index"] == index and update.get("phase") == phase and update.get("outcome") == "ok", "KnownRegisteredAckRequired")
        rows.append({"phase": phase, "status": "ok", "ack_ms": duration(update), "evidence_sha256": "verified",
                     "application_bytes": entry["application_blob_bytes"], "started_ns": stamp(update["started_ns"]), "finished_ns": stamp(update["finished_ns"])})
    included, _ = read_policy(updates, reads)
    values, failures = observations({"status": "ok", "updates": rows, "reads": included,
                                    "restore": {"status": "ok", "duration_ms": duration(restore), "evidence_sha256": "verified", "fresh_authority": True, "old_grant_refused": True, "old_ticket_refused": True},
                                    "peak_rss_bytes": peak, "proof_sha256": "verified"},
                                   {"updates_per_phase": 12, "min_reads_per_phase": 32})
    require(not failures and values is not None, "CohortMetricsIncomplete")
    assert values is not None
    return cast(dict[str, float], values)


def verify_executable(record: dict[str, Any]) -> None:
    executable_binding(record)
    require(binding(Path(record["path"]), maximum=MAX_RUNTIME_FILE) == record, "ObservedExecutableBindingChanged")


def resource_evidence(directory: Path, actor: dict[str, Any], owned: dict[str, Any], executable: dict[str, Any], worker: dict[str, Any], protocol_python: dict[str, Any], max_gap_ns: int) -> tuple[int, dict[str, Any]]:
    """Recompute RSS/identity chronology from journal, not cached actor peaks."""
    from durable_update_ownership import read_control, validate_birth, validate_status, control_encoded
    require(type(max_gap_ns) is int and 0 < max_gap_ns <= 5_000_000_000, "RegisteredObservationGapRequired")
    require(owned.get("cleanup_complete") is True and type(owned.get("actor_returncode")) is int and owned["actor_returncode"] == 0,
            "OriginalActorTerminalRequired")
    command = owned.get("command")
    require(type(command) is list and all(type(item) is str for item in command), "OriginalActorCommandRequired")
    guardian = validate_birth(read_control(directory / "guardian-birth.json"), owned["supervisor_pid"], hashlib.sha256(control_encoded({"command": command})).hexdigest())
    require(guardian["actor_pid"] == owned["actor_pid"], "OriginalGuardianActorMismatch")
    actor_terminal = validate_status(read_control(directory / "guardian-terminal.json"), guardian)
    require(encoded(actor_terminal) == encoded(owned.get("actor_terminal")) and actor_terminal["returncode"] == owned["actor_returncode"] and encoded(guardian) == encoded(owned.get("actor_birth")), "OriginalGuardianTerminalMismatch")
    require(owned.get("group_signal_sent") is True and type(owned.get("supervisor_returncode")) is int and owned["supervisor_returncode"] == -9 and owned.get("reader_complete") is True and owned.get("writer_complete") is True and owned.get("outputs_stable_at_finalize") is True and owned.get("actor_terminal_before_cleanup") is True and owned.get("supervisor_alive_before_cleanup") is True and owned.get("cleanup_errors") == [] and owned.get("primary_error") is None, "OriginalSupervisorCleanupRequired")
    resources = actor["resources"]
    ready = resources["ready"]
    terminal = resources["monitor_terminal"]
    require(type(terminal.get("pid")) is int and terminal["pid"] == ready["monitor"]["pid"], "OriginalMonitorPidMismatch")
    if "returncode" in terminal:
        require(type(terminal["returncode"]) is int and terminal["returncode"] == 0, "OriginalMonitorTerminalRequired")
    else:
        require(type(terminal.get("code")) is int and terminal["code"] == 0 and terminal.get("signal") is None, "OriginalMonitorTerminalRequired")
    journal = directory / "resources/samples.jsonl"
    require(journal.stat().st_size <= 32 * 1024 * 1024, "ResourceJournalBound")
    journal_body = journal.read_bytes()
    result = decode((directory / "resources/monitor-result.json").read_bytes(), maximum=16 * 1024)
    require(hashlib.sha256(journal_body).hexdigest() == result["journal_sha256"] and result.get("complete") is True and result.get("primary_error_class") is None and result.get("failure") is None and result.get("journal_failure") is None,
            "ResourceJournalResultMismatch")
    active: dict[str, dict[str, Any]] = {}
    starts: dict[str, dict[str, Any]] = {}
    seen: set[tuple[int, str]] = set()
    peaks: dict[str, int] = {}
    closing: dict[str, int] = {}
    missing: dict[str, int] = {}
    ended: set[str] = set()
    previous = -1
    last_sample = None
    peak = 0
    for ordinal, line in enumerate(journal_body.splitlines()):
        record = decode(line, maximum=16 * 1024)
        require(type(record.get("sequence")) is int and record["sequence"] == ordinal, "ResourceJournalSequenceRequired")
        now = stamp(record.get("monotonic_ns"))
        require(now >= previous, "ResourceJournalChronologyRequired")
        previous = now
        kind, role = record.get("kind"), record.get("role")
        if kind == "start":
            require(type(role) is str and role not in starts and type(record.get("pid")) is int and
                    type(record.get("birth_id")) is str and re.fullmatch(r"[0-9a-f]{64}", record["birth_id"]) is not None,
                    "UniqueActualResourceBirthRequired")
            identity = (record["pid"], record["birth_id"])
            require(identity not in seen, "ResourceBirthReused")
            seen.add(identity)
            exe = record.get("executable")
            verify_executable(exe)
            wanted = worker if role.startswith("native-") else executable if role == "actor" else protocol_python
            require(encoded(exe) == encoded(wanted), "RegisteredRoleExecutableRequired")
            require(stamp(record["observation_started_ns"]) <= stamp(record["observation_finished_ns"]) <= now,
                    "ObservedExecutableChronologyRequired")
            require(type(record.get("rss_bytes")) is int and record["rss_bytes"] > 0, "ActualPositiveRssRequired")
            active[role] = starts[role] = record
            peaks[role] = record["rss_bytes"]
        elif kind == "sample":
            if last_sample is not None:
                require(now - last_sample <= max_gap_ns, "ResourceSampleGap")
            last_sample = now
            processes = record.get("processes")
            require(type(processes) is dict and set(processes) == set(active) - {key for key, value in missing.items() if value == now}, "ResourceSampleCoverageRequired")
            total = 0
            for key, sample in processes.items():
                require(type(sample) is dict and type(sample.get("pid")) is int and sample.get("pid") == active[key]["pid"] and sample.get("birth_id") == active[key]["birth_id"] and
                        type(sample.get("rss_bytes")) is int and sample["rss_bytes"] > 0, "ResourceSampleBirthMismatch")
                total += sample["rss_bytes"]
                peaks[key] = max(peaks[key], sample["rss_bytes"])
            peak = max(peak, total)
        elif kind == "terminal":
            require(role in active and type(record.get("pid")) is int and record["pid"] == active[role]["pid"] and
                    record.get("birth_id") == active[role]["birth_id"] and type(record.get("returncode")) is int,
                    "ResourceTerminalIdentityRequired")
            require(record["returncode"] == 0 if role.startswith("protocol-") else record["returncode"] in (0, -9), "ResourceChildTerminalFailure")
            if role in closing:
                require(now - closing[role] <= max_gap_ns, "ClosingTerminalObservationGap")
            del active[role]
        elif kind == "closing":
            require(role in active and record.get("pid") == active[role]["pid"] and record.get("terminal") is False,
                    "ResourceClosingIdentityRequired")
            require(role not in closing, "DuplicateClosingResource")
            closing[role] = now
        elif kind == "closing-missing-observation":
            require(role in active and role in closing and now - closing[role] <= max_gap_ns and record.get("terminal") is False and type(record.get("error_class")) is str, "BoundedClosingObservationRequired")
            missing[role] = now
        elif kind == "coverage-ended":
            # Host actor/monitor cannot observe their own terminal. The original
            # guardian/monitor handle witnesses above discharge these two only.
            require(set(active) <= {"actor", "resource-monitor"} and role in active and role in ("actor", "resource-monitor") and role not in ended, "NativeOrHelperTerminalMissing")
            ended.add(role)
            del active[role]
        else:
            raise ValueError("ResourceErrorOrMissingObservation")
    require(last_sample is not None and peak > 0 and not active and ended == {"actor", "resource-monitor"}, "CompleteResourceSamplesRequired")
    for role, ready_key in (("actor", "actor"), ("resource-monitor", "monitor")):
        require(role in starts and all(encoded(starts[role].get(key)) == encoded(item) for key, item in ready[ready_key].items()), "ReadyResourceIdentityMismatch")
    require(starts["actor"]["pid"] == guardian["actor_pid"] and encoded(starts["actor"]["executable"]) == encoded(executable), "GuardianObservedBirthJoinRequired")
    require(all(role in starts for role in ("native-initial", "native-maintenance", "native-final")), "AllNativeOwnerBirthsRequired")
    require(type(result.get("records")) is int and result["records"] == len(journal_body.splitlines()), "ResourceRecordedCountMismatch")
    require(encoded(peaks) == encoded(result["sampled_peak_rss_bytes"]) and type(result["sampled_total_peak_rss_bytes"]) is int and peak == result["sampled_total_peak_rss_bytes"], "RawRssPeakMismatch")
    return peak, {"sampled_total_peak_rss_bytes": peak, "role_peaks": peaks, "samples": binding(journal), "births": {role: value["birth_id"] for role, value in starts.items()}}


def adapt_case(config_binding: dict[str, Any], actor_binding: dict[str, Any], ownership_binding: dict[str, Any], *, execution_binding: dict[str, Any]) -> dict[str, Any]:
    """Public offline adapter. Never calls live execution admission or an SDK."""
    registration = historical_registration(execution_binding, config_binding)
    manifest = registration["execution"]
    config = bound_record(config_binding, 16 * 1024)
    executable = manifest["inventory"]["runtimes"][config["runtime"]]["resolved"]
    protocol_python = manifest["inventory"]["runtimes"]["python"]["resolved"]
    worker = manifest["inventory"]["variants"][config["variant"]]["worker"]
    max_gap_ns = manifest["observer"]["max_gap_ns"]
    actor = bound_record(actor_binding, 4 * 1024 * 1024)
    owned = bound_record(ownership_binding, 64 * 1024)
    require(actor.get("status") == "ok" and actor.get("cleanup_error_class") is None, "KnownSuccessfulActorRequired")
    directory = Path(actor_binding["path"]).parent
    require(Path(ownership_binding["path"]).parent == directory, "OwnedCaseDirectoryRequired")
    before = evidence_inventory(directory)
    require(str(directory) == registration["case"]["output"], "HistoricalOutputDirectoryMismatch")
    require(type(actor.get("updates")) is list and len(actor["updates"]) == 38, "CompleteKnownAcknowledgmentsRequired")
    records = replay_copies(directory, config, actor)
    planned = intents(recipe(config["documents"], config["workload"]))
    for index, item in enumerate(actor["updates"]):
        require(item.get("source") == planned[index]["source"] and item.get("accounting_eligible") is True, "RecipeSourceAndAccountingRequired")
    maintenance = [item for item in actor["phase_actions"] if item.get("phase") == "maintenance"]
    require(len(maintenance) == 1 and maintenance[0].get("operation") == "checkpoint-load-and-resume" and maintenance[0].get("close_outcome") == "ok" and maintenance[0].get("reopen_outcome") == "ok", "ActualCheckpointMaintenanceRequired")
    check_authority(maintenance[0]["authority"])
    check_authority(actor["restore"])
    require(stamp(maintenance[0]["started_ns"]) <= stamp(maintenance[0]["closed_ns"]) < stamp(maintenance[0]["reopened_ns"]) <= stamp(maintenance[0]["finished_ns"]), "CheckpointMaintenanceChronologyRequired")
    require(stamp(actor["updates"][13]["finished_ns"]) <= stamp(maintenance[0]["started_ns"]) and stamp(maintenance[0]["finished_ns"]) <= stamp(actor["updates"][14]["started_ns"]), "MaintenanceBetweenRegisteredWritesRequired")
    verify_read_witnesses(actor, recipe(config["documents"], config["workload"]))
    require(actor["restore"].get("outcome") == "ok" and stamp(actor["updates"][-1]["finished_ns"]) <= stamp(actor["restore"]["started_ns"]), "KnownRestoreChronologyRequired")
    peak, resources = resource_evidence(directory, actor, owned, executable, worker, protocol_python, max_gap_ns)
    pressure = pressure_evidence(directory, manifest["pressure"]["specification"], actor["updates"], max_gap_ns)
    for lease in (registration["host"], registration["artifacts"]):
        require(lease["start_monotonic_ns"] <= stamp(actor["updates"][0]["started_ns"]) and stamp(actor["restore"]["finished_ns"]) < lease["expiry_monotonic_ns"], "OriginalRunOutsideRecordedLease")
    values = metrics(actor["updates"], actor["reads"], records, actor["restore"], peak)
    included, supplemental = read_policy(actor["updates"], actor["reads"])
    moved_work = {"checkpoint_ms": (stamp(maintenance[0]["reopened_ns"]) - stamp(maintenance[0]["started_ns"])) / 1_000_000, "maintenance_resume_blob_bytes": records[14]["application_blob_bytes"], "final_resume_blob_bytes": records[-1]["application_blob_bytes"], "primary_blob_excluded": True}
    after = evidence_inventory(directory)
    require(before == after and binding(Path(config_binding["path"])) == config_binding, "RawCohortInputsChanged")
    return {"schema": "cigar.independent-raw-cohort.v2", "case": config_binding,
            "actor": actor_binding, "ownership": ownership_binding, "rules_sha256": RULES_SHA256,
            "metrics": values, "moved_work": moved_work, "included_reads": len(included), "supplemental_reads": supplemental,
            "ledger": records, "resources": resources, "pressure": pressure, "inputs": list(before.values()),
            "independent_state_and_blob_replay": True, "acceptance_authenticated": False,
            "compaction_covered": False, "release_qualified": False}


def score_pairs(reference: list[dict[str, float]], candidate: list[dict[str, float]], *, seed: int, benefit_required: bool) -> dict[str, Any]:
    """Conditional whole-process score; raw adapter and trust are prerequisites."""
    require(len(reference) == len(candidate) == 8 and type(seed) is int and 0 <= seed < 2**32,
            "EightPreregisteredPairsRequired")
    require(type(benefit_required) is bool and all(type(value) in (int, float) and math.isfinite(value) and value > 0 for item in reference + candidate for value in item.values()), "PositiveFiniteProcessMetricsRequired")
    names = set(reference[0])
    require(all(set(item) == names for item in reference + candidate), "MatchedCohortMetricsRequired")
    scores = {name: ratio_summary([(left[name], right[name]) for left, right in zip(reference, candidate, strict=True)], seed) for name in sorted(names)}
    benefit = not benefit_required or (all(within_bounds(scores[name], .5) for name in ("ack_median_ms", "steady_ack_median_ms")) and within_bounds(scores["application_bytes_per_update"], .2))
    tails = all(within_bounds(scores[phase + "_read_p99_ms"], 1.2) for phase in ("steady", "maintenance", "pressure"))
    restore = within_bounds(scores["restore_ms"], 1.2)
    return {"rules_sha256": RULES_SHA256, "metrics": scores, "conditional_numeric_gates_passed": benefit and tails and restore,
            "acceptance_authenticated": False, "release_qualified": False, "compaction_covered": False}


def pressure_evidence(directory: Path, specification: dict[str, Any], updates: list[dict[str, Any]], max_gap_ns: int) -> dict[str, Any]:
    """Replay allocated/statvfs observations; never re-stat removed filler files."""
    require(type(specification) is dict and all(type(specification.get(key)) is int and specification[key] >= 0 for key in ("max_samples", "capacity_min_bytes", "capacity_max_bytes", "reserve_bytes", "remaining_growth_bytes", "allocation_bytes", "available_min_bytes", "available_max_bytes")), "PlainRegisteredPressureBoundsRequired")
    journal = directory / "resources/pressure-samples.jsonl"
    require(journal.stat().st_size <= 32 * 1024 * 1024, "PressureJournalBound")
    body = journal.read_bytes()
    result = decode((directory / "resources/pressure-result.json").read_bytes(), maximum=16 * 1024)
    cleanup = result.get("cleanup")
    require(type(cleanup) is dict and cleanup.get("cleanup_complete") is True and cleanup.get("cleanup_errors") == [] and
            cleanup.get("failure") is None and cleanup.get("synthetic") is False and cleanup.get("samples") == binding(journal), "PressureCleanupAndJournalRequired")
    samples = [decode(line, maximum=16 * 1024) for line in body.splitlines()]
    require(type(result.get("sample_count")) is int and result["sample_count"] == len(samples) == cleanup["sample_count"] and
            1 <= len(samples) <= specification["max_samples"], "PressureSampleCountMismatch")
    active: list[dict[str, Any]] = []
    previous = -1
    for sample in samples:
        require(set(sample) == {"monotonic_ns", "capacity_bytes", "available_bytes", "allocated_bytes", "active", "synthetic"} and sample["synthetic"] is False and type(sample["active"]) is bool,
                "ActualPressureSampleRequired")
        now = stamp(sample["monotonic_ns"])
        require(now >= previous, "PressureChronologyRequired")
        previous = now
        require(all(type(sample[key]) is int and sample[key] >= 0 for key in ("capacity_bytes", "available_bytes", "allocated_bytes")), "PlainPressureCountersRequired")
        require(specification["capacity_min_bytes"] <= sample["capacity_bytes"] <= specification["capacity_max_bytes"] and
                sample["available_bytes"] >= specification["reserve_bytes"] + specification["remaining_growth_bytes"], "PressureCapacityReserveRequired")
        if sample["active"]:
            require(sample["allocated_bytes"] >= specification["allocation_bytes"] and
                    specification["available_min_bytes"] <= sample["available_bytes"] <= specification["available_max_bytes"], "AllocatedSustainedPressureRequired")
            if active:
                require(now - stamp(active[-1]["monotonic_ns"]) <= max_gap_ns, "PressureObservationGap")
            active.append(sample)
    require(bool(active), "ActualActivePressureRequired")
    first_write, last_write = stamp(updates[26]["started_ns"]), stamp(updates[-1]["finished_ns"])
    require(all(sample["active"] is True for sample in samples if first_write <= stamp(sample["monotonic_ns"]) <= last_write), "PressureBecameInactiveDuringWrites")
    for update in updates[26:]:
        start, end = stamp(update["started_ns"]), stamp(update["finished_ns"])
        require(stamp(active[0]["monotonic_ns"]) <= start < end <= stamp(active[-1]["monotonic_ns"]), "PressureMustCoverEveryWrite")
    # Cross-link every monitor control request/response. Status alone is not proof.
    requests = sorted((directory / "resources").glob("request-*.json"))
    checked = 0
    activated = 0
    for path in requests:
        request = decode(path.read_bytes(), maximum=16 * 1024)
        response = decode(path.with_name(path.name.replace("request-", "response-")).read_bytes(), maximum=16 * 1024)
        require(response.get("status") == "ok", "ResourceControlFailure")
        if request.get("operation") in ("pressure-start", "pressure-check"):
            observation = response.get("observation") if request["operation"] == "pressure-check" else response.get("action", {}).get("observation")
            require(encoded(observation) in {encoded(item) for item in active}, "PressureControlObservationMismatch")
            activated += int(request["operation"] == "pressure-start")
            checked += int(request["operation"] == "pressure-check")
    require(activated == 1 and checked >= 24, "PressureBeforeAfterEveryWriteRequired")
    return {"journal": binding(journal), "result": binding(directory / "resources/pressure-result.json"),
            "sample_count": len(samples), "active_samples": len(active), "physical_write_bytes": None,
            "physical_write_claim": False, "origin_authenticated": False}


def historical_registration(record: dict[str, Any], config_binding: dict[str, Any]) -> dict[str, Any]:
    """Closed recorded admission, deliberately separate from live execution."""
    from durable_acceptance import strict_record
    execution = bound_record(record, 4 * 1024 * 1024)
    strict_record(execution, {"schema", "mode", "schedule_profile", "prepared", "bindings", "inventory", "sources", "host_evidence", "artifact_evidence", "observer", "pressure", "artifact_volume", "store_max_database_bytes", "environment", "cases", "actor_timeout_seconds", "guardian_timeout_seconds"}, "ClosedHistoricalExecutionRequired")
    require(execution["schema"] == "cigar.acceptance-execution-registration.v2" and execution["schedule_profile"] == PROFILE and execution["mode"] in ("development", "acceptance") and
            type(execution["actor_timeout_seconds"]) is int and execution["actor_timeout_seconds"] == 300 and
            type(execution["guardian_timeout_seconds"]) is int and execution["guardian_timeout_seconds"] == 310,
            "HistoricalProfileBoundsRequired")
    require(type(execution["cases"]) is list and len(execution["cases"]) == 256, "HistoricalCompleteMatrixRequired")
    prepared = bound_record(execution["prepared"], 4 * 1024 * 1024)
    require(type(prepared.get("cases")) is list and len(prepared["cases"]) == 256, "HistoricalPreparedMatrixRequired")
    seen = set()
    selected = []
    for case, original in zip(execution["cases"], prepared["cases"], strict=True):
        strict_record(case, {"prepared_config", "output", "store_directory", "pressure_output"}, "HistoricalCaseFieldsRequired")
        strict_binding(case["prepared_config"])
        key = encoded(case["prepared_config"])
        require(key not in seen and key == encoded(original["config"]), "HistoricalCaseOrderOrDuplicate")
        seen.add(key)
        if key == encoded(config_binding):
            selected.append(case)
    require(len(selected) == 1, "RegisteredHistoricalCaseRequired")
    host = bound_record(execution["host_evidence"], 64 * 1024)
    artifacts = bound_record(execution["artifact_evidence"], 64 * 1024)
    # These are recorded scope/expiry bounds, not current-host authentication.
    for lease in (host, artifacts):
        require(all(type(lease.get(key)) is int and lease[key] >= 0 for key in ("start_monotonic_ns", "expiry_monotonic_ns")) and lease["start_monotonic_ns"] < lease["expiry_monotonic_ns"], "HistoricalLeaseWindowRequired")
    require(encoded(execution["inventory"]) == encoded(prepared["sdk_runtime_inventory"]), "HistoricalInventoryMismatch")
    return {"execution": execution, "case": selected[0], "host": host, "artifacts": artifacts, "authenticated": False}


def evidence_inventory(directory: Path) -> dict[str, dict[str, Any]]:
    paths: list[Path] = []
    total = 0
    for path in directory.rglob("*"):
        require(not path.is_symlink(), "RawEvidenceSymlinkRefused")
        if path.is_file():
            require(allowed_artifact(path.relative_to(directory)), "UnregisteredRawArtifactRefused")
            total += path.stat().st_size
            require(len(paths) < 4096 and total <= 48 * 1024**3, "BoundedRawCaseMembershipRequired")
            paths.append(path)
    return {str(path): copy_binding(file_identity(path, MAX_FILE if path.name == "broker.sqlite3" else 128 * 1024 * 1024, allow_empty=True)) for path in sorted(paths)}


def allowed_artifact(path: Path) -> bool:
    label = r"(?:seeded|ack-(?:0[1-9]|[12][0-9]|3[0-8])|maintenance-before|maintenance-after|restored-closed)"
    if len(path.parts) == 1:
        return path.name in {"raw.json", "stderr.log", "actor-ownership.json", "guardian-command.json", "guardian-birth.json", "guardian-terminal.json"} or re.fullmatch(r"protocol-(?:[0-9]{1,4}-)?(?:" + label + r"|(?:state|mutation)-[0-9]{1,2})\.(?:request\.json|stdout|stderr|spawn-gate\.json)", path.name) is not None or re.fullmatch(r"snapshot-" + label + r"\.request\.json", path.name) is not None
    if len(path.parts) == 2 and re.fullmatch(r"snapshot-" + label, path.parts[0]):
        return path.name in {"broker.sqlite3", "broker.sqlite3-journal", "result.json", "expected.json"}
    if len(path.parts) == 2 and path.parts[0] == "resources":
        return path.name in {"monitor-config.json", "monitor-result.json", "samples.jsonl", "pressure-samples.jsonl", "pressure-result.json", "ready.json", "monitor.stdout", "monitor.stderr"} or re.fullmatch(r"(?:request|response)-[0-9]{4}\.json", path.name) is not None or re.fullmatch(r"protocol-[0-9]{1,4}\.ending\.json", path.name) is not None
    return False

def reduce_controller(execution_binding: dict[str, Any], result_binding: dict[str, Any]) -> dict[str, Any]:
    """Reload and independently reduce the full registered primary matrix."""
    execution = bound_record(execution_binding, 4 * 1024 * 1024)
    result = bound_record(result_binding, 4 * 1024 * 1024)
    require(result.get("analysis_rules_sha256") == RULES_SHA256, "OriginalRunAnalysisRulesMismatch")
    require(result.get("status") == "requires-independent-reduction" and type(result.get("cases")) is list and len(result["cases"]) == 256, "CompleteOriginalMatrixRequired")
    prepared = bound_record(execution["prepared"], 4 * 1024 * 1024)
    plan = validate_plan(prepared["reducer_plan"])
    require(plan["purpose"] == "acceptance" and plan["cohorts"] == 8, "RegisteredEightCohortAnalysisRequired")
    expected_order = []
    for position, cell in enumerate(schedule(plan)):
        first = first_variant(plan, cell)
        for variant in (first, "candidate" if first == "reference" else "reference"):
            expected_order.append((position, cell, variant))
    require(len(expected_order) == 256 and len(execution["cases"]) == 256, "CompleteRegisteredOrderRequired")
    validate_matrix_order(execution, prepared, result, expected_order)
    seen: set[str] = set()
    cells: dict[tuple[int, str, str], dict[tuple[int, str], dict[str, Any]]] = {}
    proofs: list[dict[str, Any]] = []
    for observed, registered, planned in zip(result["cases"], execution["cases"], expected_order, strict=True):
        position, (count, runtime, workload, cohort), variant = planned
        require(encoded(observed.get("case")) == encoded(registered["prepared_config"]), "OriginalCaseOrderMismatch")
        config = bound_record(registered["prepared_config"], 16 * 1024)
        require(encoded([config.get("pair_position"), config.get("documents"), config.get("runtime"), config.get("workload"), config.get("cohort"), config.get("variant")]) == encoded([position, count, runtime, workload, cohort, variant]), "RegisteredCellIdentityMismatch")
        require(config["domain"] == f"durable-acceptance-{count}-{runtime}-{workload}-{cohort}" and type(config["journal_limit"]) is int and config["journal_limit"] == 3, "RegisteredDomainAndRetentionRequired")
        require(encoded(config["worker"]) == encoded(execution["inventory"]["variants"][variant]["worker"]) and config["sdk_root"] == execution["inventory"]["variants"][variant][runtime]["root"], "RegisteredWorkerSdkMismatch")
        fixture = config["fixture_inputs"]
        value = recipe(count, workload)
        require(encoded(bound_record(fixture["recipe"], 16 * 1024)) == encoded(value), "OriginalRecipeChanged")
        for key, body in (("corpus", b"".join(encoded(item) for item in corpus(value))), ("intents", encoded(intents(value)))):
            strict_binding(fixture[key])
            require(binding(Path(fixture[key]["path"])) == fixture[key] and Path(fixture[key]["path"]).read_bytes() == body, "OriginalCorpusOrIntentsChanged")
        expected_recipe = bound_record(config["expected_recipe"], 16 * 1024)
        require(encoded(expected_recipe) == encoded({"schema": "cigar.acceptance-expectation-recipe.v1", "domain": config["domain"], "fixture_inputs": fixture, "applied_indices": list(range(39)), "resume_permanent_state_index": 38, "expectation_authority": "original deterministic recipe and normalized intents, never SDK output"}), "OriginalExpectationRecipeChanged")
        adapted = adapt_case(registered["prepared_config"], observed["actor"], observed["ownership"], execution_binding=execution_binding)
        register_births(seen, adapted["resources"]["births"])
        states = [hashlib.sha256(encoded(expected_state(value, config["domain"], index))).hexdigest() for index in range(39)]
        cell_key = (count, runtime, workload)
        cell_records = cells.setdefault(cell_key, {})
        require((cohort, variant) not in cell_records, "DuplicatePrimaryCohort")
        cell_records[cohort, variant] = {"metrics": adapted["metrics"], "states": states, "intents": hashlib.sha256(encoded(intents(value))).hexdigest()}
        proofs.append({"case": registered["prepared_config"], "actor": observed["actor"], "ownership": observed["ownership"], "ledger_sha256": hashlib.sha256(encoded(adapted["ledger"])).hexdigest(), "ledger_records": 40, "moved_work": adapted["moved_work"], "resource_samples": adapted["resources"]["samples"], "pressure": adapted["pressure"], "included_reads": adapted["included_reads"], "supplemental_reads": len(adapted["supplemental_reads"])})
    scores = {}
    for (count, runtime, workload), members in cells.items():
        require(set(members) == {(cohort, variant) for cohort in range(8) for variant in ("reference", "candidate")}, "CompletePairedCellRequired")
        for cohort in range(8):
            left, right = members[cohort, "reference"], members[cohort, "candidate"]
            require(left["states"] == right["states"] and left["intents"] == right["intents"], "PairedPermanentStateOrIntentMismatch")
        scores[f"{count}/{runtime}/{workload}"] = score_pairs([members[index, "reference"]["metrics"] for index in range(8)], [members[index, "candidate"]["metrics"] for index in range(8)], seed=plan["seed"], benefit_required=workload == "small-source" and count in (5000, 10000))
    require(binding(Path(execution_binding["path"])) == execution_binding and binding(Path(result_binding["path"])) == result_binding, "MatrixInputsChangedDuringReplay")
    return {"schema": "cigar.independent-acceptance-reduction.v2", "rules": RULES, "rules_sha256": RULES_SHA256, "primary_matrix_complete": True, "cells": scores, "raw_case_proofs": proofs, "acceptance_authenticated": False, "numeric_acceptance": False, "release_qualified": False, "compaction_covered": False, "required_gate_dispositions": {"child_authentication": "unavailable", "compaction": "unsupported", "platform_endurance_human_final_artifacts": "pending"}, "preregistration_authentication": "external original-run review pending", "recorded_original_paths_required": True}


def verify_read_witnesses(actor: dict[str, Any], value: dict[str, Any]) -> None:
    documents = corpus(value)
    allowed = {documents[19]["id"]: documents[19], documents[-1]["id"]: documents[-1]}
    counts: dict[int, dict[str, int]] = {}
    for record in actor["reads"]:
        index = record["update_index"]
        node = record.get("witness", {}).get("blocks", [{}])[0].get("node_id")
        require(type(index) is int and type(node) is str and node in allowed, "RegisteredRestrictedDocumentRequired")
        grouped = counts.setdefault(index, {key: 0 for key in allowed})
        reader = record.get("reader_index")
        require(type(reader) is int and 0 <= reader < 4 and node == (documents[19]["id"] if reader in (0, 2) else documents[-1]["id"]), "RegisteredReaderDocumentMismatch")
        grouped[node] += 1
    require(set(counts) == set(range(2, 38)) and all(all(count == 2 for count in grouped.values()) for grouped in counts.values()), "TwoReadsPerRegisteredTailDocumentRequired")
    for record in [*actor["reads"], actor["restore"]["context"]]:
        witness = record.get("witness")
        require(type(witness) is dict and set(witness) == {"blocks"} and type(witness["blocks"]) is list and len(witness["blocks"]) == 1, "CompactRestrictedReadWitnessRequired")
        block = witness["blocks"][0]
        require(type(block) is dict and set(block) == {"node_id", "text_sha256", "citation"} and block["node_id"] in allowed, "RegisteredRestrictedDocumentRequired")
        document = allowed[block["node_id"]]
        citation = block["citation"]
        expected = {"node_id": document["id"], "source": document["source"], "start_line": document["start_line"], "end_line": document["start_line"] + len(document["text"].splitlines()) - 1, "document_digest": hashlib.sha256(b"cigar.document.v1\0" + json.dumps({key: document[key] for key in ("id", "source", "text", "start_line")}, ensure_ascii=False, separators=(",", ":")).encode()).hexdigest()}
        require(type(citation) is dict and type(citation.get("start_line")) is int and type(citation.get("end_line")) is int and encoded(citation) == encoded(expected) and block["text_sha256"] == hashlib.sha256(document["text"].encode()).hexdigest(), "IndependentDocumentCitationMismatch")
        require(stamp(record["finished_ns"]) <= stamp(record["cleanup_finished_ns"]), "ReadCleanupChronologyRequired")


def protocol_capture(directory: Path, label: str, config: dict[str, Any]) -> tuple[Path, dict[str, Any]]:
    matches = []
    for path in sorted(directory.glob("protocol-*.request.json")):
        require(allowed_artifact(path.relative_to(directory)), "UnregisteredProtocolArtifact")
        value = decode(path.read_bytes(), maximum=16 * 1024)
        if value.get("label") == label:
            require(value.get("outcome") == "ok" and value.get("reads_drained") is True and type(value.get("applied")) is int, "KnownQuiescentProtocolRequestRequired")
            require(value["registered_case_binding"]["sha256"] == hashlib.sha256(encoded(config)).hexdigest(), "ProtocolCaseBindingMismatch")
            matches.append((Path(str(path)[:-len(".request.json")]), value))
    require(len(matches) == 1, "UniqueProtocolCaptureRequestRequired")
    applied = 0 if label == "seeded" else 14 if label.startswith("maintenance-") else 38 if label == "restored-closed" else int(label.removeprefix("ack-"))
    require(matches[0][1]["applied"] == applied, "ProtocolAppliedIndexMismatch")
    return matches[0]


def validate_matrix_order(execution: dict[str, Any], prepared: dict[str, Any], result: dict[str, Any], expected_order: list[Any]) -> None:
    require(result.get("analysis_rules_sha256") == RULES_SHA256 and execution.get("schedule_profile") == PROFILE, "OriginalRunAnalysisRulesMismatch")
    require(all(type(item.get("cases")) is list and len(item["cases"]) == 256 for item in (execution, prepared, result)) and len(expected_order) == 256, "CompleteRegisteredOrderRequired")
    seen = set()
    for index, (registered, original, observed, planned) in enumerate(zip(execution["cases"], prepared["cases"], result["cases"], expected_order, strict=True)):
        key = encoded(registered["prepared_config"])
        require(key not in seen and key == encoded(original["config"]) == encoded(observed.get("case")), "OriginalCaseOrderMismatch")
        seen.add(key)
        config = bound_record(registered["prepared_config"], 16 * 1024)
        position, (count, runtime, workload, cohort), variant = planned
        require(encoded([config.get("pair_position"), config.get("documents"), config.get("runtime"), config.get("workload"), config.get("cohort"), config.get("variant")]) == encoded([position, count, runtime, workload, cohort, variant]), "RegisteredCellIdentityMismatch")
        require(config.get("name") == f"{position:03d}-{count}-{runtime}-{workload}-{cohort}-{variant}", "RegisteredNamedCaseRequired")


def register_births(seen: set[str], births: dict[str, str]) -> None:
    for birth in births.values():
        require(type(birth) is str and re.fullmatch(r"[0-9a-f]{64}", birth) is not None and birth not in seen, "PrimaryProcessBirthReused")
        seen.add(birth)


def authority_copy_join(record: dict[str, Any], before: Any, after: Any, target: str) -> None:
    check_authority(record)
    for key, copied in (("old_revision", before), ("revision", after)):
        source = next(item for item in copied.projection["sources"] if item["source"] == target)
        require(encoded(record[key]) == encoded({"epoch": copied.epoch, "version": str(source["version"])}), "AuthorityRevisionCopyMismatch")
