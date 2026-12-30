"""Registration-derived private study pages; metadata replay grants no authority."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import stat
from typing import Any, cast

import provider_inventory as inventory
import provider_signed_bridge as bridge
from durable_acceptance_fixture import encoded

PAGE_ROWS = 32
INDEX_ROWS = 64
MAX_INDEXES = 16
REGISTRATION_LIMIT = 4 * 1024 * 1024
CASE_CONFIG_LIMIT = 16 * 1024
ROOT_SCHEMA = "cigar.controller-study-paged-ledger.v1"
PLAN_SCHEMA = "cigar.controller-study-ledger-plan.v1"
ROLES = ("actor", "resource-monitor", "protocol", "native-initial", "native-maintenance",
         "native-final", "compactor-preflight", "compactor-copy")
PROFILES = {"cigar.acceptance-execution-registration.v3": "checkpoint-maintenance-resume.v2",
            "cigar.acceptance-execution-registration.v5": "compact-copy-maintenance-resume.v4",
            "cigar.acceptance-execution-registration.v6": "checkpoint-maintenance-resume.v2",
            "cigar.acceptance-execution-registration.v7": "compact-copy-maintenance-resume.v4"}


def private_directory(path: Path) -> os.stat_result:
    bridge.require(path.is_absolute() and path.resolve(strict=True) == path, "StudyPageCanonicalDirectory")
    row = path.lstat()
    bridge.require(stat.S_ISDIR(row.st_mode) and row.st_uid == os.getuid()
                   and stat.S_IMODE(row.st_mode) == 0o700, "StudyPagePrivateDirectory")
    return row


def read(pin: dict[str, Any], end: float, *, maximum: int = bridge.LIMIT,
         ordinary: bool = False) -> dict[str, Any]:
    inventory.deadline(end)
    bridge.descriptor(pin)
    bridge.require(type(ordinary) is bool and 0 < pin["bytes"] <= maximum
                   and maximum in (bridge.LIMIT, REGISTRATION_LIMIT, CASE_CONFIG_LIMIT), "StudyPageInputBound")
    path = Path(pin["path"])
    bridge.require(path.resolve(strict=True) == path, "StudyPageCanonicalInput")
    parent = private_directory(path.parent)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        bridge.require(stat.S_ISREG(before.st_mode) and before.st_uid == os.getuid()
                       and stat.S_IMODE(before.st_mode) in ((0o600, 0o644) if ordinary else (0o600,))
                       and before.st_size == pin["bytes"], "StudyPageOriginalFileMetadata")
        parts: list[bytes] = []
        count = 0
        while True:
            inventory.deadline(end)
            chunk = os.read(fd, min(65536, maximum + 1 - count))
            if not chunk:
                break
            count += len(chunk)
            bridge.require(count <= maximum, "StudyPageReadBound")
            parts.append(chunk)
        raw = b"".join(parts)
        bridge.require(inventory.identity(before) == inventory.identity(os.fstat(fd))
                       == inventory.identity(path.lstat()) and len(raw) == pin["bytes"]
                       and hashlib.sha256(raw).hexdigest() == pin["sha256"], "StudyPageInputChanged")
    finally:
        os.close(fd)
    current_parent = private_directory(path.parent)
    bridge.require((parent.st_dev, parent.st_ino) == (current_parent.st_dev, current_parent.st_ino),
                   "StudyPageParentChanged")
    value: dict[str, Any]
    if ordinary:
        def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
            value: dict[str, Any] = {}
            for key, item in items:
                bridge.require(key not in value, "StudyPageDuplicateField")
                value[key] = item
            return value

        def nonfinite(_: str) -> None:
            raise ValueError("StudyPageNonfiniteField")
        result = json.loads(raw, object_pairs_hook=pairs, parse_constant=nonfinite)
        bridge.require(type(result) is dict, "StudyRegistrationObject")
        value = cast(dict[str, Any], result)
    else:
        decoded = bridge.decode(raw)
        bridge.require(type(decoded) is dict and bridge.canonical(decoded) == raw, "StudyPageCanonicalRecord")
        value = cast(dict[str, Any], decoded)
    inventory.deadline(end)
    return value


def publish(path: Path, value: dict[str, Any], end: float) -> dict[str, Any]:
    return publish_bytes(path, bridge.canonical(value), end)


def publish_bytes(path: Path, raw: bytes, end: float) -> dict[str, Any]:
    inventory.deadline(end)
    parent = private_directory(path.parent)
    bridge.require(type(raw) is bytes, "StudyPagePublicationBytesRequired")
    bridge.require(len(raw) <= bridge.LIMIT, "StudyPagePublicationBound")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        count = 0
        while count < len(raw):
            inventory.deadline(end)
            written = os.write(fd, raw[count:])
            bridge.require(written > 0, "StudyPageWriteProgressRequired")
            count += written
        original = os.fstat(fd)
        bridge.require(stat.S_ISREG(original.st_mode) and original.st_uid == os.getuid()
                       and stat.S_IMODE(original.st_mode) == 0o600 and original.st_size == len(raw),
                       "StudyPagePublishedFileMetadata")
    finally:
        os.close(fd)
    actual = bridge.binding(path, end)
    current = private_directory(path.parent)
    bridge.require(actual == {"path": str(path), "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
                   and inventory.identity(original) == inventory.identity(path.lstat())
                   and (parent.st_dev, parent.st_ino, parent.st_mode, parent.st_uid)
                   == (current.st_dev, current.st_ino, current.st_mode, current.st_uid),
                   "StudyPagePublishedIdentityOrContentDrift")
    inventory.deadline(end)
    return actual


def derive_plan(registration: dict[str, Any], manifest: dict[str, Any], end: float) -> dict[str, Any]:
    from durable_acceptance_checkpoint_contract import manifest_storage_contract
    manifest_storage_contract(manifest)
    bridge.require(len(registration["path"]) <= 1024, "StudyRegisteredPagingPathBound")
    bridge.require(manifest == read(registration, end, maximum=REGISTRATION_LIMIT, ordinary=True)
                   and manifest.get("mode") == "development" and manifest.get("schema") in PROFILES
                   and manifest.get("schedule_profile") == PROFILES[manifest["schema"]]
                   and manifest.get("actor_timeout_seconds") == 300
                   and manifest.get("guardian_timeout_seconds") == 310,
                   "StudyOriginalExecutionRegistrationRequired")
    bridge.require(type(manifest.get("cases")) is list and len(manifest["cases"]) == 256,
                   "StudyComplete256RegistrationRequired")
    cases: list[dict[str, Any]] = []
    seen: set[str] = set()
    counts = {"python": 0, "node": 0}
    compact = manifest["schema"] in ("cigar.acceptance-execution-registration.v5", "cigar.acceptance-execution-registration.v7")
    for position, item in enumerate(manifest["cases"]):
        bridge.require(type(item) is dict, "StudyRegisteredCaseObject")
        pin = item["prepared_config"]
        config = read(pin, end, ordinary=True)
        runtime = config.get("runtime")
        bridge.require(type(runtime) is str and runtime in counts, "StudyRegisteredRuntimeRequired")
        runtime = cast(str, runtime)
        counts[runtime] += 1
        case = hashlib.sha256(encoded(pin)).hexdigest()
        bridge.require(case not in seen, "StudyRegisteredCaseDuplicate")
        seen.add(case)
        # Same original protocol sequence as the ordinary protocol proposal:
        # Python copies42/45; Node state+observe,38 mutation/observe pairs,
        # maintenance extra3/7, and final mutation/observe.
        protocol_count = (45 if compact else 42) if runtime == "python" else (87 if compact else 83)
        cases.append({"index": position, "case": case,
                      "runtime": runtime, "protocol_count": protocol_count})
    bridge.require(counts == {"python": 128, "node": 128}, "StudyOriginalRuntimeMatrixRequired")
    return {"schema": PLAN_SCHEMA, "registration": registration, "schedule_profile": manifest["schedule_profile"],
            "cases": cases, "roles": list(ROLES), "maximum_windows": sum(x["protocol_count"] + 7 for x in cases),
            "page_rows": PAGE_ROWS, "index_rows": INDEX_ROWS,
            "maximum_pages": (sum(x["protocol_count"] + 7 for x in cases) + PAGE_ROWS - 1) // PAGE_ROWS,
            "maximum_indexes": (sum(x["protocol_count"] + 7 for x in cases) + PAGE_ROWS * INDEX_ROWS - 1) // (PAGE_ROWS * INDEX_ROWS),
            "acceptance_enabled": False}


def derive_actual_role_plan(registration: dict[str, Any], manifest: dict[str, Any], end: float) -> dict[str, Any]:
    """Fresh registration-derived launch coverage, distinct from reserved pages.

    The v1 paging plan reserves eight labels even for ordinary cases. Those
    reservations must never be interpreted as evidence of compactor launches.
    This versioned plan leaves the historical paging bytes and bounds intact.
    It grants no authority: each live launch still needs signed admission, and
    subsequent terminal/physical observations need independent reduction.
    """
    original = derive_plan(registration, manifest, end)
    compact = manifest["schema"] in ("cigar.acceptance-execution-registration.v5",
                                     "cigar.acceptance-execution-registration.v7")
    roles = list(ROLES if compact else ROLES[:6])
    cases = [{**row, "roles": {role: row["protocol_count"] if role == "protocol" else 1
                              for role in roles}} for row in original["cases"]]
    return {"schema": "cigar.registered-live-role-coverage.v2", "registration": registration,
            "schedule_profile": original["schedule_profile"], "cases": cases,
            "required_live_windows": sum(sum(row["roles"].values()) for row in cases),
            "reserved_paging_windows": original["maximum_windows"],
            "authority_established": False, "release_qualified": False}


def registered_role_case(plan: dict[str, Any], request: dict[str, Any]) -> dict[str, Any]:
    """Match one live request to the original case and exclusive ordinal range."""
    bridge.require(plan.get("schema") == "cigar.registered-live-role-coverage.v2"
                   and request.get("registration") == plan["registration"],
                   "RegisteredLiveRoleCoverageRequired")
    selected = [case for case in plan["cases"] if case["case"] == request.get("case")]
    bridge.require(len(selected) == 1, "OriginalRegisteredRoleCaseRequired")
    case = selected[0]
    role, ordinal = request.get("role"), request.get("ordinal")
    bridge.require(type(role) is str and role in case["roles"] and type(ordinal) is int
                   and 0 <= ordinal < case["roles"][role], "OriginalRegisteredRoleOrdinalRequired")
    return cast(dict[str, Any], case)


class PagedStudyLedger:
    """One registration, one global chain; no case or issuer resets the ledger."""
    def __init__(self, *, registration: dict[str, Any], manifest: dict[str, Any], root: Path, end: float) -> None:
        private_directory(root)
        bridge.require(len(str(root)) <= 768, "StudyPrivatePagingPathBound")
        self.plan = derive_plan(registration, manifest, end)
        self.root = root
        self.plan_pin = publish(root / "study-paging-plan.json", self.plan, end)
        self.case_index = -1
        self.count = 0
        self.previous_window = "0" * 64
        self.previous_page = "0" * 64
        self.previous_index = "0" * 64
        self.pending: list[dict[str, Any]] = []
        self.pages: list[dict[str, Any]] = []
        self.indexes: list[dict[str, Any]] = []
        self.page_count = 0
        self.index_count = 0
        self.failed = False
        self.sealed = False

    @property
    def maximum(self) -> int:
        return cast(int, self.plan["maximum_windows"])

    def begin_case(self, index: int, case: str) -> None:
        bridge.require(not self.failed and not self.sealed and type(index) is int
                       and index == self.case_index + 1 and 0 <= index < 256
                       and case == self.plan["cases"][index]["case"], "StudyPagedOriginalCaseOrder")
        self.case_index = index

    def check_attempt(self, case: str, role: str, ordinal: int,
                      attempted: set[tuple[str, str, int]]) -> None:
        bridge.require(not self.failed and not self.sealed and self.case_index >= 0
                       and case == self.plan["cases"][self.case_index]["case"]
                       and role in ROLES and type(ordinal) is int,
                       "StudyRegisteredRoleAttemptRequired")
        limit = self.plan["cases"][self.case_index]["protocol_count"] if role == "protocol" else 1
        bridge.require(0 <= ordinal < limit and len(attempted) < self.maximum
                       and (case, role, ordinal) not in attempted
                       and (role == "actor" or (case, "actor", 0) in attempted)
                       and (ordinal == 0 or (case, role, ordinal - 1) in attempted),
                       "StudyGlobalRoleOrdinalReplay")

    def append(self, record: dict[str, Any], pin: dict[str, Any], end: float) -> None:
        bridge.require(not self.failed and not self.sealed and self.count < self.maximum, "StudyPagedAppendUnavailable")
        bridge.require(record["ordinal"] == self.count + 1 and record["previous_sha256"] == self.previous_window
                       and pin["sha256"] == hashlib.sha256(bridge.canonical(record)).hexdigest(),
                       "StudyPagedGlobalWindowChain")
        self.pending.append(pin)
        self.count += 1
        self.previous_window = pin["sha256"]
        if len(self.pending) == PAGE_ROWS:
            try:
                self._page(end)
            except BaseException:
                self.failed = True
                raise
        if record["released"] is not True:
            self.failed = True

    def _page(self, end: float) -> None:
        if not self.pending:
            return
        value = {"schema": "cigar.controller-study-window-page.v1", "registration": self.plan["registration"],
                 "plan": self.plan_pin, "index": self.page_count + 1,
                 "first_ordinal": self.count - len(self.pending) + 1, "last_ordinal": self.count,
                 "previous_page_sha256": self.previous_page, "windows": self.pending,
                 "acceptance_enabled": False}
        pin = publish(self.root / f"study-page-{self.page_count + 1:04d}.json", value, end)
        self.pages.append(pin)
        self.previous_page = pin["sha256"]
        self.page_count += 1
        self.pending = []
        if len(self.pages) == INDEX_ROWS:
            self._index(end)

    def _index(self, end: float) -> None:
        if not self.pages:
            return
        bridge.require(self.index_count < self.plan["maximum_indexes"] <= MAX_INDEXES, "StudyPageIndexBound")
        value = {"schema": "cigar.controller-study-page-index.v1", "registration": self.plan["registration"],
                 "plan": self.plan_pin, "index": self.index_count + 1,
                 "previous_index_sha256": self.previous_index, "pages": self.pages,
                 "acceptance_enabled": False}
        pin = publish(self.root / f"study-index-{self.index_count + 1:02d}.json", value, end)
        self.indexes.append(pin)
        self.previous_index = pin["sha256"]
        self.index_count += 1
        self.pages = []

    def snapshot(self, path: Path, *, attempted_count: int, end: float) -> dict[str, Any]:
        bridge.require(not self.sealed and type(attempted_count) is int
                       and self.count <= attempted_count <= self.maximum
                       and attempted_count - self.count <= 1, "StudySnapshotAttemptCountRequired")
        self.sealed = True
        self._page(end)
        self._index(end)
        return publish(path, {"schema": ROOT_SCHEMA, "registration": self.plan["registration"], "plan": self.plan_pin,
            "indexes": self.indexes, "window_count": self.count, "attempted_count": attempted_count,
            "page_count": self.page_count, "last_window_sha256": self.previous_window,
            "failed": self.failed or attempted_count != self.count, "acceptance_enabled": False}, end)


def validate_archive(*, ledger_pin: dict[str, Any], registration: dict[str, Any], end: float,
                     selected_case: str | None = None) -> dict[str, Any]:
    """Independent streamed joins, not independent signature/physical admission."""
    root = read(ledger_pin, end)
    inventory.closed(root, {"schema", "registration", "plan", "indexes", "window_count", "attempted_count",
                            "page_count", "last_window_sha256", "failed", "acceptance_enabled"})
    bridge.require(root["schema"] == ROOT_SCHEMA and root["registration"] == registration
                   and root["acceptance_enabled"] is False and type(root["failed"]) is bool,
                   "StudyPagedRootRequired")
    manifest = read(registration, end, maximum=REGISTRATION_LIMIT, ordinary=True)
    plan = derive_plan(registration, manifest, end)
    bridge.require(read(root["plan"], end) == plan, "StudyRecordedPlanMismatch")
    maximum = plan["maximum_windows"]
    bridge.require(selected_case is None or type(selected_case) is str
                   and any(row["case"] == selected_case for row in plan["cases"]), "StudySelectedRegisteredCaseRequired")
    selected_windows: list[dict[str, Any]] = []
    bridge.require(type(root["indexes"]) is list and 0 <= len(root["indexes"]) <= plan["maximum_indexes"] <= MAX_INDEXES
                   and type(root["window_count"]) is int and type(root["attempted_count"]) is int
                   and type(root["page_count"]) is int and 0 <= root["window_count"] <= root["attempted_count"] <= maximum
                   and root["attempted_count"] - root["window_count"] <= 1,
                   "StudyPagedRecordedCountBound")
    previous_index = previous_page = previous_window = "0" * 64
    count = pages = 0
    identities: set[tuple[str, str, int]] = set()
    nonces: set[str] = set()
    case_map = {row["case"]: row for row in plan["cases"]}
    case_index = -1
    case_counts = [0] * 256
    failed = False
    for index_number, index_pin in enumerate(root["indexes"], 1):
        index = read(index_pin, end)
        inventory.closed(index, {"schema", "registration", "plan", "index", "previous_index_sha256", "pages", "acceptance_enabled"})
        bridge.require(index["schema"] == "cigar.controller-study-page-index.v1" and index["registration"] == registration
                       and index["plan"] == root["plan"] and type(index["index"]) is int and index["index"] == index_number
                       and index["previous_index_sha256"] == previous_index and index["acceptance_enabled"] is False
                       and type(index["pages"]) is list and 1 <= len(index["pages"]) <= INDEX_ROWS
                       and (index_number == len(root["indexes"]) or len(index["pages"]) == INDEX_ROWS),
                       "StudyRecordedIndexChain")
        previous_index = index_pin["sha256"]
        for page_pin in index["pages"]:
            page = read(page_pin, end)
            inventory.closed(page, {"schema", "registration", "plan", "index", "first_ordinal", "last_ordinal",
                                    "previous_page_sha256", "windows", "acceptance_enabled"})
            pages += 1
            bridge.require(page["schema"] == "cigar.controller-study-window-page.v1" and page["registration"] == registration
                           and page["plan"] == root["plan"] and type(page["index"]) is int and page["index"] == pages
                           and page["previous_page_sha256"] == previous_page and page["acceptance_enabled"] is False
                           and type(page["windows"]) is list and 1 <= len(page["windows"]) <= PAGE_ROWS
                           and type(page["first_ordinal"]) is int and type(page["last_ordinal"]) is int
                           and page["first_ordinal"] == count + 1
                           and page["last_ordinal"] == count + len(page["windows"])
                           and (pages == root["page_count"] or len(page["windows"]) == PAGE_ROWS),
                           "StudyRecordedPageChain")
            previous_page = page_pin["sha256"]
            for window_pin in page["windows"]:
                record = read(window_pin, end)
                count += 1
                bridge.require(count <= maximum and record.get("schema") == "cigar.controller-role-window.v2"
                               and type(record.get("ordinal")) is int and record["ordinal"] == count
                               and record.get("previous_sha256") == previous_window
                               and type(record.get("released")) is bool and record.get("acceptance_enabled") is False,
                               "StudyRecordedGlobalWindowChain")
                case = case_map.get(record.get("case"))
                bridge.require(case is not None, "StudyRecordedForeignCase")
                assert case is not None
                bridge.require(case["index"] in (case_index, case_index + 1), "StudyRecordedCaseOrder")
                case_index = case["index"]
                role, ordinal, nonce = record.get("role"), record.get("role_ordinal"), record.get("nonce")
                bridge.require(role in ROLES and type(ordinal) is int, "StudyRecordedRoleRequired")
                role = cast(str, role)
                ordinal = cast(int, ordinal)
                bridge.checksum(nonce)
                nonce = cast(str, nonce)
                limit = case["protocol_count"] if role == "protocol" else 1
                identity = (record["case"], role, ordinal)
                bridge.require(0 <= ordinal < limit and identity not in identities and nonce not in nonces
                               and (role == "actor" or (record["case"], "actor", 0) in identities)
                               and (ordinal == 0 or (record["case"], role, ordinal - 1) in identities)
                               and not failed, "StudyRecordedGlobalRoleOrNonceReplay")
                identities.add(identity)
                nonces.add(nonce)
                case_counts[case_index] += 1
                if record["case"] == selected_case:
                    selected_windows.append(window_pin)
                    bridge.require(len(selected_windows) <= case["protocol_count"] + 7,
                                   "StudySelectedCaseWindowBound")
                if record["released"]:
                    request = bridge.request(record["request"])
                    bridge.require(request["registration"] == registration and request["case"] == record["case"]
                                   and request["role"] == role and request["ordinal"] == ordinal
                                   and request["nonce"] == nonce, "StudyRecordedRequestRoleJoin")
                else:
                    bridge.require(type(record.get("primary")) is str and 0 < len(record["primary"]) <= 512,
                                   "StudyRecordedFailedWindowPrimaryRequired")
                    failed = True
                previous_window = window_pin["sha256"]
    bridge.require(count == root["window_count"] and pages == root["page_count"] <= plan["maximum_pages"]
                   and previous_window == root["last_window_sha256"]
                   and root["failed"] == (failed or count != root["attempted_count"]), "StudyRecordedRootCountsOrFailure")
    missing = sum(row["protocol_count"] + 7 - case_counts[row["index"]] for row in plan["cases"])
    inventory.deadline(end)
    result = {"schema": "cigar.study-paged-ledger-metadata-reduction.v1", "registration": registration,
            "windows_joined": count, "pages_joined": pages, "registered_cases": 256,
            "missing_role_windows": missing, "failed_window_or_unpublished_attempt": root["failed"],
            "all_registered_role_rows_present": missing == 0 and not root["failed"],
            "signatures_independently_replayed": False, "acceptance_authenticated": False,
            "numeric_acceptance": False, "release_qualified": False}

    if selected_case is not None:
        result["selected_case"] = selected_case
        result["selected_windows"] = selected_windows
    inventory.deadline(end)
    return result
