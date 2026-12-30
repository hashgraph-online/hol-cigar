"""Strict restore-proof disposition, authority coverage and evidence validation."""

import copy
import unittest

from store_restore_authority import REFUSALS, specification, validate
from store_state_evidence import InvalidEvidence, encoded, sha


def proof():
    fixture = specification()
    records = [
        {
            "stage": "authority-prepared",
            "proposal_pending": True,
            "staging_documents": 1,
            "review_released": True,
            "binding_current_epoch": True,
        }
    ]
    records.extend(
        {
            "stage": stage,
            "code": code,
            "error_class": "LocalBrokerError",
            "dispatched": False if stage == "old-grant" else None,
        }
        for stage, code in REFUSALS.items()
    )
    doc = fixture["document"]
    citation = {
        "node_id": "fact",
        "source": "facts",
        "document_digest": sha(b"cigar.document.v1\0" + encoded(doc)),
        "start_line": 11,
        "end_line": 12,
    }
    records.append(
        {
            "stage": "fresh-context",
            "fresh_epoch": True,
            "old_staging_abort": False,
            "new_review_release": True,
            "new_handoff_consumed_once": True,
            "documents": [{"text": doc["text"], "citation": citation}],
        }
    )
    return {
        "returncode": 0,
        "family_gone": True,
        "watchdog_error": None,
        "raw": {
            "status": "ok",
            "error_code": None,
            "operations": records,
            "sources": {
                "facts": {
                    "revision": {"epoch": "a" * 64, "version": "1"},
                    "provenance": fixture["provenance"],
                }
            },
            "owner_closed": True,
        },
    }


class RestoreAuthorityTests(unittest.TestCase):
    def test_complete_registered_controls_require_positive_new_authority(self):
        validate(proof(), specification())
        self.assertEqual(len(REFUSALS), 11)
        for field in ("fresh_epoch", "new_review_release", "new_handoff_consumed_once"):
            value = proof()
            value["raw"]["operations"][-1][field] = False
            with self.subTest(field=field), self.assertRaises(InvalidEvidence):
                validate(value, specification())

    def test_unknown_or_generic_transport_errors_are_not_known_refusals(self):
        for change in ({"code": "Transport"}, {"code": None}, {"error_class": "Error"}):
            value = proof()
            value["raw"]["operations"][2].update(change)
            with self.subTest(change=change), self.assertRaises(InvalidEvidence):
                validate(value, specification())
        for dispatched in (None, "missing", 0, True):
            value = proof()
            value["raw"]["operations"][1]["dispatched"] = dispatched
            with (
                self.subTest(dispatched=dispatched),
                self.assertRaises(InvalidEvidence),
            ):
                validate(value, specification())

    def test_missing_duplicated_reordered_and_unprepared_controls_fail(self):
        for action in (
            "missing",
            "duplicate",
            "reorder",
            "not-prepared",
            "numeric-prepared",
        ):
            value = proof()
            records = value["raw"]["operations"]
            if action == "missing":
                del records[3]
            elif action == "duplicate":
                records[3] = copy.deepcopy(records[2])
            elif action == "reorder":
                records[2], records[3] = records[3], records[2]
            elif action == "not-prepared":
                records[0]["proposal_pending"] = False
            else:
                records[0]["staging_documents"] = True
            with self.subTest(action=action), self.assertRaises(InvalidEvidence):
                validate(value, specification())

    def test_evidence_checks_exact_text_digest_and_line_boundaries(self):
        for field, invalid in (
            ("document_digest", "b" * 64),
            ("start_line", 1),
            ("end_line", 13),
            ("source", "notes"),
        ):
            value = proof()
            value["raw"]["operations"][-1]["documents"][0]["citation"][field] = invalid
            with self.subTest(field=field), self.assertRaises(InvalidEvidence):
                validate(value, specification())
        value = proof()
        value["raw"]["operations"][-1]["documents"][0]["text"] = (
            "UNCOMMITTED_SYNTHETIC_INPUT"
        )
        with self.assertRaises(InvalidEvidence):
            validate(value, specification())

    def test_owner_watchdog_and_process_disposition_must_be_final(self):
        for field, invalid in (
            ("family_gone", False),
            ("family_gone", 1),
            ("returncode", 1),
            ("watchdog_error", "deadline"),
        ):
            value = proof()
            value[field] = invalid
            with self.subTest(field=field), self.assertRaises(InvalidEvidence):
                validate(value, specification())
        value = proof()
        value["raw"]["owner_closed"] = False
        with self.assertRaises(InvalidEvidence):
            validate(value, specification())

    def test_source_versions_and_provenance_cannot_be_rounded_or_substituted(self):
        for version in (1, "01", "2", True):
            value = proof()
            value["raw"]["sources"]["facts"]["revision"]["version"] = version
            with self.subTest(version=version), self.assertRaises(InvalidEvidence):
                validate(value, specification())
        value = proof()
        value["raw"]["sources"]["facts"]["provenance"]["authority"] = "other"
        with self.assertRaises(InvalidEvidence):
            validate(value, specification())


if __name__ == "__main__":
    unittest.main()
