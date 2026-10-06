"""The external teaching-fixture oracle rejects forged/omitted evidence."""

import copy
import json
from pathlib import Path
import tempfile
import unittest

import reference_app_evidence as evidence

FIXTURE = Path(__file__).resolve().parents[1] / "sdk/fixtures/reference-apps-v1.json"


def journal(documents):
    return {
        "blocks": [
            {
                "text": doc["text"],
                "citations": [
                    {
                        "node_id": doc["id"],
                        "source": doc["source"],
                        "document_digest": evidence.document_digest(doc),
                        "start_line": doc.get("start_line", 1),
                        "end_line": doc.get("start_line", 1),
                    }
                ],
            }
            for doc in documents
        ],
        "rendered": "\n".join(doc["text"] for doc in documents),
        "rendered_tokens": 100,
        "budget": 1024,
    }


def department_output(fixture):
    target = fixture["department"]
    return {
        "schema": "cigar.reference-app-result.v1",
        "application": "department",
        "runtime": "python",
        "fixture_sha256": evidence.identity(fixture),
        "result": {
            "evidence": journal(target["documents"][:2]),
            "hr_evidence": journal([target["documents"][2]]),
            "updated_evidence": journal(
                [target["replacement"], target["documents"][1]]
            ),
            "reviewed": "release",
            "unreviewed": "abstain",
            "unsupported": "abstain",
            "private_denial": "RequiredUnavailable",
            "revoked_denial": "Transport",
            "revoke_applied": True,
            "revoked_dispatched": False,
            "expired_denial": "Stale",
            "stale_denial": "Stale",
        },
    }


class ReferenceEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.fixture = json.loads(FIXTURE.read_text())
        self.output = department_output(self.fixture)

    def test_passing_public_fixture_never_qualifies_a_release_or_held_out_benefit(self):
        value = evidence.evaluate(self.output, self.fixture)
        self.assertTrue(value["fixture_checks_passed"])
        self.assertFalse(value["release_qualification"])
        self.assertFalse(value["held_out_benefit_evidence"])
        self.assertFalse(value["independent_tokenizer_check"])

    def test_forged_content_citations_digest_range_and_missing_counterevidence_are_rejected(
        self,
    ):
        mutations = [
            lambda v: v["blocks"][0].update(text="invented evidence"),
            lambda v: v["blocks"][0]["citations"][0].update(node_id="private"),
            lambda v: v["blocks"][0]["citations"][0].update(document_digest="0" * 64),
            lambda v: v["blocks"][0]["citations"][0].update(start_line=1),
            lambda v: v["blocks"].pop(),
            lambda v: v["blocks"].append(copy.deepcopy(v["blocks"][0])),
            lambda v: v.update(rendered="missing document text"),
            lambda v: v.update(rendered_tokens=1025),
            lambda v: v.update(rendered_tokens=True),
        ]
        for mutation in mutations:
            with self.subTest(mutation=mutation):
                output = copy.deepcopy(self.output)
                mutation(output["result"]["evidence"])
                with self.assertRaises(ValueError):
                    evidence.evaluate(output, self.fixture)

    def test_review_refusal_scope_staleness_and_fixture_identity_cannot_be_bypassed(
        self,
    ):
        for key in (
            "unreviewed",
            "unsupported",
            "private_denial",
            "revoked_denial",
            "stale_denial",
            "expired_denial",
        ):
            output = copy.deepcopy(self.output)
            output["result"][key] = "release"
            with self.subTest(key=key), self.assertRaises(ValueError):
                evidence.evaluate(output, self.fixture)
        self.output["fixture_sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "different fixture"):
            evidence.evaluate(self.output, self.fixture)

    def test_extra_result_metadata_is_not_used_to_replace_evidence_checks(self):
        self.output["result"]["passed"] = True
        with self.assertRaisesRegex(ValueError, "invalid department"):
            evidence.evaluate(self.output, self.fixture)

    def test_reader_rejects_duplicate_keys_invalid_utf8_and_oversize(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "journal.json"
            for content in (
                b'{"result":{},"result":{}}',
                b"\xff",
                b" " * (1024 * 1024 + 1),
            ):
                path.write_bytes(content)
                with self.assertRaises((ValueError, UnicodeError)):
                    evidence.load(path)


if __name__ == "__main__":
    unittest.main()
