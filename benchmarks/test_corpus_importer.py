"""Synthetic source-format regressions, never held-out numerical evidence."""
from __future__ import annotations

import copy
from dataclasses import replace
import json
import io
from contextlib import redirect_stdout
from pathlib import Path
import sys
import tempfile
from unittest.mock import patch
import unittest

import corpus_importer as importer

sys.path.insert(0, str(Path(__file__).resolve().parent))
from retrieval_evidence import validate_tasks  # noqa: E402
from retrieval_producer_protocol import validate_workload  # noqa: E402


def scientific(index: int) -> dict:
    return {"full_text": [{"section_name": "Results", "paragraphs": [f"Original paper {index}\nevidence."]}],
            "figures_and_tables": [{"caption": f"Figure {index} caption"}],
            "qas": [{"question_id": f"question-{index}", "question": f"What happened in study {index}?",
                     "answers": [{"answer": {"unanswerable": False, "evidence": [f"Original paper {index}\nevidence."],
                                             "free_form_answer": "ANSWER-CANARY-DO-NOT-SELECT"}}]}]}


def financial(index: int, *, suffix: int = 0) -> dict:
    return {"id": f"COMPANY{index}/2025/page_1.pdf-{suffix}", "pre_text": [f"Report {index} before."],
            "post_text": [f"Report {index} after."], "table": [["Metric", "2025"], [f"Revenue{index}", str(index)]],
            "qa": {"question": f"What is revenue in report {index}?", "gold_inds": {"table_1": "GOLD-TEXT-CANARY"},
                   "program": "PROGRAM-CANARY", "exe_ans": "ANSWER-CANARY"}}


def code(index: int) -> dict:
    return {"question_id": index + 1, "intent": f"Original intent {index}",
            "rewritten_intent": f"Compute function {index}", "snippet": f"function_{index}()"}


def units() -> list[importer.Unit]:
    return (importer.qasper({f"paper-{i}": scientific(i) for i in range(8)})
            + importer.finqa([financial(i) for i in range(8)])
            + importer.conala([code(i) for i in range(8)]))


class CorpusImporterTests(unittest.TestCase):
    def test_all_three_domains_validate_against_real_producer_and_scorer(self):
        result = importer.assemble(units(), [])
        validate_workload(result["workload"])
        self.assertEqual(len(validate_tasks(result["scorer_inventory"])), 24)
        self.assertEqual({v["independent_clusters"] for v in result["counts"].values()}, {8})
        self.assertFalse(result["release_qualified"])

    def test_answer_program_and_gold_text_canaries_never_enter_workload(self):
        body = importer.encoded(importer.assemble(units(), [])["workload"])
        self.assertNotIn(b"CANARY", body)
        self.assertNotIn(b"support_ids", body)
        self.assertNotIn(b"gold_inds", body)

    def test_gold_mutation_changes_only_scorer_not_runtime_inputs(self):
        original = units()
        mutated = [replace(unit, labels={key: () for key in unit.queries}) for unit in original]
        before = importer.assemble(original, [])
        after = importer.assemble(mutated, [])
        self.assertEqual(importer.encoded(before["workload"]), importer.encoded(after["workload"]))
        self.assertNotEqual(before["scorer_inventory"], after["scorer_inventory"])
        self.assertEqual(before["source_mapping"], after["source_mapping"])

    def test_source_order_does_not_change_selection_or_bytes(self):
        self.assertEqual(importer.encoded(importer.assemble(units(), [])),
                         importer.encoded(importer.assemble(list(reversed(units())), [])))

    def test_qasper_original_newlines_preserved_and_figure_mapped(self):
        paper = scientific(1)
        paper["qas"][0]["answers"][0]["answer"]["evidence"] = ["FLOAT SELECTED: Figure 1 caption"]
        unit = importer.qasper({"paper": paper})[0]
        self.assertEqual(unit.labels["question-1"], ("figure-0",))
        self.assertEqual(unit.facts["paragraph-0-0"], "Original paper 1\nevidence.")

    def test_qasper_missing_or_inconsistent_annotations_retained_as_uncertain(self):
        for evidence, unanswerable in [(["absent"], False), ([], False), (["absent"], True)]:
            paper = scientific(1)
            answer = paper["qas"][0]["answers"][0]["answer"]
            answer.update(evidence=evidence, unanswerable=unanswerable)
            unit = importer.qasper({"paper": paper})[0]
            self.assertEqual(unit.uncertain_queries, ("question-1",))
            self.assertEqual(len(importer.public_unit(unit)["tasks"]), 1)

    def test_qasper_exact_match_keeps_all_normalized_containing_facts(self):
        paper = scientific(1)
        paragraphs = ["Alpha findings.", "Discussion: Alpha\nfindings. Followup.", "Unrelated."]
        paper["full_text"][0]["paragraphs"] = paragraphs
        answer = paper["qas"][0]["answers"][0]["answer"]
        answer["evidence"] = [" Alpha findings. "]
        unit = importer.qasper({"paper": paper})[0]
        self.assertEqual(unit.labels["question-1"], ("paragraph-0-0", "paragraph-0-1"))
        self.assertEqual(unit.uncertain_queries, ())
        self.assertEqual([unit.facts[f"paragraph-0-{i}"] for i in range(3)], paragraphs)

    def test_qasper_partial_containment_mapping_retains_unknown_annotation(self):
        paper = scientific(1)
        paper["full_text"][0]["paragraphs"] = ["Alpha findings.", "Discussion: Alpha findings. Followup."]
        paper["qas"][0]["answers"][0]["answer"]["evidence"] = ["Alpha findings.", "Missing evidence."]
        unit = importer.qasper({"paper": paper})[0]
        self.assertEqual(unit.labels["question-1"], ("paragraph-0-0", "paragraph-0-1"))
        self.assertEqual(unit.uncertain_queries, ("question-1",))
        self.assertEqual(len(importer.public_unit(unit)["tasks"]), 1)

    def test_unanswerable_qasper_keeps_question_and_background(self):
        paper = scientific(1)
        paper["qas"][0]["answers"][0]["answer"].update(unanswerable=True, evidence=[])
        unit = importer.qasper({"paper": paper})[0]
        self.assertEqual(unit.labels["question-1"], ())
        self.assertEqual(len(importer.public_unit(unit)["documents"]), 3)
        self.assertEqual(unit.uncertain_queries, ())

    def test_finqa_all_rows_have_same_public_rendering(self):
        entry = financial(1)
        unit = importer.finqa([entry])[0]
        self.assertEqual(json.loads(unit.facts["COMPANY1/2025/page_1.pdf:table_1"]),
                         {"columns": ["Metric", "2025"], "row": ["Revenue1", "1"]})
        changed = copy.deepcopy(entry)
        changed["qa"]["gold_inds"] = {"table_0": "DIFFERENT-LABEL-CANARY"}
        other = importer.finqa([changed])[0]
        self.assertEqual(importer.public_unit(unit), importer.public_unit(other))
        self.assertNotEqual(unit.labels, other.labels)

    def test_finqa_repeated_page_is_one_report_cluster(self):
        first, second = financial(1), financial(1, suffix=1)
        second["qa"]["question"] = "A second question"
        result = importer.finqa([first, second])
        self.assertEqual(len(result), 1)
        self.assertEqual(len(result[0].queries), 2)
        self.assertEqual(len(result[0].facts), 4)
        second["post_text"] = ["Changed page text"]
        with self.assertRaisesRegex(ValueError, "FinqaPageContentDrift"):
            importer.finqa([first, second])

    def test_finqa_unknown_gold_index_and_ragged_table_refused(self):
        bad = financial(1)
        bad["qa"]["gold_inds"] = {"text_9": "arbitrary"}
        with self.assertRaisesRegex(ValueError, "UnmappedFinqaEvidence"):
            importer.finqa([bad])
        bad = financial(1)
        bad["table"][1].append("extra cell")
        with self.assertRaisesRegex(ValueError, "RectangularFinqaTableRequired"):
            importer.finqa([bad])

    def test_conala_alternatives_share_question_without_intent_documents(self):
        first, second = code(1), code(1)
        second["snippet"] = "alternate_function()"
        unit = importer.conala([first, second])[0]
        self.assertEqual(len(unit.queries), 1)
        self.assertEqual(len(next(iter(unit.labels.values()))), 2)
        self.assertTrue(all("Compute" not in row["text"] for row in importer.public_unit(unit)["documents"]))

    def test_duplicate_code_content_merges_inference_clusters(self):
        source = units()
        code_units = [unit for unit in source if unit.domain == "code"]
        last = code_units[-1]
        source[source.index(last)] = replace(last, facts=dict(code_units[0].facts),
                                            labels={key: tuple(code_units[0].facts) for key in last.queries})
        result = importer.assemble(source, [])
        self.assertEqual(result["counts"]["code"]["independent_clusters"], 7)
        validate_tasks(result["scorer_inventory"])

    def test_source_and_exact_content_tuning_overlap_refused(self):
        source = units()
        with self.assertRaisesRegex(ValueError, "TuningSourceUnitOverlap"):
            importer.assemble(source, [source[0]])
        renamed = replace(source[0], key="unrelated-source-identity")
        with self.assertRaisesRegex(ValueError, "TuningTextOverlap"):
            importer.assemble(source, [renamed])

    def test_duplicate_units_and_undersized_domains_refused(self):
        source = units()
        with self.assertRaisesRegex(ValueError, "DuplicateSourceUnit"):
            importer.assemble(source + [source[0]], [])
        with self.assertRaisesRegex(ValueError, "InsufficientIndependentSourceUnits"):
            importer.assemble(source[1:], [])

    def test_bounds_reject_without_truncating_source(self):
        with self.assertRaisesRegex(ValueError, "OriginalBoundedTextRequired"):
            importer.text("x" * (1024**2 + 1))
        with self.assertRaisesRegex(ValueError, "RegisteredSelectionRequired"):
            importer.assemble(units(), [], units_per_domain=7)

    def test_headings_title_and_abstract_use_original_source_text(self):
        paper = scientific(1)
        paper.update(title="Original title", abstract="Original abstract")
        paper["qas"][0]["answers"][0]["answer"]["evidence"] = ["Results", "Original title"]
        unit = importer.qasper({"paper": paper})[0]
        self.assertEqual(set(unit.labels["question-1"]), {"heading-0", "title"})
        self.assertEqual(unit.facts["abstract"], "Original abstract")

    def test_contained_evidence_maps_to_original_whole_fact(self):
        paper = scientific(1)
        paper["qas"][0]["answers"][0]["answer"]["evidence"] = ["paper 1 evidence."]
        unit = importer.qasper({"paper": paper})[0]
        self.assertEqual(unit.labels["question-1"], ("paragraph-0-0",))
        self.assertEqual(unit.facts["paragraph-0-0"], "Original paper 1\nevidence.")

    def test_partial_annotations_not_used_as_complete_gold(self):
        source = units()
        first = source[0]
        source[0] = replace(first, uncertain_queries=tuple(first.queries))
        result = importer.assemble(source, [])
        rows = validate_tasks(result["scorer_inventory"])
        unknown = [row for row in rows.values() if row["expectation"] == "unannotated"]
        self.assertEqual(len(unknown), 1)
        self.assertFalse(unknown[0]["gold"])
        self.assertTrue(result["annotation_review"][0]["mapped_partial_support_ids"])
        self.assertEqual(len(result["workload"]["tasks"]), 24)

    def test_uncertainty_metadata_cannot_change_selector_workload(self):
        source = units()
        before = importer.assemble(source, [])
        after = importer.assemble([replace(unit, uncertain_queries=tuple(unit.queries)) for unit in source], [])
        self.assertEqual(before["workload"], after["workload"])
        self.assertEqual(before["source_mapping"], after["source_mapping"])
        self.assertTrue(all(row["expectation"] == "unannotated" for row in after["scorer_inventory"]["tasks"]))


class NativeDocumentInputTests(unittest.TestCase):
    def test_whitespace_separator_keeps_source_bytes_and_every_question(self):
        source = units()
        first = source[0]
        source[0] = replace(first, facts={**first.facts, "separator": " \t\r\n\u00a0"})
        original = importer.assemble(units(), [])
        result = importer.assemble(source, [])
        self.assertEqual(result["workload"], original["workload"])
        self.assertEqual(result["source_mapping"], original["source_mapping"])
        self.assertEqual(result["counts"], original["counts"])
        fragment = result["non_document_fragments"][0]
        self.assertEqual(fragment["text"], " \t\r\n\u00a0")
        self.assertEqual(fragment["locator"], "separator")
        self.assertEqual(fragment["source_unit"], first.key)
        self.assertEqual(fragment["id"], importer.identity("doc", first.dataset, first.key, "separator"))
        self.assertEqual(len(result["workload"]["tasks"]), 24)
        validate_workload(result["workload"])
        validate_tasks(result["scorer_inventory"])

    def test_meaningful_text_retains_surrounding_whitespace_and_line_endings(self):
        source = units()
        first = source[0]
        body = " \r\nExact original evidence.\r\n\t "
        source[0] = replace(first, facts={**first.facts, "original": body})
        result = importer.assemble(source, [])
        selected = next(doc for doc in result["workload"]["documents"]
                        if doc["id"] == importer.identity("doc", first.dataset, first.key, "original"))
        self.assertEqual(selected["text"], body)
        self.assertEqual(selected["start_line"], 1)
        self.assertFalse(result["non_document_fragments"])

    def test_python_extra_control_whitespace_is_not_silently_removed(self):
        for body in ("\x1c", "\x1d", "\x1e", "\x1f", "\u200b", "\ufeff"):
            with self.subTest(body=repr(body)):
                unit = importer.Unit("conala", "code", "original", {"snippet": body}, {"q": "Query"}, {"q": ("snippet",)})
                public = importer.public_unit(unit)
                self.assertEqual(public["documents"][0]["text"], body)
                self.assertFalse(public["non_document_fragments"])

    def test_native_unicode_whitespace_is_retained_outside_document_inputs(self):
        for body in ("\t\n\r", "\u0085\u00a0\u1680", "\u2000\u200a\u2028\u2029\u202f\u205f\u3000"):
            with self.subTest(body=repr(body)):
                unit = importer.Unit("qasper", "scientific", "original", {"paragraph": body}, {"q": "Query"}, {"q": ()})
                public = importer.public_unit(unit)
                self.assertFalse(public["documents"])
                self.assertEqual(public["non_document_fragments"][0]["text"], body)
                self.assertEqual(len(public["tasks"]), 1)

    def test_annotation_of_unavailable_fragment_is_unknown_not_unanswerable(self):
        source = units()
        first = source[0]
        source[0] = replace(first, facts={**first.facts, "separator": " "},
                            labels={key: ("separator",) for key in first.queries})
        result = importer.assemble(source, [])
        task_id = importer.identity("task", first.dataset, first.key, next(iter(first.queries)))
        scored = next(t for t in result["scorer_inventory"]["tasks"] if t["id"] == task_id)
        self.assertEqual(scored["expectation"], "unannotated")
        self.assertEqual(scored["support_ids"], [])
        self.assertEqual(len(result["workload"]["tasks"]), 24)
        self.assertEqual(result["annotation_review"][0]["unavailable_support_ids"],
                         [importer.identity("doc", first.dataset, first.key, "separator")])
        validate_tasks(result["scorer_inventory"])

    def test_labels_do_not_change_fragment_classification_or_actor_workload(self):
        source = [replace(unit, facts={**unit.facts, "separator": " "}) for unit in units()]
        before = importer.assemble(source, [])
        after = importer.assemble([replace(unit, labels={key: ("separator",) for key in unit.queries})
                                   for unit in source], [])
        self.assertEqual(before["workload"], after["workload"])
        self.assertEqual(before["source_mapping"], after["source_mapping"])
        self.assertEqual(before["non_document_fragments"], after["non_document_fragments"])


class CodeQueryDependenceTests(unittest.TestCase):
    def test_equal_query_text_merges_clusters_without_merging_citations(self):
        source = units()
        code_units = [unit for unit in source if unit.domain == "code"]
        source[source.index(code_units[1])] = replace(code_units[1], queries={key: next(iter(code_units[0].queries.values())) for key in code_units[1].queries})
        result = importer.assemble(source, [])
        rows = [row for row in result["source_mapping"] if row["dataset"] == "conala"]
        by_unit = {row["unit"]: row for row in rows}
        first, second = by_unit[code_units[0].key], by_unit[code_units[1].key]
        self.assertEqual(first["cluster"], second["cluster"])
        self.assertTrue(set(first["document_ids"]).isdisjoint(second["document_ids"]))
        self.assertEqual(result["counts"]["code"]["independent_clusters"], 7)
        self.assertEqual(result["inference_clustering_version"], "code-exact-snippet-or-query.v2")

    def test_annotation_changes_cannot_change_query_dependence_mapping(self):
        source = units()
        before = importer.assemble(source, [])
        after = importer.assemble([replace(unit, labels={key: () for key in unit.labels}) for unit in source], [])
        self.assertEqual(before["source_mapping"], after["source_mapping"])
        self.assertEqual(before["workload"], after["workload"])


class OfflineCompilerTests(unittest.TestCase):
    def setUp(self):
        self.private = tempfile.TemporaryDirectory()
        self.addCleanup(self.private.cleanup)
        self.root = Path(self.private.name).resolve()

    def inputs(self):
        bodies = {"qasper": {f"paper-{i}": scientific(i) for i in range(8)},
                  "finqa": [financial(i) for i in range(8)],
                  "conala": [code(i) for i in range(8)]}
        sources = []
        for dataset, body in bodies.items():
            source = self.root / (dataset + ".json")
            source.write_bytes(importer.encoded(body))
            sources.append(("held-out", dataset, "json", str(source)))
        return sources

    def test_exclusive_compilation_keeps_gold_out_of_runtime_and_unknowns(self):
        sources = self.inputs()
        result = importer.compile_sources(sources, str(self.root / "output"))
        self.assertFalse(result["release_qualified"])
        workload = (self.root / "output/label-blind-workload.json").read_bytes()
        self.assertNotIn(b"CANARY", workload)
        self.assertEqual(len(json.loads(workload)["tasks"]), 24)
        self.assertEqual((self.root / "output").stat().st_mode & 0o777, 0o700)
        self.assertTrue(all(p.stat().st_mode & 0o777 == 0o600 for p in (self.root / "output").iterdir()))
        with self.assertRaisesRegex(ValueError, "ExclusiveCanonicalOutputRequired"):
            importer.compile_sources(sources, str(self.root / "output"))

    def test_cli_output_preserves_blank_fragments_in_separate_private_sidecar(self):
        sources = self.inputs()
        source = Path(sources[0][3])
        papers = json.loads(source.read_bytes())
        papers["paper-0"]["full_text"][0]["paragraphs"].append(" \r\n")
        source.write_bytes(importer.encoded(papers))
        output = self.root / "fragment-output"
        importer.compile_sources(sources, str(output))
        fragments = json.loads((output / "non-document-fragments.json").read_bytes())
        self.assertEqual(fragments["fragments"][0]["text"], " \r\n")
        workload = json.loads((output / "label-blind-workload.json").read_bytes())
        self.assertEqual(len(workload["tasks"]), 24)
        self.assertTrue(all(doc["text"].strip() for doc in workload["documents"]))
        report = json.loads((output / "import-result.json").read_bytes())
        self.assertEqual(report["document_input_profile"], "native-nonwhitespace.v1")
        self.assertNotIn("non_document_fragments", report)
        self.assertEqual((output / "non-document-fragments.json").stat().st_mode & 0o777, 0o600)

    def test_duplicate_keys_and_nonfinite_values_refuse_original_json(self):
        for index, body in enumerate((b'{"a":{"x":1,"x":2}}', b'{"a":NaN}', b'{"a":Infinity}')):
            source = self.root / f"bad-{index}.json"
            source.write_bytes(body)
            with self.assertRaises(ValueError):
                importer.read_source(str(source), "json")

    def test_jsonl_records_have_same_duplicate_key_guards(self):
        source = self.root / "input.jsonl"
        source.write_bytes(b'{"x":1}\n{"x":1,"x":2}\n')
        with self.assertRaisesRegex(ValueError, "DuplicateJSONKey"):
            importer.read_source(str(source), "jsonl")

    def test_symlink_source_and_symlink_parent_output_refuse_without_writes(self):
        sources = self.inputs()
        link = self.root / "alias.json"
        link.symlink_to(self.root / "qasper.json")
        with self.assertRaisesRegex(ValueError, "CanonicalSourceRequired"):
            importer.read_source(str(link), "json")
        parent = self.root / "alias"
        parent.symlink_to(self.root, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "ExclusiveCanonicalOutputRequired"):
            importer.compile_sources(sources, str(parent / "output"))
        self.assertFalse((self.root / "output").exists())

    def test_fd_content_mutation_refuses_after_actual_read(self):
        import os
        source = self.root / "mutating.json"
        source.write_bytes(b'{"x":1}')
        original_read = os.read
        changed = False
        def mutating_read(fd, count):
            nonlocal changed
            body = original_read(fd, count)
            if not changed:
                changed = True
                source.write_bytes(b'{"x":2}')
            return body
        with patch.object(os, "read", side_effect=mutating_read):
            with self.assertRaisesRegex(ValueError, "SourceFDPathDrift"):
                importer.read_source(str(source), "json")

    def test_tuning_overlap_refuses_before_any_output(self):
        sources = self.inputs()
        sources.append(("tuning", "qasper", "json", str(self.root / "qasper.json")))
        with self.assertRaisesRegex(ValueError, "TuningSourceUnitOverlap"):
            importer.compile_sources(sources, str(self.root / "output"))
        self.assertFalse((self.root / "output").exists())

    def test_tuning_exclusion_inventory_records_actual_sources_without_gold(self):
        sources = self.inputs()
        tuning = self.root / "tuning.json"
        paper = scientific(99)
        paper["full_text"][0]["section_name"] = "Tuning-only section 99"
        tuning.write_bytes(importer.encoded({"paper-99": paper}))
        sources.append(("tuning", "qasper", "json", str(tuning)))
        importer.compile_sources(sources, str(self.root / "output"))
        body = (self.root / "output/tuning-exclusions.json").read_bytes()
        inventory = json.loads(body)
        self.assertEqual(len(inventory["tuning_units"]), 1)
        self.assertEqual(len(inventory["source_pins"]), 4)
        self.assertNotIn(b"CANARY", body)
        self.assertFalse(inventory["release_qualified"])

    def test_nonoriginal_format_and_relative_output_refuse_before_publication(self):
        sources = self.inputs()
        with self.assertRaisesRegex(ValueError, "ExclusiveCanonicalOutputRequired"):
            importer.compile_sources(sources, "relative-output")
        sources[0] = ("held-out", "qasper", "jsonl", sources[0][3])
        with self.assertRaisesRegex(ValueError, "OriginalDatasetSchemaRequired"):
            importer.compile_sources(sources, str(self.root / "output"))
        self.assertFalse((self.root / "output").exists())

    def test_cli_consumes_explicit_local_schemas_and_publishes_exclusive_output(self):
        sources = self.inputs()
        argv = ["corpus_importer.py", "--output", str(self.root / "cli-output"), "--units-per-domain", "8"]
        for _, dataset, _, path in sources:
            argv.extend(["--" + dataset, path])
        output = io.StringIO()
        with patch.object(sys, "argv", argv), redirect_stdout(output):
            importer.main()
        result = json.loads(output.getvalue())
        self.assertFalse(result["release_qualified"])
        self.assertEqual(result["counts"]["code"]["tasks"], 8)
        self.assertTrue((self.root / "cli-output/scorer-only-inventory.json").is_file())

    def test_byte_cap_and_empty_input_refuse(self):
        source = self.root / "empty.json"
        source.write_bytes(b'')
        with self.assertRaisesRegex(ValueError, "BoundedRegularSourceRequired"):
            importer.read_source(str(source), "json")
        source.write_bytes(b'{"x":1}')
        with patch.object(importer, "MAX_BYTES", 2):
            with self.assertRaisesRegex(ValueError, "BoundedRegularSourceRequired"):
                importer.read_source(str(source), "json")


if __name__ == "__main__":
    unittest.main()
