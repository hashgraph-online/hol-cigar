"""Prospective source contracts; synthetic files, no SDK/native/pressure runs."""
from __future__ import annotations

from copy import deepcopy
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from typing import Any

import durable_acceptance_controller as controller
import durable_acceptance_protocol as protocol
import durable_acceptance_resources as resources
import durable_acceptance_reduce as reducer
import durable_acceptance_rules as rules
from durable_acceptance import MAX_RUNTIME_FILE, binding, write
from durable_acceptance_fixture import encoded
from durable_update_evidence import DURABILITY, schedule, first_variant
from benchmark_test_executables import kernel_python_executable, node_executable


class ProspectiveRuleTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        source = self.root / 'synthetic-source.py'
        source.write_bytes(b'# synthetic source binding, never executed\n')
        self.sources = [binding(source)]
        plan: dict[str, Any] = {'schema': 'cigar.durable-update-plan.v1', 'id': 'prospective-source-contract', 'purpose': 'acceptance', 'seed': 1501,
            'cohorts': 8, 'document_counts': [100, 1000, 5000, 10000], 'runtimes': ['python', 'node'], 'workloads': ['small-source', 'one-percent'],
            'updates_per_phase': 12, 'warmup_updates': 2, 'min_reads_per_phase': 32, 'durability': dict(DURABILITY), 'environment_sha256': 'f'*64,
            'variants': {variant: {'worker_sha256': str(index)*64, 'sdk_sha256': {'python': 'a'*64, 'node': 'b'*64}, 'store_mode': 'sqlite-checkpoint.v1' if variant == 'reference' else 'sqlite-rows.v1'} for index, variant in enumerate(('reference', 'candidate'), 1)},
            'fixtures': {str(count): 'c'*64 for count in (100, 1000, 5000, 10000)}}
        cases: list[dict[str, Any]] = []
        for position, cell in enumerate(schedule(plan)):
            count, runtime, workload, cohort = cell
            first = first_variant(plan, cell)
            for variant in (first, 'candidate' if first == 'reference' else 'reference'):
                name = f'{position:03d}-{count}-{runtime}-{workload}-{cohort}-{variant}'
                record = write(self.root / (name + '.json'), {'synthetic_case': name})
                cases.append({'name': name, 'pair_position': position, 'variant': variant, 'config': record})
        self.prepared: dict[str, Any] = {'reducer_plan': plan, 'cases': cases, 'sdk_runtime_inventory': {'variants': {}, 'runtimes': {}}}
        self.prepared_binding = write(self.root / 'prepared.json', self.prepared)
        self.manifest: dict[str, Any] = {'schema': rules.EXECUTION_SCHEMA, 'prepared': self.prepared_binding, 'sources': self.sources}
        record, identity = rules.emit_rules(self.root / 'analysis-rules.json', self.prepared_binding, self.prepared, self.sources)
        self.manifest.update(analysis_rules=record, analysis_rules_identity=identity)

    def rebind_mutated_rule(self, body: dict[str, Any]) -> None:
        path = Path(self.manifest['analysis_rules']['path'])
        path.write_bytes(encoded(body))
        self.manifest['analysis_rules'] = binding(path)
        self.manifest['analysis_rules_identity'] = rules.rule_identity(path)

    def execution(self) -> dict[str, Any]:
        return {**self.manifest, 'mode': 'development', 'schedule_profile': rules.PROFILE, 'bindings': write(self.root / 'bindings.json', {}),
            'inventory': self.prepared['sdk_runtime_inventory'], 'host_evidence': write(self.root / 'host.json', {'start_monotonic_ns': 1, 'expiry_monotonic_ns': 2}),
            'artifact_evidence': write(self.root / 'artifact.json', {'start_monotonic_ns': 1, 'expiry_monotonic_ns': 2}), 'observer': {}, 'pressure': {'specification': {'root': str(self.root)}},
            'artifact_volume': {'root': str(self.root)}, 'store_max_database_bytes': 4096, 'environment': {}, 'actor_timeout_seconds': 300, 'guardian_timeout_seconds': 310,
            'cases': [{'prepared_config': item['config'], 'output': str(self.root / f'case-{index:03d}'), 'store_directory': str(self.root / f'store-{index:03d}'), 'pressure_output': str(self.root / f'pressure-{index:03d}')} for index, item in enumerate(self.prepared['cases'])]}

    def test_emitted_canonical_rule_body_is_defensively_independent(self) -> None:
        body = rules.validate_rules(self.manifest, self.prepared)
        self.assertEqual(len(body['ordered_cases']), 256)
        self.assertEqual(Path(self.manifest['analysis_rules']['path']).read_bytes(), encoded(body))
        body['rules']['ack_ratio_maximum'] = 9
        body['source_closure'][0]['sha256'] = '0'*64
        body['original_reducer_plan']['seed'] = 9
        body['prepared_registration']['sha256'] = '0'*64
        self.assertEqual(rules.RULES['ack_ratio_maximum'], .5)
        self.assertEqual(rules.validate_rules(self.manifest, self.prepared)['original_reducer_plan']['seed'], 1501)

    def test_in_memory_policy_drift_cannot_keep_stale_sha_marker(self) -> None:
        original = deepcopy(rules.RULES)
        try:
            rules.RULES['blob_ratio_maximum'] = .9
            with self.assertRaisesRegex(ValueError, 'AnalysisRuleConstantDrift'):
                rules.rule_body(self.prepared_binding, self.prepared, self.sources)
        finally:
            rules.RULES.clear()
            rules.RULES.update(original)

    def test_changed_threshold_inclusion_statistic_and_seed_are_refused(self) -> None:
        original = rules.validate_rules(self.manifest, self.prepared)
        for field, value in (('ack_ratio_maximum', .8), ('nonoverlap_policy', 'discard'), ('blob_statistic', 'median')):
            body = deepcopy(original)
            body['rules'][field] = value
            self.rebind_mutated_rule(body)
            with self.assertRaisesRegex(ValueError, 'ProspectiveRulesContentMismatch'):
                rules.validate_rules(self.manifest, self.prepared)
        body = deepcopy(original)
        body['original_reducer_plan']['seed'] = 1502
        self.rebind_mutated_rule(body)
        with self.assertRaisesRegex(ValueError, 'ProspectiveRulesContentMismatch'):
            rules.validate_rules(self.manifest, self.prepared)

    def test_swapped_unbound_rule_record_and_same_byte_inode_replacement(self) -> None:
        original = deepcopy(self.manifest)
        path = Path(original['analysis_rules']['path'])
        other = self.root / 'other-rule.json'
        other.write_bytes(path.read_bytes())
        self.manifest['analysis_rules'] = binding(other)
        with self.assertRaisesRegex(ValueError, 'ProspectiveRuleIdentityBindingMismatch'):
            rules.validate_rules(self.manifest, self.prepared)
        self.manifest = original
        other.replace(path)
        with self.assertRaisesRegex(ValueError, 'ProspectiveRulesBindingChanged'):
            rules.validate_rules(self.manifest, self.prepared)

    def test_prepared_binding_cached_body_and_source_change_are_refused(self) -> None:
        altered = deepcopy(self.prepared)
        altered['reducer_plan']['seed'] = 1502
        with self.assertRaisesRegex(ValueError, 'ProspectivePreparedContentMismatch'):
            rules.validate_rules(self.manifest, altered)
        source = Path(self.sources[0]['path'])
        source.write_bytes(b'# changed source\n')
        with self.assertRaisesRegex(ValueError, 'ProspectiveSourceBindingChanged'):
            rules.validate_rules(self.manifest, self.prepared)

    def test_prepared_execution_mismatch_and_reordered_pairs_are_refused(self) -> None:
        other = write(self.root / 'other-prepared.json', self.prepared)
        self.manifest['prepared'] = other
        with self.assertRaisesRegex(ValueError, 'ProspectiveRulesContentMismatch'):
            rules.validate_rules(self.manifest, self.prepared)
        altered = deepcopy(self.prepared)
        altered['cases'][0], altered['cases'][1] = altered['cases'][1], altered['cases'][0]
        with self.assertRaisesRegex(ValueError, 'ProspectiveSeededOrderMismatch'):
            rules.rule_body(self.prepared_binding, altered, self.sources)

    def test_rule_identity_aliases_and_noncanonical_json_are_refused(self) -> None:
        identity = deepcopy(self.manifest['analysis_rules_identity'])
        for value in (True, 1, '01', str(2**64), '9'*21):
            self.manifest['analysis_rules_identity'] = {**identity, 'inode': value}
            with self.assertRaisesRegex(ValueError, 'CanonicalProspectiveRuleIdentityRequired'):
                rules.validate_rules(self.manifest, self.prepared)
        self.manifest['analysis_rules_identity'] = identity
        body = rules.validate_rules(self.manifest, self.prepared)
        path = Path(self.manifest['analysis_rules']['path'])
        path.write_text(json.dumps(body, indent=2))
        self.manifest['analysis_rules'] = binding(path)
        self.manifest['analysis_rules_identity'] = rules.rule_identity(path)
        with self.assertRaisesRegex(ValueError, 'ProspectiveRulesContentMismatch'):
            rules.validate_rules(self.manifest, self.prepared)

    def test_actual_offline_constructor_emits_rule_before_registration(self) -> None:
        manifest = self.execution()
        spec = {key: manifest[key] for key in ('mode', 'prepared', 'bindings', 'host_evidence', 'artifact_evidence', 'observer', 'pressure', 'artifact_volume', 'store_max_database_bytes', 'environment')}
        specification = write(self.root / 'specification.json', spec)
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory).resolve() / 'new-registration'
            with patch.object(controller, 'verify_registration', return_value=self.prepared), patch.object(controller, 'inventory', return_value=self.prepared['sdk_runtime_inventory']), patch.object(controller, 'execution_environment'), patch.object(controller, 'runtime_sources', return_value=[Path(self.sources[0]['path'])]):
                result = controller.prepare_execution(Path(specification['path']), output)
            self.assertEqual(result['schema'], rules.EXECUTION_SCHEMA)
            rules.validate_rules(result, self.prepared)
            original = (output / 'analysis-rules.json').read_bytes()
            with self.assertRaises(FileExistsError):
                rules.emit_rules(output / 'analysis-rules.json', self.prepared_binding, self.prepared, self.sources)
            self.assertEqual((output / 'analysis-rules.json').read_bytes(), original)

    def test_parent_refuses_rule_drift_before_live_admission_or_case_effects(self) -> None:
        manifest = self.execution()
        record = write(self.root / 'execution.json', manifest)
        path = Path(self.manifest['analysis_rules']['path'])
        path.write_bytes(b'{}\n')
        with patch.object(controller, 'lease_evidence') as lease, patch.object(controller, 'inventory') as inventory, patch.object(controller, 'run_actor') as actor:
            with self.assertRaisesRegex(ValueError, 'ProspectiveRulesBindingChanged'):
                controller.admit_execution(Path(record['path']))
        lease.assert_not_called()
        inventory.assert_not_called()
        actor.assert_not_called()

    def test_protocol_and_monitor_refuse_before_recipe_or_observer_effects(self) -> None:
        record = write(self.root / 'execution.json', self.execution())
        Path(self.manifest['analysis_rules']['path']).write_bytes(b'{}\n')
        request = {'registered_case': self.prepared['cases'][0]['config']['path'], 'registered_case_binding': self.prepared['cases'][0]['config'], 'index': 0, 'execution_registration': record}
        with patch.object(protocol, 'registered_case') as case:
            with self.assertRaisesRegex(ValueError, 'ProspectiveRulesBindingChanged'):
                protocol.recipe_request(request, mutating=True)
        case.assert_not_called()
        directory = self.root / 'monitor'
        directory.mkdir()
        write(directory / 'monitor-config.json', {'interval_ns': 1000000, 'max_gap_ns': 1000000, 'max_records': 10, 'max_bytes': 1024, 'deadline_ns': 1000000000, 'pressure': {}, 'actor_pid': 1, 'actor_executable': self.sources[0], 'execution_registration': record})
        with patch.object(resources, 'ExecutableObserver') as observer:
            with self.assertRaisesRegex(ValueError, 'ProspectiveRulesBindingChanged'):
                resources.monitor(directory)
        observer.assert_not_called()

    def test_result_marker_and_original_rule_record_checked_before_matrix_adapter(self) -> None:
        record = write(self.root / 'execution.json', self.execution())
        result = {'schema': 'cigar.acceptance-controller-result.v3', 'analysis_rules_sha256': '0'*64, 'analysis_rules': self.manifest['analysis_rules'], 'status': 'requires-independent-reduction', 'cases': [{} for _ in range(256)]}
        result_record = write(self.root / 'result.json', result)
        with patch.object(reducer, 'adapt_case') as adapter:
            with self.assertRaisesRegex(ValueError, 'OriginalRunAnalysisRulesMismatch'):
                reducer.reduce_controller(record, result_record)
            result['analysis_rules_sha256'] = rules.RULES_SHA256
            result['analysis_rules'] = self.prepared_binding
            Path(result_record['path']).write_bytes(encoded(result))
            with self.assertRaisesRegex(ValueError, 'OriginalRunRuleRecordMismatch'):
                reducer.reduce_controller(record, binding(Path(result_record['path'])))
        adapter.assert_not_called()

    def test_historical_v2_is_descriptive_and_live_v3_refuses_unbound(self) -> None:
        manifest = self.execution()
        manifest['schema'] = 'cigar.acceptance-execution-registration.v2'
        del manifest['analysis_rules']
        del manifest['analysis_rules_identity']
        record = write(self.root / 'old-v2.json', manifest)
        replay = reducer.historical_registration(record, self.prepared['cases'][0]['config'])
        self.assertFalse(replay['prospective_rules_bound'])
        self.assertFalse(replay['authenticated'])
        with self.assertRaisesRegex(ValueError, 'ClosedExecutionRegistrationRequired'):
            controller.admit_execution(Path(record['path']))

    def test_sampling_plan_and_closed_rule_case_aliases_are_refused(self) -> None:
        altered = deepcopy(self.prepared)
        altered['reducer_plan']['updates_per_phase'] = 13
        with self.assertRaisesRegex(ValueError, 'ProspectiveSamplingPlanMismatch'):
            rules.rule_body(self.prepared_binding, altered, self.sources)
        altered = deepcopy(self.prepared)
        altered['cases'][0]['pair_position'] = True
        with self.assertRaisesRegex(ValueError, 'ProspectiveSeededOrderMismatch'):
            rules.rule_body(self.prepared_binding, altered, self.sources)

    def test_actual_node_bootstrap_and_controlled_recipe_bind_rules_before_spawn(self) -> None:
        peer = Path(__file__).resolve().parent
        sources = [binding(peer / name) for name in ('durable_acceptance_actor.mjs', 'durable_acceptance_protocol.py', 'durable_acceptance_controller.py', 'durable_acceptance_resources.py', 'durable_acceptance_rules.py')]
        runtime = {'python': {'resolved': binding(Path(kernel_python_executable()), maximum=MAX_RUNTIME_FILE)}, 'node': {'resolved': binding(Path(node_executable()).resolve(), maximum=MAX_RUNTIME_FILE)}}
        self.prepared['sdk_runtime_inventory'] = {'variants': {}, 'runtimes': runtime}
        Path(self.prepared_binding['path']).write_bytes(encoded(self.prepared))
        self.prepared_binding = binding(Path(self.prepared_binding['path']))
        self.sources = sources
        self.manifest.update(prepared=self.prepared_binding, sources=sources)
        self.manifest['analysis_rules'], self.manifest['analysis_rules_identity'] = rules.emit_rules(self.root / 'node-good-rules.json', self.prepared_binding, self.prepared, sources)
        manifest = self.execution()
        good = write(self.root / 'node-good-registration.json', manifest)
        wrong = deepcopy(rules.validate_rules(manifest, self.prepared))
        wrong['rules']['ack_ratio_maximum'] = .9
        wrong['rules_sha256'] = hashlib.sha256(encoded(wrong['rules'])).hexdigest()
        wrong_record = write(self.root / 'node-bad-rules.json', wrong)
        bad_manifest = {**manifest, 'analysis_rules': wrong_record, 'analysis_rules_identity': rules.rule_identity(Path(wrong_record['path']))}
        bad = write(self.root / 'node-bad-registration.json', bad_manifest)
        python = runtime['python']['resolved']
        envelope = {'schema': 'cigar.acceptance-actor-envelope.v2', 'execution_registration': good, 'registered_case': self.prepared['cases'][0]['config']['path'], 'registered_case_binding': self.prepared['cases'][0]['config'], 'output': str(self.root / 'never-created-actor'), 'protocol_sha256': next(item['sha256'] for item in sources if Path(item['path']).name == 'durable_acceptance_protocol.py'), 'snapshot_python': python['path']}
        noncanonical = deepcopy(rules.validate_rules(manifest, self.prepared))
        fixtures = noncanonical['original_reducer_plan']['fixtures']
        noncanonical['original_reducer_plan']['fixtures'] = {key: fixtures[key] for key in ('100', '1000', '5000', '10000')}
        noncanonical_path = self.root / 'node-noncanonical-numeric-keys.json'
        with noncanonical_path.open('xb') as stream:
            stream.write((json.dumps(noncanonical, separators=(',', ':'), ensure_ascii=False) + '\n').encode())
        noncanonical_manifest = {**manifest, 'analysis_rules': binding(noncanonical_path), 'analysis_rules_identity': rules.rule_identity(noncanonical_path)}
        noncanonical_record = write(self.root / 'node-noncanonical-registration.json', noncanonical_manifest)
        data = {'envelope': envelope, 'bad': bad, 'noncanonical': noncanonical_record, 'args': ['--snapshot-bootstrap', python['path'], python['sha256'], str(python['bytes'])]}
        script = '''import {validateBootstrap,ControlledFileBackend} from ACTOR;
import assert from 'node:assert/strict';import {readFileSync} from 'node:fs';
const data=JSON.parse(readFileSync(0,'utf8'));
assert.equal(validateBootstrap(data.envelope,data.args),data.envelope.snapshot_python);
assert.throws(()=>validateBootstrap({...data.envelope,execution_registration:data.bad},data.args),/ProspectiveAnalysisPolicyMismatch/);
assert.throws(()=>validateBootstrap({...data.envelope,execution_registration:data.noncanonical},data.args),/ClosedProspectiveAnalysisRecordRequired/);
const backend=new ControlledFileBackend({registered_case:data.envelope.registered_case,registered_case_binding:data.envelope.registered_case_binding,execution:{execution_registration:data.envelope.execution_registration}},'bound-private-protocol',null,null);
assert.deepEqual(backend.recipeRequest(14),{registered_case:data.envelope.registered_case,registered_case_binding:data.envelope.registered_case_binding,index:14,execution_registration:data.envelope.execution_registration});
console.log('prospective-node-bootstrap-contract: ok');
'''.replace('ACTOR', json.dumps((peer / 'durable_acceptance_actor.mjs').as_uri()))
        result = subprocess.run([node_executable(), '--input-type=module', '-e', script], input=encoded(data), capture_output=True, timeout=15, check=False)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertEqual(result.stdout, b'prospective-node-bootstrap-contract: ok\n')
        self.assertFalse(Path(envelope['output']).exists())


if __name__ == '__main__':
    unittest.main()
