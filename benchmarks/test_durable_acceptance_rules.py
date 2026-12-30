"""Prospective source contracts; synthetic files, no SDK/native/pressure runs."""
from __future__ import annotations

from copy import deepcopy
import ctypes
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import time
import tempfile
import unittest
from unittest.mock import Mock, patch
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


class FreshHostBootIdentityTests(unittest.TestCase):
    UUID = 'D30D0A5F-FDF8-4DFF-B1BC-10D7D21EF689'

    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.sequence = 0
        self.isolation = write(self.root / 'isolation.json', {'synthetic': True})
        self.publisher = write(self.root / 'publisher.json', {'synthetic': True})
        self.inventory: dict[str, Any] = {'variants': {}}
        self.artifacts = {'schema': 'cigar.artifact-admission-lease.v1', 'platform': 'darwin', 'worker_bindings': {}, 'sdk_inventory_sha256': hashlib.sha256(encoded(self.inventory)).hexdigest(), 'start_monotonic_ns': 10, 'expiry_monotonic_ns': 100, 'publisher_evidence': self.publisher}

    def host(self) -> dict[str, Any]:
        with patch.object(sys, 'platform', 'darwin'), patch.object(controller, 'darwin_boot_session_uuid', return_value=self.UUID):
            return controller.fresh_host_observation(self.isolation, 10, 100)

    def manifest(self, host: dict[str, Any]) -> dict[str, Any]:
        self.sequence += 1
        return {'host_evidence': write(self.root / f'host-{self.sequence}.json', host), 'artifact_evidence': write(self.root / f'artifacts-{self.sequence}.json', self.artifacts), 'inventory': self.inventory, 'mode': 'development'}

    def fake_kernel(self, body: bytes, *, result: int = 0, size: int | None = None, error: int = 0) -> Mock:
        def getter(name: bytes, buffer: Any, length: Any, new: Any, count: int) -> int:
            self.assertEqual((name, new, count), (b'kern.bootsessionuuid', None, 0))
            self.assertEqual(length._obj.value, 37)
            ctypes.memmove(buffer, body, min(len(body), 37))
            length._obj.value = len(body) if size is None else size
            ctypes.set_errno(error)
            return result
        library = Mock()
        library.sysctlbyname.side_effect = getter
        return library

    def test_fresh_uuid_identity_ignores_mutated_calendar_boot_datum(self) -> None:
        legacy_a = hashlib.sha256(encoded(['darwin', 1790554202, 1])).hexdigest()
        legacy_b = hashlib.sha256(encoded(['darwin', 1790554202, 36846])).hexdigest()
        self.assertNotEqual(legacy_a, legacy_b)
        with patch.object(controller, 'darwin_boot_session_uuid', side_effect=[self.UUID, self.UUID]) as getter:
            self.assertEqual(controller.stable_darwin_boot_identity(), controller.stable_darwin_boot_identity())
        self.assertEqual(getter.call_count, 2)

    def test_kernel_getter_requires_exact_canonical_fresh_uuid(self) -> None:
        library = self.fake_kernel(self.UUID.encode() + b'\0')
        with patch.object(sys, 'platform', 'darwin'), patch('ctypes.CDLL', return_value=library):
            self.assertEqual(controller.darwin_boot_session_uuid(), self.UUID)
        library.sysctlbyname.assert_called_once()

    def test_kernel_error_and_short_size_refuse_without_fallback(self) -> None:
        for result, size in ((-1, 37), (0, 0), (0, 36), (0, 38)):
            with self.subTest(result=result, size=size), patch.object(sys, 'platform', 'darwin'), patch('ctypes.CDLL', return_value=self.fake_kernel(self.UUID.encode() + b'\0', result=result, size=size)), patch.object(controller, 'boot_identity') as legacy:
                with self.assertRaisesRegex(ValueError, '^HostBootSessionUnavailable$'):
                    controller.darwin_boot_session_uuid()
                legacy.assert_not_called()

    def test_malformed_uuid_and_missing_nul_refuse(self) -> None:
        for raw in (self.UUID.lower().encode() + b'\0', b'0' * 36 + b'\0', b'00000000-0000-0000-0000-000000000000\0', self.UUID.encode() + b'X', b'\xff' * 36 + b'\0'):
            with self.subTest(raw=raw), patch.object(sys, 'platform', 'darwin'), patch('ctypes.CDLL', return_value=self.fake_kernel(raw)):
                with self.assertRaisesRegex(ValueError, '^HostBootSessionMalformed$'):
                    controller.darwin_boot_session_uuid()

    def test_new_factory_versions_only_fresh_darwin_receipt(self) -> None:
        host = self.host()
        self.assertEqual(host['schema'], 'cigar.isolated-host-observation.v2')
        self.assertEqual(host['boot_identity_kind'], 'darwin-kern.bootsessionuuid.v1')
        self.assertEqual((host['start_monotonic_ns'], host['expiry_monotonic_ns']), (10, 100))
        self.isolation['sha256'] = '0' * 64
        self.assertNotEqual(host['isolation_evidence'], self.isolation)

    def test_factory_refuses_bad_window_and_isolation_binding(self) -> None:
        for start, expiry in ((100, 100), (101, 100), (0, 100), (True, 100)):
            with self.subTest(start=start, expiry=expiry), patch.object(controller, 'stable_darwin_boot_identity') as getter:
                with self.assertRaisesRegex(ValueError, '^HostObservationWindowRequired$'):
                    controller.fresh_host_observation(self.isolation, start, expiry)
                getter.assert_not_called()
        with self.assertRaises(ValueError):
            controller.fresh_host_observation({'path': 'not-a-binding'}, 10, 100)

    def test_v2_lease_preserves_authentication_and_expiry_boundaries(self) -> None:
        host = self.host()
        manifest = self.manifest(host)
        authentication = Mock(return_value=True)
        with patch.object(sys, 'platform', 'darwin'), patch.object(controller, 'darwin_boot_session_uuid', return_value=self.UUID), patch.object(time, 'monotonic_ns', return_value=50):
            self.assertTrue(controller.lease_evidence(manifest, authentication))
        authentication.assert_called_once_with(host, self.artifacts)

    def test_legacy_v1_refuses_original_epoch_drift_even_with_same_uuid(self) -> None:
        host = self.host()
        host.pop('boot_identity_kind')
        host.update(schema='cigar.isolated-host-observation.v1', boot_identity='a' * 64)
        manifest = self.manifest(host)
        with patch.object(sys, 'platform', 'darwin'), patch.object(controller, 'boot_identity', return_value='b' * 64), patch.object(controller, 'stable_darwin_boot_identity') as stable:
            with self.assertRaisesRegex(ValueError, '^RegisteredHostEpochMismatch$'):
                controller.lease_evidence(manifest)
            stable.assert_not_called()

    def test_legacy_v1_valid_identity_still_uses_only_original_getter(self) -> None:
        host = self.host()
        host.pop('boot_identity_kind')
        host.update(schema='cigar.isolated-host-observation.v1', boot_identity='a' * 64)
        manifest = self.manifest(host)
        with patch.object(sys, 'platform', 'darwin'), patch.object(controller, 'boot_identity', return_value='a' * 64), patch.object(controller, 'stable_darwin_boot_identity') as stable, patch.object(time, 'monotonic_ns', return_value=50):
            self.assertFalse(controller.lease_evidence(manifest))
            stable.assert_not_called()

    def test_v2_schema_kind_or_identity_cannot_fall_back_to_legacy(self) -> None:
        original = self.host()
        for changes in ({'boot_identity_kind': 'legacy'}, {'schema': 'cigar.isolated-host-observation.v3'}, {'boot_identity': 'a' * 64}):
            with self.subTest(changes=changes):
                host = {**original, **changes}
                manifest = self.manifest(host)
                with patch.object(sys, 'platform', 'darwin'), patch.object(controller, 'darwin_boot_session_uuid', return_value=self.UUID), patch.object(controller, 'boot_identity') as legacy:
                    with self.assertRaises(ValueError):
                        controller.lease_evidence(manifest)
                    legacy.assert_not_called()

    def test_v2_closed_record_refuses_missing_kind_or_added_field(self) -> None:
        for remove, extra in ((True, False), (False, True)):
            host = self.host()
            if remove:
                host.pop('boot_identity_kind')
            if extra:
                host['legacy_boot_time'] = 1
            manifest = self.manifest(host)
            with patch.object(sys, 'platform', 'darwin'), self.assertRaisesRegex(ValueError, '^ClosedHostObservationRequired$'):
                controller.lease_evidence(manifest)

    def test_new_session_refuses_freshly_on_second_validation(self) -> None:
        manifest = self.manifest(self.host())
        other = 'A30D0A5F-FDF8-4DFF-B1BC-10D7D21EF689'
        with patch.object(sys, 'platform', 'darwin'), patch.object(controller, 'darwin_boot_session_uuid', side_effect=[self.UUID, other]) as getter, patch.object(time, 'monotonic_ns', return_value=50):
            self.assertFalse(controller.lease_evidence(manifest))
            with self.assertRaisesRegex(ValueError, '^RegisteredHostEpochMismatch$'):
                controller.lease_evidence(manifest)
        self.assertEqual(getter.call_count, 2)

    def test_uuid_unavailable_never_reaches_authentication(self) -> None:
        manifest = self.manifest(self.host())
        authentication = Mock()
        with patch.object(sys, 'platform', 'darwin'), patch.object(controller, 'darwin_boot_session_uuid', side_effect=ValueError('HostBootSessionUnavailable')):
            with self.assertRaisesRegex(ValueError, '^HostBootSessionUnavailable$'):
                controller.lease_evidence(manifest, authentication)
        authentication.assert_not_called()

    def test_host_expiry_and_future_start_are_still_refused(self) -> None:
        for now in (9, 100, 101):
            manifest = self.manifest(self.host())
            with self.subTest(now=now), patch.object(sys, 'platform', 'darwin'), patch.object(controller, 'darwin_boot_session_uuid', return_value=self.UUID), patch.object(time, 'monotonic_ns', return_value=now), self.assertRaisesRegex(ValueError, '^HostObservationExpired$'):
                controller.lease_evidence(manifest)

    def test_registered_host_bytes_cannot_be_mutated_in_place(self) -> None:
        manifest = self.manifest(self.host())
        Path(manifest['host_evidence']['path']).write_bytes(b'{}\n')
        with self.assertRaisesRegex(ValueError, '^ExecutionEvidenceBindingMismatch$'):
            controller.lease_evidence(manifest)

    def test_artifact_lease_expiry_and_registered_inventory_remain_required(self) -> None:
        for key, value, code in (('expiry_monotonic_ns', 50, 'ArtifactAdmissionLeaseExpired'), ('sdk_inventory_sha256', 'a' * 64, 'ArtifactAdmissionIdentityMismatch')):
            self.artifacts[key] = value
            manifest = self.manifest(self.host())
            with self.subTest(key=key), patch.object(sys, 'platform', 'darwin'), patch.object(controller, 'darwin_boot_session_uuid', return_value=self.UUID), patch.object(time, 'monotonic_ns', return_value=50), self.assertRaisesRegex(ValueError, '^' + code + '$'):
                controller.lease_evidence(manifest)
            self.artifacts['expiry_monotonic_ns'] = 100

    def test_linux_fresh_factory_preserves_original_v1_identity(self) -> None:
        with patch.object(sys, 'platform', 'linux'), patch.object(controller, 'boot_identity', return_value='a' * 64) as legacy, patch.object(controller, 'stable_darwin_boot_identity') as stable:
            host = controller.fresh_host_observation(self.isolation, 10, 100)
        self.assertEqual(host['schema'], 'cigar.isolated-host-observation.v1')
        self.assertNotIn('boot_identity_kind', host)
        self.assertEqual(host['boot_identity'], 'a' * 64)
        legacy.assert_called_once()
        stable.assert_not_called()

    def test_v2_darwin_receipt_is_not_admitted_on_linux(self) -> None:
        manifest = self.manifest(self.host())
        with patch.object(sys, 'platform', 'linux'), patch.object(controller, 'stable_darwin_boot_identity') as getter, self.assertRaisesRegex(ValueError, '^RegisteredHostEpochMismatch$'):
            controller.lease_evidence(manifest)
        getter.assert_not_called()

    def test_acceptance_requires_independent_authentication_unchanged(self) -> None:
        manifest = self.manifest(self.host())
        manifest['mode'] = 'acceptance'
        with patch.object(sys, 'platform', 'darwin'), patch.object(controller, 'darwin_boot_session_uuid', return_value=self.UUID), patch.object(time, 'monotonic_ns', return_value=50):
            with self.assertRaisesRegex(ValueError, '^AcceptanceAuthenticationUnavailable$'):
                controller.lease_evidence(manifest)
            self.assertTrue(controller.lease_evidence(manifest, lambda _host, _artifacts: True))

    def test_platform_and_machine_mismatch_refuse_before_getter_or_authentication(self) -> None:
        for changes in ({'platform': 'linux'}, {'machine': 'synthetic-other-machine'}):
            manifest = self.manifest({**self.host(), **changes})
            authentication = Mock()
            with patch.object(sys, 'platform', 'darwin'), patch.object(controller, 'stable_darwin_boot_identity') as getter, self.assertRaisesRegex(ValueError, '^RegisteredHostEpochMismatch$'):
                controller.lease_evidence(manifest, authentication)
            getter.assert_not_called()
            authentication.assert_not_called()

    def test_isolation_evidence_drift_refuses_before_authentication(self) -> None:
        manifest = self.manifest(self.host())
        Path(self.isolation['path']).write_bytes(b'{}\n')
        authentication = Mock()
        with patch.object(sys, 'platform', 'darwin'), patch.object(controller, 'darwin_boot_session_uuid', return_value=self.UUID), patch.object(time, 'monotonic_ns', return_value=50), self.assertRaisesRegex(ValueError, '^ExecutionEvidenceBindingMismatch$'):
            controller.lease_evidence(manifest, authentication)
        authentication.assert_not_called()

    def test_actual_legacy_getter_preserves_original_calendar_formula(self) -> None:
        class Timeval(ctypes.Structure):
            _fields_ = [('seconds', ctypes.c_long), ('microseconds', ctypes.c_int)]
        def getter(name: bytes, buffer: Any, length: Any, new: Any, count: int) -> int:
            self.assertEqual((name, new, count), (b'kern.boottime', None, 0))
            value = Timeval(1790554202, 36846)
            ctypes.memmove(buffer, ctypes.byref(value), ctypes.sizeof(value))
            length._obj.value = ctypes.sizeof(value)
            return 0
        library = Mock()
        library.sysctlbyname.side_effect = getter
        with patch.object(sys, 'platform', 'darwin'), patch('ctypes.CDLL', return_value=library), patch.object(controller, 'stable_darwin_boot_identity') as stable:
            self.assertEqual(controller.boot_identity(), hashlib.sha256(encoded(['darwin', 1790554202, 36846])).hexdigest())
        stable.assert_not_called()

    def test_new_getter_errno_and_library_error_fail_closed(self) -> None:
        with patch.object(sys, 'platform', 'darwin'), patch('ctypes.CDLL', return_value=self.fake_kernel(self.UUID.encode() + b'\0', error=22)), self.assertRaisesRegex(ValueError, '^HostBootSessionUnavailable$'):
            controller.darwin_boot_session_uuid()
        with patch.object(sys, 'platform', 'darwin'), patch('ctypes.CDLL', side_effect=OSError('synthetic-unavailable')), self.assertRaisesRegex(ValueError, '^HostBootSessionUnavailable$'):
            controller.darwin_boot_session_uuid()

    def test_new_getter_never_observes_other_platform(self) -> None:
        with patch.object(sys, 'platform', 'linux'), patch('ctypes.CDLL') as library, self.assertRaisesRegex(ValueError, '^DarwinBootSessionPlatformRequired$'):
            controller.darwin_boot_session_uuid()
        library.assert_not_called()

    def host_specification(self) -> Path:
        record = write(self.root / 'host-specification.json', {'schema': 'cigar.host-observation-specification.v1', 'isolation_evidence': self.isolation, 'start_monotonic_ns': 10, 'expiry_monotonic_ns': 100})
        return Path(record['path'])

    def test_fresh_producer_publishes_v2_exclusively_without_changing_old_receipt(self) -> None:
        specification = self.host_specification()
        output = self.root / 'new-host.json'
        with patch.object(sys, 'platform', 'darwin'), patch.object(controller, 'darwin_boot_session_uuid', return_value=self.UUID), patch.object(time, 'monotonic_ns', return_value=50):
            host = controller.prepare_host_observation(specification, output)
            original = output.read_bytes()
            self.assertEqual(host['schema'], 'cigar.isolated-host-observation.v2')
            self.assertEqual(json.loads(original), host)
            with self.assertRaises(FileExistsError):
                controller.prepare_host_observation(specification, output)
        self.assertEqual(output.read_bytes(), original)
        for clocks in ([100], [9], [50, 100]):
            refused = self.root / ('expired-' + '-'.join(map(str, clocks)) + '.json')
            with self.subTest(clocks=clocks), patch.object(sys, 'platform', 'darwin'), patch.object(controller, 'darwin_boot_session_uuid', return_value=self.UUID), patch.object(time, 'monotonic_ns', side_effect=clocks), self.assertRaisesRegex(ValueError, '^HostObservationExpired$'):
                controller.prepare_host_observation(specification, refused)
            self.assertFalse(refused.exists())

    def test_fresh_producer_refuses_mutated_isolation_before_kernel_or_output(self) -> None:
        specification = self.host_specification()
        Path(self.isolation['path']).write_bytes(b'{}\n')
        output = self.root / 'never-host.json'
        with patch.object(controller, 'darwin_boot_session_uuid') as getter, self.assertRaisesRegex(ValueError, '^ExecutionEvidenceBindingMismatch$'):
            controller.prepare_host_observation(specification, output)
        getter.assert_not_called()
        self.assertFalse(output.exists())

    def test_fresh_producer_refuses_unknown_specification_without_output(self) -> None:
        record = write(self.root / 'unknown-specification.json', {'schema': 'cigar.host-observation-specification.v2', 'isolation_evidence': self.isolation, 'start_monotonic_ns': 10, 'expiry_monotonic_ns': 100})
        output = self.root / 'never-host.json'
        with patch.object(controller, 'darwin_boot_session_uuid') as getter, self.assertRaisesRegex(ValueError, '^HostObservationSpecificationRequired$'):
            controller.prepare_host_observation(Path(record['path']), output)
        getter.assert_not_called()
        self.assertFalse(output.exists())
        specification = self.host_specification()
        link = self.root / 'linked-output-parent'
        link.symlink_to(self.root, target_is_directory=True)
        occupied = self.root / 'occupied-host.json'
        occupied.write_bytes(b'original-owned-fixture\n')
        for target in (Path('relative-host.json'), link / 'never-host.json', occupied):
            with self.subTest(target=target), patch.object(controller, 'darwin_boot_session_uuid') as getter:
                with self.assertRaises((ValueError, FileExistsError)):
                    controller.prepare_host_observation(specification, target)
                getter.assert_not_called()
        self.assertEqual(occupied.read_bytes(), b'original-owned-fixture\n')
        self.assertFalse((self.root / 'never-host.json').exists())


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
