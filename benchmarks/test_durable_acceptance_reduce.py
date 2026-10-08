"""Focused synthetic offline reducer contracts; no SDK/native/performance runs."""
from __future__ import annotations

from copy import deepcopy
from dataclasses import replace
from pathlib import Path
import hashlib
import json
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import durable_acceptance_controller as controller
import durable_acceptance_actor as actor
import durable_acceptance_reduce as reducer
import durable_acceptance_trust as trust
from durable_acceptance import binding
from durable_acceptance_fixture import encoded, corpus, recipe
from durable_logical_write_evidence import load_copy
import test_store_state_evidence as closed_fixture
from benchmark_test_executables import node_executable


def observations():
    updates = [{"index": index, "phase": "warmup" if index < 2 else ("steady", "maintenance", "pressure")[(index - 2) // 12],
                "outcome": "ok", "started_ns": str(1000 + index * 100), "finished_ns": str(1050 + index * 100)} for index in range(38)]
    reads = [{"update_index": index, "status": "ok", "started_ns": str(1001 + index * 100), "finished_ns": str(1040 + index * 100),
              "overlaps_primary": True, "sampling_class": "measured-overlap", "reader_index": reader} for index in range(2, 38) for reader in range(4)]
    return updates, reads


def trust_request():
    record = {"path": "/registered/fixture", "bytes": 12, "sha256": "a" * 64}
    return {"schema": "cigar.child-authentication-request.v1", "registration": dict(record), "host_evidence": dict(record), "artifact_evidence": dict(record),
            "executable": dict(record), "platform": "darwin", "boot_identity": "recorded-boot", "child_role": "actor", "child_pid": 12,
            "child_birth_id": "b" * 64, "sdk_inventory_sha256": "c" * 64, "started_ns": 100, "expiry_ns": 200}


def resource_fixture(root, *, missing=False, omit_end=False):
    resources = root/'resources'
    resources.mkdir()
    executables = root.parent/'executables'
    executables.mkdir()
    for name in ('host', 'worker'):
        (executables/name).write_bytes(name.encode())
    host, worker = binding(executables/'host'), binding(executables/'worker')
    command = [host['path']]
    birth = {'schema': 'cigar.durable-guardian-birth.v1', 'supervisor_pid': 1, 'actor_pid': 2, 'launch_group': 1, 'command_sha256': hashlib.sha256(encoded({'command': command})).hexdigest(), 'actor_private_session': False}
    terminal = {'schema': 'cigar.durable-guardian-terminal.v1', 'supervisor_pid': 1, 'actor_pid': 2, 'returncode': 0, 'birth_sha256': hashlib.sha256(encoded(birth)).hexdigest(), 'actor_reaped': True}
    (root/'guardian-birth.json').write_bytes(encoded(birth))
    (root/'guardian-terminal.json').write_bytes(encoded(terminal))
    owned = {'command': command, 'supervisor_pid': 1, 'actor_pid': 2, 'actor_returncode': 0, 'supervisor_returncode': -9, 'group_signal_sent': True, 'cleanup_complete': True, 'cleanup_errors': [], 'primary_error': None, 'reader_complete': True, 'writer_complete': True, 'outputs_stable_at_finalize': True, 'actor_terminal_before_cleanup': True, 'supervisor_alive_before_cleanup': True, 'actor_birth': birth, 'actor_terminal': terminal}
    identities = {}
    records = []
    peaks = {}
    now = 100
    def append(item, same=False):
        nonlocal now
        if not same:
            now += 1
        records.append({'sequence': len(records), 'monotonic_ns': str(now), **item})
    def start(role, pid, executable):
        value = {'pid': pid, 'birth_id': f'{pid:064x}', 'rss_bytes': 10, 'executable': executable, 'observation_started_ns': '90', 'observation_finished_ns': '91', 'after_exec_attempts': 1, 'after_exec_wait_bound_ns': 200000000}
        identities[role] = value
        peaks[role] = 10
        append({'kind': 'start', 'role': role, **value})
        return value
    actor = start('actor', 2, host)
    monitor = start('resource-monitor', 3, host)
    for role, pid in (('native-initial', 4), ('native-maintenance', 5), ('native-final', 6), ('protocol-0', 7)):
        start(role, pid, worker if role.startswith('native-') else host)
        sample = {key: {key2: item[key2] for key2 in ('pid', 'birth_id')} | {'rss_bytes': 20} for key, item in identities.items()}
        for key in sample:
            peaks[key] = 20
        append({'kind': 'sample', 'processes': sample})
        append({'kind': 'closing', 'role': role, 'pid': pid, 'terminal': False})
        if missing and role == 'native-initial':
            append({'kind': 'closing-missing-observation', 'role': role, 'terminal': False, 'error_class': 'ProcessLookupError'})
            append({'kind': 'sample', 'processes': {key: item for key, item in sample.items() if key != role}}, same=True)
        append({'kind': 'terminal', 'role': role, 'pid': pid, 'birth_id': identities[role]['birth_id'], 'returncode': 0 if role.startswith('protocol-') else -9})
        del identities[role]
    if not omit_end:
        for role in ('actor', 'resource-monitor'):
            append({'kind': 'coverage-ended', 'role': role})
    body = b''.join(encoded(item) for item in records)
    (resources/'samples.jsonl').write_bytes(body)
    (resources/'monitor-result.json').write_bytes(encoded({'complete': True, 'failure': None, 'primary_error_class': None, 'journal_failure': None, 'journal_sha256': hashlib.sha256(body).hexdigest(), 'records': len(records), 'sampled_peak_rss_bytes': peaks, 'sampled_total_peak_rss_bytes': 60}))
    raw = {'resources': {'ready': {'actor': actor, 'monitor': monitor}, 'monitor_terminal': {'pid': 3, 'returncode': 0}}}
    return raw, owned, host, worker


class AcceptanceReductionTests(unittest.TestCase):
    def test_cli_preserves_saved_failure_and_exits_nonzero(self):
        raw = {"status": "error", "primary_error_class": "ValueError", "inputs_stable": True}
        with patch.object(controller, "run_execution", return_value=raw) as run:
            with self.assertRaises(SystemExit) as raised:
                controller.execute_development_cli(Path('/registration'), Path('/output'))
        self.assertEqual(raised.exception.code, 1)
        self.assertEqual(raw['primary_error_class'], 'ValueError')
        run.assert_called_once_with(Path('/registration'), Path('/output'))

    def test_cli_completed_description_is_zero_without_acceptance(self):
        for raw, code in (({"status": "requires-independent-reduction", "inputs_stable": True}, 0),
                          ({"status": "requires-independent-reduction", "inputs_stable": False}, 1),
                          ({"status": "pending", "inputs_stable": True}, 1),
                          ({"status": "requires-independent-reduction", "inputs_stable": 1}, 1)):
            with patch.object(controller, 'run_execution', return_value=raw):
                with self.assertRaises(SystemExit) as raised:
                    controller.execute_development_cli(Path('/registration'), Path('/output'))
            self.assertEqual(raised.exception.code, code)

    def test_canonical_timestamps_refuse_bool_float_and_alias(self):
        self.assertEqual(reducer.stamp('123'), 123)
        for value in (True, 123, 123.0, '0123', '-1', '1.0', '١٢٣', str(2**63)):
            with self.assertRaisesRegex(ValueError, 'CanonicalMonotonicStampRequired'):
                reducer.stamp(value)

    def test_all_started_read_errors_are_retained_as_failure(self):
        updates, reads = observations()
        for status in ('error', 'unknown'):
            damaged = deepcopy(reads)
            damaged[-1]['status'] = status
            with self.assertRaisesRegex(ValueError, 'EveryStartedReadMustSucceed'):
                reducer.read_policy(updates, damaged)
        self.assertEqual(len(reads), 144)

    def test_nonoverlap_is_supplemental_not_silently_deleted(self):
        updates, reads = observations()
        reads[0].update(started_ns='1251', finished_ns='1260', overlaps_primary=False, sampling_class='nonoverlap-supplemental')
        included, supplemental = reducer.read_policy(updates, reads)
        self.assertEqual((len(included), len(supplemental)), (143, 1))
        reads[0]['sampling_class'] = 'measured-overlap'
        with self.assertRaisesRegex(ValueError, 'RawReadInclusionMismatch'):
            reducer.read_policy(updates, reads)

    def test_overlap_minimum_and_four_readers_are_actual(self):
        updates, reads = observations()
        for record in reads[:17]:
            index = record['update_index']
            record.update(started_ns=str(1051 + index * 100), finished_ns=str(1060 + index * 100), overlaps_primary=False, sampling_class='nonoverlap-supplemental')
        with self.assertRaisesRegex(ValueError, 'ActualPhaseOverlapMinimumRequired'):
            reducer.read_policy(updates, reads)
        _, reads = observations()
        reads[-1]['update_index'] = 36
        with self.assertRaisesRegex(ValueError, 'FourDistinctReaderSlotsRequired'):
            reducer.read_policy(updates, reads)

    def test_duplicate_bridge_real_copies_keep_semantics_not_paths(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            paths = [root/'ack.sqlite', root/'bridge.sqlite']
            for path in paths:
                closed_fixture.create(path, closed_fixture.fixture(), 3)
            before, duplicate = [load_copy(path, closed_fixture.expectation(), closed_copy=True) for path in paths]
            self.assertNotEqual(before.path, duplicate.path)
            reducer.duplicate_bridge(before, duplicate)
            for changed in (replace(duplicate, head='f'*64), replace(duplicate, epoch='f'*64), replace(duplicate, event_blob=b'forged'), replace(duplicate, main_blob=b'forged'), replace(duplicate, sources={}), replace(duplicate, expectation_blob=b'forged')):
                with self.assertRaisesRegex(ValueError, 'MaintenanceDuplicatePayloadMismatch'):
                    reducer.duplicate_bridge(before, changed)

    def test_resource_executable_role_uses_runtime_cap_only(self):
        record = {'path': '/registered/node', 'bytes': 244989616, 'sha256': 'a'*64}
        with patch.object(reducer, 'binding', return_value=record) as observed:
            reducer.verify_executable(record)
        observed.assert_called_once_with(Path('/registered/node'), maximum=reducer.MAX_RUNTIME_FILE)
        self.assertEqual(reducer.MAX_RUNTIME_FILE, 512*1024*1024)

    def test_executable_binding_refuses_schema_size_and_hash_aliases_before_io(self):
        admitted = {'path': '/registered/node', 'bytes': 244989616, 'sha256': 'a'*64}
        invalid = [{**admitted, 'unexpected': True}, {key: value for key, value in admitted.items() if key != 'sha256'}]
        invalid += [{**admitted, 'bytes': size} for size in (True, 1.0, -1, 512*1024*1024+1)]
        invalid += [{**admitted, 'sha256': value} for value in (True, 'A'*64, 'a'*63)]
        invalid += [{**admitted, 'path': value} for value in (True, 'relative/node', '')]
        with patch.object(reducer, 'binding') as observed:
            for record in invalid:
                with self.assertRaisesRegex(ValueError, 'StrictExecutableBindingRequired'):
                    reducer.verify_executable(record)
        observed.assert_not_called()

    def test_actual_sized_node_trust_request_reaches_unavailable_provider(self):
        request = trust_request()
        request['executable'] = {'path': '/registered/node', 'bytes': 244989616, 'sha256': 'd'*64}
        admitted = trust.verification_request(request)
        self.assertEqual(admitted['executable'], request['executable'])
        with self.assertRaisesRegex(ValueError, 'ReviewedCrossProcessTrustProviderUnavailable'):
            trust.authenticate_child(request)
        request['registration']['bytes'] = 128*1024*1024+1
        with self.assertRaisesRegex(ValueError, 'StrictFileBindingRequired'):
            trust.verification_request(request)

    def test_trust_executable_primitive_refuses_aliases_without_io(self):
        request = trust_request()
        original = request['executable']
        invalid = [{**original, 'bytes': value} for value in (True, 1.0, -1, 512*1024*1024+1)]
        invalid += [{**original, 'extra': True}, {**original, 'sha256': 'A'*64}, {**original, 'path': 'relative/node'}]
        with patch.object(Path, 'open', side_effect=AssertionError('NoExecutableIoPermitted')) as opened:
            for record in invalid:
                request['executable'] = record
                with self.assertRaisesRegex(ValueError, 'StrictExecutableBindingRequired'):
                    trust.verification_request(request)
        opened.assert_not_called()

    def test_bound_record_reloads_changed_file(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory).resolve()/'record.json'
            path.write_bytes(encoded({'value': 1}))
            record = binding(path)
            self.assertEqual(reducer.bound_record(record, 100), {'value': 1})
            path.write_bytes(encoded({'value': 2}))
            with self.assertRaisesRegex(ValueError, 'RawEvidenceChanged'):
                reducer.bound_record(record, 100)

    def test_unregistered_credential_like_case_file_is_not_opened(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            (root/'credentials.json').write_bytes(b'not-read')
            with patch.object(reducer, 'file_identity') as identity:
                with self.assertRaisesRegex(ValueError, 'UnregisteredRawArtifactRefused'):
                    reducer.evidence_inventory(root)
            identity.assert_not_called()

    def test_case_symlink_refused_before_hash(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            outside = root/'outside'
            outside.write_bytes(b'x')
            case = root/'case'
            case.mkdir()
            (case/'raw.json').symlink_to(outside)
            with patch.object(reducer, 'file_identity') as identity:
                with self.assertRaisesRegex(ValueError, 'RawEvidenceSymlinkRefused'):
                    reducer.evidence_inventory(case)
            identity.assert_not_called()

    def test_pressure_fixture_requires_real_allocated_not_sparse_size(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            resources = root/'resources'
            resources.mkdir()
            updates, _ = observations()
            spec = {'max_samples': 100, 'capacity_min_bytes': 10000, 'capacity_max_bytes': 10000, 'reserve_bytes': 100, 'remaining_growth_bytes': 100, 'allocation_bytes': 1000, 'available_min_bytes': 1000, 'available_max_bytes': 2000}
            samples = [{'monotonic_ns': str(now), 'capacity_bytes': 10000, 'available_bytes': 1500, 'allocated_bytes': 1000, 'active': True, 'synthetic': False} for now in (3500, 4800)]
            journal = resources/'pressure-samples.jsonl'
            journal.write_bytes(b''.join(encoded(item) for item in samples))
            cleanup = {'cleanup_complete': True, 'cleanup_errors': [], 'failure': None, 'synthetic': False, 'samples': binding(journal), 'sample_count': 2}
            (resources/'pressure-result.json').write_bytes(encoded({'cleanup': cleanup, 'sample_count': 2}))
            for index in range(25):
                operation = 'pressure-start' if index == 0 else 'pressure-check'
                (resources/f'request-{index:04d}.json').write_bytes(encoded({'operation': operation}))
                response = {'status': 'ok', 'action': {'observation': samples[0]}} if index == 0 else {'status': 'ok', 'observation': samples[index%2]}
                (resources/f'response-{index:04d}.json').write_bytes(encoded(response))
            result = reducer.pressure_evidence(root, spec, updates, 2000)
            self.assertIsNone(result['physical_write_bytes'])
            samples[0]['allocated_bytes'] = 999
            journal.write_bytes(b''.join(encoded(item) for item in samples))
            cleanup['samples'] = binding(journal)
            (resources/'pressure-result.json').write_bytes(encoded({'cleanup': cleanup, 'sample_count': 2}))
            with self.assertRaisesRegex(ValueError, 'AllocatedSustainedPressureRequired'):
                reducer.pressure_evidence(root, spec, updates, 2000)

    def test_authority_dispositions_are_exact_and_plain(self):
        record = {'old_revision': {'version': '7', 'epoch': 'a'*64}, 'revision': {'version': '7', 'epoch': 'b'*64},
                  'old_cas': {'code': 'Conflict', 'dispatched': True}, 'old_grant': {'code': 'Transport', 'dispatched': False}, 'old_ticket': {'code': 'AccessDenied', 'dispatched': True}}
        reducer.check_authority(record)
        for field in ('old_cas', 'old_grant', 'old_ticket'):
            broken = deepcopy(record)
            broken[field]['dispatched'] = int(broken[field]['dispatched'])
            with self.assertRaisesRegex(ValueError, 'RetiredAuthorityRawDispositionRequired'):
                reducer.check_authority(broken)

    def test_hashes_and_self_asserted_trust_never_authenticate(self):
        value = trust_request()
        admitted = trust.verification_request(value)
        value['executable']['bytes'] = 999
        self.assertEqual(admitted['executable']['bytes'], 12)
        with self.assertRaisesRegex(ValueError, 'ReviewedCrossProcessTrustProviderUnavailable'):
            trust.authenticate_child(admitted)
        for field in ('isolated', 'authenticated', 'publisher_verified'):
            forged = deepcopy(admitted)
            forged[field] = True
            with self.assertRaisesRegex(ValueError, 'ClosedChildTrustRequestRequired'):
                trust.authenticate_child(forged)

    def test_child_identity_and_lease_aliases_are_refused(self):
        for field, value in (('child_pid', True), ('started_ns', 1.0), ('expiry_ns', True), ('child_birth_id', 'fake')):
            request = trust_request()
            request[field] = value
            with self.assertRaises(ValueError):
                trust.verification_request(request)

    def test_mean_blob_gate_does_not_hide_periodic_large_write(self):
        updates, reads = observations()
        primary = [{'primary_update_eligible': True, 'application_blob_bytes': 1} for _ in range(38)]
        primary[-1]['application_blob_bytes'] = 3601
        ledgers = primary[:14] + [{'primary_update_eligible': False}] + primary[14:] + [{'primary_update_eligible': False}]
        values = reducer.metrics(updates, reads, ledgers, {'started_ns': '5000', 'finished_ns': '6000'}, 100)
        self.assertEqual(values['application_bytes_median'], 1)
        self.assertEqual(values['application_bytes_per_update'], 101)

    def test_pair_scoring_requires_eight_processes_not_rpc_pool(self):
        updates, reads = observations()
        ledger = [{'primary_update_eligible': True, 'application_blob_bytes': 1} for _ in range(38)] + [{'primary_update_eligible': False}] * 2
        metric = reducer.metrics(updates, reads, ledger, {'started_ns': '5000', 'finished_ns': '6000'}, 100)
        with self.assertRaisesRegex(ValueError, 'EightPreregisteredPairsRequired'):
            reducer.score_pairs([metric]*7, [metric]*7, seed=1, benefit_required=True)
        # Full bootstrap belongs in a separately preregistered scoring window.
        self.assertEqual(reducer.RULES['blob_statistic'], 'within-process arithmetic mean of all 36 measured writes')


    def test_producer_shaped_resource_journal_and_bounded_missing(self):
        for missing in (False, True):
            with tempfile.TemporaryDirectory() as directory:
                root = Path(directory).resolve()/'case'
                root.mkdir()
                raw, owned, host, worker = resource_fixture(root, missing=missing)
                peak, proof = reducer.resource_evidence(root, raw, owned, host, worker, host, 100)
                self.assertEqual(peak, 60)
                self.assertEqual(len(proof['births']), 6)

    def test_missing_host_coverage_end_is_not_terminal_proof(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()/'case'
            root.mkdir()
            raw, owned, host, worker = resource_fixture(root, omit_end=True)
            with self.assertRaisesRegex(ValueError, 'CompleteResourceSamplesRequired'):
                reducer.resource_evidence(root, raw, owned, host, worker, host, 100)

    def test_monitor_ready_identity_must_match_original_journal(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()/'case'
            root.mkdir()
            raw, owned, host, worker = resource_fixture(root)
            raw['resources']['ready']['monitor']['birth_id'] = 'f'*64
            with self.assertRaisesRegex(ValueError, 'ReadyResourceIdentityMismatch'):
                reducer.resource_evidence(root, raw, owned, host, worker, host, 100)

    def test_original_guardian_terminal_must_match_owned_record(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()/'case'
            root.mkdir()
            raw, owned, host, worker = resource_fixture(root)
            terminal = deepcopy(owned['actor_terminal'])
            terminal['returncode'] = 1
            (root/'guardian-terminal.json').write_bytes(encoded(terminal))
            with self.assertRaisesRegex(ValueError, 'OriginalGuardianTerminalMismatch'):
                reducer.resource_evidence(root, raw, owned, host, worker, host, 100)

    def test_native_and_monitor_births_cannot_be_reused_by_next_case(self):
        seen = set()
        reducer.register_births(seen, {'actor': 'a'*64, 'monitor': 'b'*64, 'native': 'c'*64})
        with self.assertRaisesRegex(ValueError, 'PrimaryProcessBirthReused'):
            reducer.register_births(seen, {'actor': 'd'*64, 'native': 'c'*64})

    def test_whole_matrix_order_refuses_changed_rules_before_adapters(self):
        with patch.object(reducer, 'adapt_case') as adapter:
            with self.assertRaisesRegex(ValueError, 'OriginalRunAnalysisRulesMismatch'):
                reducer.validate_matrix_order({'schedule_profile': reducer.PROFILE}, {}, {'analysis_rules_sha256': 'f'*64}, [])
        adapter.assert_not_called()

    def test_whole_matrix_order_and_duplicate_case_are_closed(self):
        order = [(index, (100, 'python', 'small-source', index // 2), 'reference' if index % 2 == 0 else 'candidate') for index in range(256)]
        configs = {}
        execution = {'schedule_profile': reducer.PROFILE, 'cases': []}
        prepared = {'cases': []}
        result = {'analysis_rules_sha256': reducer.RULES_SHA256, 'cases': []}
        for position, cell, variant in order:
            count, runtime, workload, cohort = cell
            record = {'path': f'/synthetic/case-{position}', 'bytes': 1, 'sha256': f'{position:064x}'}
            configs[record['path']] = {'pair_position': position, 'documents': count, 'runtime': runtime, 'workload': workload, 'cohort': cohort, 'variant': variant, 'name': f'{position:03d}-{count}-{runtime}-{workload}-{cohort}-{variant}'}
            execution['cases'].append({'prepared_config': record})
            prepared['cases'].append({'config': record})
            result['cases'].append({'case': record})
        with patch.object(reducer, 'bound_record', side_effect=lambda record, _bound: configs[record['path']]):
            reducer.validate_matrix_order(execution, prepared, result, order)
            altered = deepcopy(result)
            altered['cases'][0], altered['cases'][1] = altered['cases'][1], altered['cases'][0]
            with self.assertRaisesRegex(ValueError, 'OriginalCaseOrderMismatch'):
                reducer.validate_matrix_order(execution, prepared, altered, order)
            for value, key in ((execution, 'prepared_config'), (prepared, 'config'), (result, 'case')):
                value['cases'][1] = {key: value['cases'][0][key]}
            with self.assertRaisesRegex(ValueError, 'OriginalCaseOrderMismatch'):
                reducer.validate_matrix_order(execution, prepared, result, order)

    def test_actual_python_reader_indices_legacy_shape_and_cleanup(self):
        document = corpus(recipe(100, 'small-source'))[-1]
        citation = {'node_id': document['id'], 'source': document['source'], 'start_line': document['start_line'], 'end_line': document['start_line'] + len(document['text'].splitlines()) - 1, 'document_digest': hashlib.sha256(b'cigar.document.v1\0' + json.dumps(document, ensure_ascii=False, separators=(',', ':')).encode()).hexdigest()}
        context = {'ticket': 'synthetic-ticket', 'context': {'snapshot': {'blocks': [{'text': document['text'], 'citations': [citation]}]}}}
        class Client:
            def __init__(self):
                self.calls = []
            def compile(self, request):
                self.calls.append(('compile', request))
                return context
            def forget_ticket(self, ticket):
                self.calls.append(('forget', ticket))
        client = Client()
        legacy = actor.read(client, document, iter((10, 20, 30)).__next__)
        self.assertNotIn('reader_index', legacy)
        self.assertEqual(client.calls[-1], ('forget', 'synthetic-ticket'))
        for index in range(4):
            result = actor.read(client, document, iter((10, 20, 30)).__next__, reader_index=index)
            self.assertEqual(result['reader_index'], index)
            self.assertEqual((result['finished_ns'], result['cleanup_finished_ns']), ('20', '30'))
        before = len(client.calls)
        for invalid in (True, 1.0, -1, 4, '0'):
            with self.assertRaisesRegex(ValueError, 'RegisteredPublicReaderIndexRequired'):
                actor.read(client, document, reader_index=invalid)
        self.assertEqual(len(client.calls), before)
        citation['start_line'] = True
        with self.assertRaisesRegex(ValueError, 'PlainCitationLineIntegersRequired'):
            actor.read(client, document, iter((10, 20)).__next__, reader_index=0)
        self.assertEqual(client.calls[-1], ('forget', 'synthetic-ticket'))

    def test_actual_node_reader_indices_legacy_shape_and_cleanup(self):
        script = r'''
import {read} from ACTOR;
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const doc={id:'tail',source:'corpus',text:'tail\n',start_line:1};
const citation={node_id:doc.id,source:doc.source,start_line:1,end_line:1,document_digest:createHash('sha256').update('cigar.document.v1\0').update(JSON.stringify(doc)).digest('hex')};
const context={ticket:'synthetic-ticket',context:{snapshot:{blocks:[{text:doc.text,citations:[citation]}]}}};
const calls=[];const client={compile:async request=>{calls.push(['compile',request]);return context;},forgetTicket:async ticket=>{calls.push(['forget',ticket]);}};
const clock=()=>{let i=0;return()=>[10,20,30][i++];};
assert.equal(Object.hasOwn(await read(client,doc,clock()),'reader_index'),false);
for(let index=0;index<4;index++){const result=await read(client,doc,clock(),index);assert.equal(result.reader_index,index);assert.equal(result.finished_ns,'20');assert.equal(result.cleanup_finished_ns,'30');assert.deepEqual(calls.at(-1),['forget','synthetic-ticket']);}
const before=calls.length;for(const invalid of [true,1.5,-1,4,'0'])await assert.rejects(read(client,doc,clock(),invalid),/RegisteredPublicReaderIndexRequired/);assert.equal(calls.length,before);
citation.start_line=true;await assert.rejects(read(client,doc,clock(),0),/RestrictedCitationEvidence/);assert.deepEqual(calls.at(-1),['forget','synthetic-ticket']);
console.log('actual-node-reader-contract: ok');
'''.replace('ACTOR', json.dumps(Path(actor.__file__).with_suffix('.mjs').as_uri()))
        result = subprocess.run([node_executable(), '--input-type=module', '-e', script], capture_output=True, text=True, timeout=10, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, 'actual-node-reader-contract: ok\n')

    def test_compact_read_citations_and_two_tail_counts_are_independent(self):
        value = recipe(100, 'small-source')
        documents = corpus(value)
        raw = {'reads': [], 'restore': {}}
        def record(document):
            citation = {'node_id': document['id'], 'source': document['source'], 'start_line': document['start_line'], 'end_line': document['start_line'] + len(document['text'].splitlines()) - 1, 'document_digest': hashlib.sha256(b'cigar.document.v1\0' + json.dumps({key: document[key] for key in ('id', 'source', 'text', 'start_line')}, ensure_ascii=False, separators=(',', ':')).encode()).hexdigest()}
            return {'finished_ns': '200', 'cleanup_finished_ns': '201', 'witness': {'blocks': [{'node_id': document['id'], 'text_sha256': hashlib.sha256(document['text'].encode()).hexdigest(), 'citation': citation}]}}
        for index in range(2, 38):
            for reader, document in enumerate((documents[19], documents[-1], documents[19], documents[-1])):
                raw['reads'].append({'update_index': index, 'reader_index': reader, **record(document)})
        raw['restore']['context'] = record(documents[-1])
        reducer.verify_read_witnesses(raw, value)
        altered = deepcopy(raw)
        altered['reads'][0]['witness']['blocks'][0]['citation']['start_line'] = True
        with self.assertRaisesRegex(ValueError, 'IndependentDocumentCitationMismatch'):
            reducer.verify_read_witnesses(altered, value)
        altered = deepcopy(raw)
        altered['reads'][0] = {'update_index': 2, 'reader_index': 0, **record(documents[-1])}
        with self.assertRaisesRegex(ValueError, 'RegisteredReaderDocumentMismatch'):
            reducer.verify_read_witnesses(altered, value)


if __name__ == '__main__':
    unittest.main()
