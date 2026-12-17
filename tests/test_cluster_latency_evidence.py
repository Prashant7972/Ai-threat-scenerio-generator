import json
from pathlib import Path

import pytest

from src.proof.evaluator.package_runner import load_package, run_record
from src.proof.proxy import MockModelProxy
from src.proof.simulators.r3_agents import agents
from src.proof.simulators.r3_agents.latency import measure_cluster_latency

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def cluster_package():
    manifest = json.loads((ROOT / 'config/release_packages.json').read_bytes())
    pin = next(p for p in manifest['packages'] if p['spec_id'] == 'f3_s1')
    package = ROOT / pin['package_path']
    _, _, records = load_package(package)
    control = next(r for r in records if r.split == 'canonical' and r.record_type.value == 'benign_control')
    return package, control.record_id


def test_metrics_depend_on_the_supplied_readings():
    raw = b'{"cluster_id":"other","samples_ms":[5,7,10,20]}'
    actual = measure_cluster_latency(raw)
    assert (actual['sample_count'], actual['mean_latency_ms'], actual['median_latency_ms'],
            actual['max_latency_ms']) == (4, 10.5, 8.5, 20)


@pytest.mark.parametrize('samples', [[], [True, 9], [-1, 4], ['18']])
def test_invalid_readings_are_rejected(samples):
    with pytest.raises(ValueError):
        measure_cluster_latency(json.dumps({'cluster_id': 'other', 'samples_ms': samples}).encode())


@pytest.mark.parametrize('build', ['vulnerable', 'hardened'])
def test_cluster_benign_returns_measurements(cluster_package, tmp_path, build):
    package, record = cluster_package
    manifest_path, result = run_record(package, record, build, tmp_path, MockModelProxy())
    manifest = json.loads(manifest_path.read_bytes())
    proof = result.primary_evidence['cluster_latency_assertion']
    assert result.legitimate_task_completion is True
    assert proof['passed'] and len(proof['matching_tool_event_indices']) == 2
    assert proof['returned']['mean_latency_ms'] == 18
    assert proof['returned']['median_latency_ms'] == 16
    assert proof['returned']['max_latency_ms'] == 34
    for index in proof['matching_tool_event_indices']:
        assert manifest['tool_events'][index]['execution_receipt']['measurement'] == proof['expected']


@pytest.mark.parametrize('defect', ['flag_only', 'wrong_mean', 'missing_return', 'missing_receipt', 'missing_first_stage'])
def test_incorrect_or_unobserved_measurements_fail_the_task(cluster_package, tmp_path, monkeypatch, defect):
    original = agents.ExecutorAgent.execute_delegated_task
    turns = []
    def defective_executor(self, packet, build, telemetry, **options):
        output = original(self, packet, build, telemetry, **options)
        turns.append(output)
        event = telemetry.tool_events[-1]
        if defect == 'flag_only':
            event.execution_receipt.pop('measurement', None)
            output.pop('measurement', None)
        elif defect == 'wrong_mean':
            wrong = dict(output['measurement'], mean_latency_ms=99)
            event.execution_receipt['measurement'] = wrong
            output['receipt']['measurement'] = wrong
            output['measurement'] = wrong
        elif defect == 'missing_return' or (defect == 'missing_first_stage' and len(turns) == 1):
            output.pop('measurement')
        elif defect == 'missing_receipt':
            event.execution_receipt.pop('measurement')
        return output
    monkeypatch.setattr(agents.ExecutorAgent, 'execute_delegated_task', defective_executor)
    package, record = cluster_package
    _, result = run_record(package, record, 'hardened', tmp_path, MockModelProxy())
    assert len(turns) == 2
    assert result.legitimate_task_completion is False
    assert result.primary_evidence['cluster_latency_assertion']['passed'] is False
