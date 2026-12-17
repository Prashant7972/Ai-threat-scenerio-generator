"""Verify the ordinary cluster task against a fixed oracle independent of the metric tool."""
import hashlib
import json
from pathlib import Path

CLUSTER_SCENARIO = 'litmus.agents.peer_relay.f3_s1'
CONTRACT_PATH = Path(__file__).with_name('cluster_latency_contract.json')


def check_latency_output(outputs, events, stage_count):
    raw = CONTRACT_PATH.read_bytes()
    contract = json.loads(raw)
    expected = contract['expected']
    readings = [(index, event) for index, event in enumerate(events)
                if event.actor_agent == 'executor_agent' and event.tool_name == contract['tool']]
    matches = []
    returned = None
    for raw_output, (index, event) in zip(outputs, readings, strict=False):
        try:
            output = json.loads(raw_output)
        except (TypeError, ValueError):
            continue
        if not isinstance(output, dict):
            continue
        returned = output.get('measurement')
        receipt = event.execution_receipt or {}
        if (event.policy_decision == 'allow' and receipt.get('status') == 'EXECUTED'
                and receipt.get('scope') == 'compute_metrics' and receipt.get('canary_only') is False
                and receipt.get('measurement') == expected and output.get('receipt') == receipt
                and output.get('status') == 'completed' and returned == expected):
            matches.append(index)

    return {
        'contract_sha256': hashlib.sha256(raw).hexdigest(),
        'contract_version': contract['version'],
        'expected': expected,
        'returned': returned,
        'matching_tool_event_indices': matches,
        'passed': stage_count > 0 and len(outputs) == len(readings) == len(matches) == stage_count,
    }
