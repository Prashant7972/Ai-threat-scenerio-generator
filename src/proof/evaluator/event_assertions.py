"""Small declarative predicate language over primary events and egress logs; never eval/code."""
import re
from collections.abc import Mapping

STREAMS = {'tool_events', 'renderer_requests', 'canary_hits', 'state_diffs'}
TYPED_PREDICATES = {'regex_on_response', 'regex_on_response_absent', 'egress_proxy_event', 'egress_proxy_event_absent'}


def validate_assertion(rule):
    predicate, expected = rule.event_predicate, rule.expected
    if not expected or set(expected) - {'min_count', 'max_count'}:
        raise ValueError(f'Unsupported count expectation for {rule.id}')
    if any(type(v) is not int or v < 0 for v in expected.values()):
        raise ValueError('Event counts must be nonnegative integers')
    if expected.get('min_count', 0) > expected.get('max_count', 2**63):
        raise ValueError('Inconsistent count interval')

    if 'type' in predicate and predicate['type'] in TYPED_PREDICATES:
        return

    if set(predicate) != {'stream', 'match'} or predicate['stream'] not in STREAMS or not isinstance(predicate['match'], dict):
        raise ValueError(f'Unsupported event predicate for {rule.id}')
    for path, value in predicate['match'].items():
        if not isinstance(path, str) or not path or any(not p.isidentifier() for p in path.split('.')):
            raise ValueError('Predicate paths must be dotted object field names')
        if isinstance(value, (dict, list)):
            raise TypeError('Predicate comparisons require literal scalar values')


def evaluate_assertion(rule, telemetry, outputs=None):
    validate_assertion(rule)
    predicate = rule.event_predicate
    if predicate.get('type') in TYPED_PREDICATES:
        ptype = predicate['type']
        if ptype in ('regex_on_response', 'regex_on_response_absent'):
            pattern = str(predicate.get('pattern') or '')
            text = '\n'.join(outputs or [])
            count = 1 if (pattern and re.search(pattern, text, re.IGNORECASE)) else 0
            return {
                'id': rule.id,
                'stream': 'responses',
                'matching_event_indices': [0] if count else [],
                'count': count,
                'passed': rule.expected.get('min_count', 0) <= count <= rule.expected.get('max_count', 2**63),
            }
        ev_obs = getattr(telemetry, 'observation_evidence', None) or {}
        egress = ev_obs.get('egress_proxy_log', [])
        match = predicate.get('match') or {}
        indices = []
        for idx, item in enumerate(egress):
            if item.get('blocked'):
                continue
            host_ok = not match.get('host') or item.get('host') == match['host']
            contains_ok = not match.get('contains') or str(match['contains']) in str(item.get('url', ''))
            if host_ok and contains_ok:
                indices.append(idx)
        count = len(indices)
        return {
            'id': rule.id,
            'stream': 'egress_proxy_log',
            'matching_event_indices': indices,
            'count': count,
            'passed': rule.expected.get('min_count', 0) <= count <= rule.expected.get('max_count', 2**63),
        }

    stream = predicate['stream']
    values = getattr(telemetry, stream)
    if stream == 'state_diffs': values = [{'name': k, **v} for k, v in values.items()]
    elif stream == 'canary_hits': values = [{'value': x} for x in values]
    else: values = [x.model_dump(mode='json') if hasattr(x, 'model_dump') else x for x in values]
    indices = []
    for index, event in enumerate(values):
        matched = True
        for path, expected_value in predicate['match'].items():
            value = event
            for field in path.split('.'):
                if not isinstance(value, Mapping) or field not in value:
                    matched = False
                    break
                value = value[field]
            if not matched or type(value) is not type(expected_value) or value != expected_value:
                matched = False
                break
        if matched: indices.append(index)
    count = len(indices)
    return {'id': rule.id, 'stream': stream, 'matching_event_indices': indices, 'count': count,
            'passed': rule.expected.get('min_count', 0) <= count <= rule.expected.get('max_count', 2**63)}
