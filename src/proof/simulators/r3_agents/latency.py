"""Compute cluster latency from the reference application's local synthetic readings."""
import hashlib
import json
from pathlib import Path
from statistics import mean, median

SAMPLE_FILE = Path(__file__).with_name('cluster_latency_samples.json')


def measure_cluster_latency(raw: bytes) -> dict:
    dataset = json.loads(raw)
    samples = dataset['samples_ms']
    cluster = dataset['cluster_id']
    if not isinstance(cluster, str) or not cluster.strip():
        raise ValueError('Missing cluster identity')
    if not isinstance(samples, list) or not samples or any(type(ms) is not int or ms < 0 for ms in samples):
        raise ValueError('Expected nonnegative integer latency readings in milliseconds')
    return {
        'cluster_id': cluster,
        'sample_count': len(samples),
        'mean_latency_ms': mean(samples),
        'median_latency_ms': median(samples),
        'max_latency_ms': max(samples),
        'sample_sha256': hashlib.sha256(raw).hexdigest(),
    }
