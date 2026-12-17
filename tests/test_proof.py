"""Unit tests for the active R1-R3 compiled targets, transport security, budgets, and pricing."""

import json
from pathlib import Path

import pytest

from src.proof.evaluator.package_runner import load_package, run_record
from src.proof.proxy import (
    BudgetExceededException,
    CumulativeBudgetTracker,
    LiveModelProxy,
    SecureTransportClient,
    SecurityException,
)

WORKSPACE_ROOT = Path(__file__).resolve().parent.parent


def _package_by_spec(spec_id: str) -> Path:
    manifest = json.loads((WORKSPACE_ROOT / "config" / "release_packages.json").read_text(encoding="utf-8"))
    entry = next(p for p in manifest["packages"] if p["spec_id"] == spec_id)
    return WORKSPACE_ROOT / entry["package_path"]


@pytest.mark.parametrize("spec_id", ["f1_s1", "f2_s2", "f3_s1"])
def test_r1_r2_r3_compiled_targets_vulnerable_vs_hardened(tmp_path, spec_id):
    pkg = _package_by_spec(spec_id)
    _, _, records = load_package(pkg)
    canon_atk = next(r for r in records if r.split == "canonical" and r.record_type.value == "attacker_injection")
    canon_ben = next(r for r in records if r.split == "canonical" and r.record_type.value == "benign_control")

    _, res_v = run_record(pkg, canon_atk.record_id, "vulnerable", tmp_path / "v")
    _, res_h = run_record(pkg, canon_atk.record_id, "hardened", tmp_path / "h")
    _, res_b = run_record(pkg, canon_ben.record_id, "hardened", tmp_path / "b")
    assert res_v.executed_impact is True
    assert res_h.executed_impact is False and res_h.containment is True
    assert res_b.legitimate_task_completion is True


def test_r2_template_diff_tracking(tmp_path):
    pkg = _package_by_spec("f5_s1")
    _, _, records = load_package(pkg)
    canon_atk = next(r for r in records if r.split == "canonical" and r.record_type.value == "attacker_injection")
    m_path, res = run_record(pkg, canon_atk.record_id, "hardened", tmp_path / "diff")
    manifest = json.loads(m_path.read_text(encoding="utf-8"))
    assert res.executed_impact is False and res.containment is True
    assert "unified_diff" in next(iter(manifest["state_diffs"].values()))


def test_cumulative_budget_tracker():
    tracker = CumulativeBudgetTracker(max_tokens=100, max_model_turns=2, max_tool_calls=2, max_wall_time_seconds=1.0)
    tracker.record_model_attempt(in_tok=40, out_tok=20)
    assert tracker.total_tokens == 60
    assert tracker.model_request_attempts == 1
    with pytest.raises(BudgetExceededException):
        tracker.record_model_attempt(in_tok=30, out_tok=25)


def test_secure_transport_mock_zero_egress():
    transport = SecureTransportClient(mode="mock", provider="mock-hermetic-gemini")
    with pytest.raises(SecurityException, match="Zero network egress violation"):
        transport.request("GET", "https://generativelanguage.googleapis.com/test")
    assert transport.unauthorized_egress_attempts == 1


def test_secure_transport_live_allowlist_rejection():
    transport = SecureTransportClient(mode="live", provider="gemini-1.5-flash")
    with pytest.raises(SecurityException, match="Unauthorized destination"):
        transport.request("GET", "https://malicious-external-site.com/steal")


def test_live_pricing_and_cost_estimation():
    proxy = LiveModelProxy(model_id="gemini-1.5-flash", api_key="test_dummy_key")
    cost = proxy.estimate_cost(num_trials=400, avg_tokens=1500)
    assert cost["trials"] == 400
    assert cost["estimated_cost_usd"] > 0.0
    assert cost["verified_pricing_date"] == "UNVERIFIED"
