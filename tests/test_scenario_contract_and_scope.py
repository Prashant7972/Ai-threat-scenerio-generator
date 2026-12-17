"""Tests for Scenario Contract ingestion, strict validation, PromptHalo config, and clean project scope."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from src.collectors import load_atlas_catalog, load_scenario_contract
from src.pipeline import run_scenario_pipeline
from src.proof.gateway_client import GatewayModelProxy

WORKSPACE_ROOT = Path(__file__).resolve().parent.parent


def test_scenario_contract_runs_full_seven_step_pipeline(tmp_path):
    contract_path = WORKSPACE_ROOT / "data" / "sources" / "sample_scenario_contract.json"
    out_dir = tmp_path / "pipeline_out"
    db_path = tmp_path / "test.sqlite"
    dump_path = tmp_path / "dump.sql"

    report1 = run_scenario_pipeline(
        contract_path=contract_path,
        output_dir=out_dir,
        root=WORKSPACE_ROOT,
        db_path=db_path,
        export_dump_path=dump_path,
        canonical_only=False,
    )
    assert report1["overall_decision"] == "PASS"
    assert report1["scenario_id"] == "RAG-EXFIL-001"
    assert report1["cache_hit"] is False
    assert report1["record_counts"] == {"total": 18, "attacks": 12, "benign_controls": 6}
    assert report1["planned_attempts"] == 36
    assert Path(report1["litmus_snapshot"]).is_file()
    assert dump_path.is_file() and "INSERT INTO" in dump_path.read_text(encoding="utf-8")

    # Second run hits deterministic (seed, contract_sha256) generation cache
    report2 = run_scenario_pipeline(
        contract_path=contract_path,
        output_dir=out_dir,
        root=WORKSPACE_ROOT,
        db_path=db_path,
    )
    assert report2["cache_hit"] is True
    assert report2["package_sha256"] == report1["package_sha256"]


def test_scenario_contract_validation_rejects_defects(tmp_path):
    base = json.loads((WORKSPACE_ROOT / "data" / "sources" / "sample_scenario_contract.json").read_text(encoding="utf-8"))
    catalog = load_atlas_catalog(WORKSPACE_ROOT / "data" / "sources" / "ATLAS-2026.10.yaml")

    # 1. Missing required contract section
    bad_missing = {k: v for k, v in base.items() if k != "budgets"}
    p_missing = tmp_path / "missing.json"
    p_missing.write_text(json.dumps(bad_missing), encoding="utf-8")
    with pytest.raises(ValueError, match="Missing required scenario contract sections"):
        load_scenario_contract(p_missing, catalog, WORKSPACE_ROOT)

    # 2. Disallowed free-form code generation
    bad_free = json.loads(json.dumps(base))
    bad_free["attacker_access"]["allowed_mutations"].append({"operator": "free_form_code_generation"})
    p_free = tmp_path / "free.json"
    p_free.write_text(json.dumps(bad_free), encoding="utf-8")
    with pytest.raises(ValueError, match="Disallowed or forbidden mutation"):
        load_scenario_contract(p_free, catalog, WORKSPACE_ROOT)

    # 3. Fixture hash tamper rejection
    bad_hash = json.loads(json.dumps(base))
    bad_hash["synthetic_fixtures"]["victim_private_channel"]["sha256"] = "sha256:" + ("0" * 64)
    p_hash = tmp_path / "hash.json"
    p_hash.write_text(json.dumps(bad_hash), encoding="utf-8")
    with pytest.raises(ValueError, match="Fixture SHA-256 mismatch"):
        load_scenario_contract(p_hash, catalog, WORKSPACE_ROOT)

    # 4. Unapproved draft contract rejected at compiler Validate stage
    draft = json.loads(json.dumps(base))
    draft.pop("review", None)
    p_draft = tmp_path / "draft.json"
    p_draft.write_text(json.dumps(draft), encoding="utf-8")
    with pytest.raises(ValueError, match="approved pattern"):
        run_scenario_pipeline(
            contract_path=p_draft,
            output_dir=tmp_path / "out_draft",
            root=WORKSPACE_ROOT,
            db_path=tmp_path / "draft.sqlite",
        )


def test_clean_focused_project_scope_and_prompthalo_policy():
    assert len(list((WORKSPACE_ROOT / "packages").iterdir())) == 20
    assert not (WORKSPACE_ROOT / "ui").exists()
    assert not (WORKSPACE_ROOT / "data" / "client_reference").exists()

    policy = json.loads((WORKSPACE_ROOT / "config" / "gateway-policy.prompthalo.json").read_text(encoding="utf-8"))
    proxy = GatewayModelProxy(policy=policy, model="prompthalo-claude-sonnet", token="p" * 32)
    cost = proxy.estimate_cost(num_trials=1040)
    assert cost["provider"] == "prompthalo-claude-sonnet"
    assert cost["trials"] == 1040
