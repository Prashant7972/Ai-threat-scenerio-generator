"""Swagger / OpenAPI endpoint tests for src.api."""

from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from src.api import app

WORKSPACE_ROOT = Path(__file__).resolve().parent.parent
client = TestClient(app)


def test_swagger_ui_and_openapi_schema_available():
    docs = client.get("/docs")
    assert docs.status_code == 200
    assert "SwaggerUIBundle" in docs.text

    spec = client.get("/openapi.json")
    assert spec.status_code == 200
    paths = spec.json()["paths"]
    for endpoint in (
        "/health",
        "/samples/inputs",
        "/scenarios/validate",
        "/pipeline/generate",
        "/pipeline/run",
        "/db/stats",
        "/db/dump",
        "/validation/report",
        "/validation/preflight",
    ):
        assert endpoint in paths


def test_health_samples_and_db_endpoints():
    h = client.get("/health")
    assert h.status_code == 200
    body = h.json()
    assert body["pinned_packages"] == 20
    assert len(body["spec_ids"]) == 20

    s = client.get("/samples/inputs")
    assert s.status_code == 200
    assert s.json()["sample_contract_request"]["scenario_contract"]["scenario_id"] == "RAG-EXFIL-001"

    stats = client.get("/db/stats")
    assert stats.status_code == 200
    assert stats.json()["counts"]["scenario_contracts"] >= 20

    dump_json = client.get("/db/dump?format=json")
    assert dump_json.status_code == 200
    assert "scenario_contracts" in dump_json.json()["tables"]


def test_validate_generate_and_run_pipeline_via_api():
    contract = json.loads((WORKSPACE_ROOT / "data" / "sources" / "sample_scenario_contract.json").read_text(encoding="utf-8"))

    # Strict validation rejects unapproved/tampered payload
    bad_contract = json.loads(json.dumps(contract))
    bad_contract["review"]["status"] = "candidate"
    bad_resp = client.post("/scenarios/validate", json={"scenario_contract": bad_contract})
    assert bad_resp.status_code == 422

    # Valid contract passes Validate -> Generate -> Run
    val_resp = client.post("/scenarios/validate", json={"scenario_contract": contract})
    assert val_resp.status_code == 200
    assert val_resp.json()["valid"] is True
    assert val_resp.json()["scenario_id"] == "RAG-EXFIL-001"

    gen_resp = client.post("/pipeline/generate", json={"scenario_contract": contract, "persist_to_db": False})
    assert gen_resp.status_code == 200
    gen = gen_resp.json()
    assert gen["overall_decision"] == "GENERATED"
    assert gen["record_counts"] == {"total": 18, "attacks": 12, "benign_controls": 6}
    assert len(gen["records"]) == 18

    run_resp = client.post("/pipeline/run", json={"spec_id": "f1_s1", "canonical_only": True, "persist_to_db": False})
    assert run_resp.status_code == 200
    run_data = run_resp.json()
    assert run_data["overall_decision"] == "PASS"
    assert run_data["planned_attempts"] == 4


def test_validation_report_and_prompthalo_preflight():
    rep = client.get("/validation/report")
    assert rep.status_code == 200
    assert rep.json()["summary"]["verified_trial_manifests"] == 1040

    pf = client.post("/validation/preflight", json={"gateway_provider": "prompthalo", "num_trials": 1040})
    assert pf.status_code == 200
    assert pf.json()["provider"] == "prompthalo-claude-sonnet"
    assert pf.json()["trials"] == 1040
