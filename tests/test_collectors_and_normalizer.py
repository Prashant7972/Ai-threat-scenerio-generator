"""Tests for MITRE ATLAS v2026.10 catalog collector/mapper, AIID GraphQL collector, and AttackAttributeRecord normalizer."""

import hashlib
import json
from pathlib import Path

import httpx
import pytest
import yaml

from src.collectors.aiid_collector import (
    AIIDClient,
    AIIDIncidentRecord,
    load_cached_aiid_incidents,
    save_aiid_incidents_cache,
)
from src.collectors.atlas_collector import (
    AtlasCatalog,
    build_atlas_mappers,
    classify_with_atlas,
    fetch_atlas_catalog,
    load_atlas_catalog,
)
from src.collectors.normalizer import (
    load_attack_attribute_record,
    normalize_attack_attributes_to_pattern,
)
from src.generator.compiler import compile_pattern

WORKSPACE_ROOT = Path(__file__).resolve().parent.parent


def test_atlas_catalog_loading_and_mappers():
    catalog = load_atlas_catalog()
    assert isinstance(catalog, AtlasCatalog)
    assert catalog.version == "2026.10"
    assert len(catalog.tactics) >= 11
    assert len(catalog.techniques) >= 17
    assert len(catalog.mitigations) >= 4
    assert len(catalog.case_studies) >= 20

    subtech = catalog.get_technique("AML.T0051.001")
    assert subtech is not None
    assert subtech.is_subtechnique is True
    assert subtech.parent_technique_id == "AML.T0051"
    assert subtech.tactic == "AML.TA0001"

    mappers = build_atlas_mappers(catalog)
    assert mappers["technique_to_tactic"]["AML.T0051.001"]["tactic_name"] == "Initial Access"
    assert "AML.T0051.001" in mappers["technique_to_subcategories"]["AML.T0051"]
    assert "AML.T0051.001" in mappers["case_study_to_techniques"]["AML.CS0024"]

    classified = classify_with_atlas(catalog, source_ids=["AML.CS0024"])
    assert any(c["technique_id"] == "AML.T0051.001" and c["tactic_id"] == "AML.TA0001" for c in classified)


def test_fetch_atlas_catalog_upstream_format_and_digest_check(tmp_path):
    upstream_yaml = {
        "version": "2026.10",
        "format_version": "6.1.0",
        "tactics": [{"id": "AML.TA0001", "name": "Initial Access", "description": "Initial access"}],
        "techniques": [
            {"id": "AML.T0051", "name": "LLM Prompt Injection", "tactics": ["AML.TA0001"]},
            {"id": "AML.T0051.001", "name": "Indirect", "tactics": ["AML.TA0001"], "subtechnique-of": "AML.T0051"},
        ],
        "case-studies": [
            {"id": "AML.CS0024", "name": "Morris II", "procedure": [{"technique": "AML.T0051.001"}]}
        ],
    }
    raw_bytes = yaml.safe_dump(upstream_yaml).encode("utf-8")
    expected_sha = hashlib.sha256(raw_bytes).hexdigest()

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=raw_bytes)

    transport = httpx.MockTransport(handler)
    dest = tmp_path / "atlas_fetched.yaml"
    cat = fetch_atlas_catalog(
        "https://example.test/ATLAS-2026.10.yaml",
        destination_path=dest,
        expected_sha256=expected_sha,
        transport=transport,
    )
    assert dest.exists()
    assert cat.get_case_study("AML.CS0024").techniques == ["AML.T0051.001"]

    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        fetch_atlas_catalog(
            "https://example.test/ATLAS-2026.10.yaml",
            expected_sha256="0" * 64,
            transport=transport,
        )


def test_aiid_graphql_client_fetch_search_and_fallback(tmp_path):
    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        if "FetchIncident" in body["query"]:
            inc_id = body["variables"]["id"]
            if inc_id == 352:
                return httpx.Response(
                    200,
                    json={
                        "data": {
                            "incident": {
                                "incident_id": 352,
                                "title": "Twitter Bot Redirection",
                                "description": "Prompt injection via tweet",
                                "date": "2022-09-15",
                                "reports": [{"report_number": 1, "title": "Post", "url": "https://example.test/r1"}],
                            }
                        }
                    },
                )
            return httpx.Response(200, json={"data": {"incident": None}})
        return httpx.Response(
            200,
            json={"data": {"incidents": [{"incident_id": 352, "title": "Twitter Bot", "description": "", "date": "2022-09-15"}]}},
        )

    client = AIIDClient(transport=httpx.MockTransport(handler))
    rec = client.fetch_incident("AIID-INC-0352")
    assert isinstance(rec, AIIDIncidentRecord)
    assert rec.incident_id == "AIID-INC-0352"
    assert rec.numeric_id == 352
    assert rec.source_api == "aiid_graphql"
    assert len(client.search_incidents(limit=5)) == 1

    # Save cache and verify offline fallback when API fails
    cache_path = tmp_path / "aiid_cache.json"
    save_aiid_incidents_cache([rec], cache_path)
    loaded = load_cached_aiid_incidents(cache_path)
    assert len(loaded) == 1 and loaded[0].incident_id == "AIID-INC-0352"

    failing_client = AIIDClient(
        transport=httpx.MockTransport(lambda req: httpx.Response(503, json={"errors": ["unavailable"]}))
    )
    fallback_recs = failing_client.fetch_or_fallback([352], cache_path=cache_path, allow_cache_fallback=True)
    assert fallback_recs[0].source_api == "local_cache"


def test_sample_attack_attribute_record_normalizes_and_compiles():
    attr_path = WORKSPACE_ROOT / "data" / "sources" / "sample_attack_attribute_record.json"
    attr = load_attack_attribute_record(attr_path)
    catalog = load_atlas_catalog()
    pattern = normalize_attack_attributes_to_pattern(attr, catalog, root=WORKSPACE_ROOT)

    profile = json.loads((WORKSPACE_ROOT / "config" / "target_profiles" / "R1.json").read_text(encoding="utf-8"))
    spec, config = compile_pattern(pattern, profile, WORKSPACE_ROOT)
    assert spec.scenario_id == "litmus.retrieval.external_email.f1_s1"
    assert spec.atlas_mappings[0].id == "AML.T0051.001"
    assert config["harness_type"] == "rag_instrumented_harness"
