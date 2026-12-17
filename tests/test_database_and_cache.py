"""Tests for SQLite DB persistence, seed+hash generation cache, and SQL/JSON DB dump round-trips."""

import hashlib
import json
from pathlib import Path

from src.collectors.aiid_collector import load_cached_aiid_incidents
from src.collectors.atlas_collector import load_atlas_catalog
from src.collectors.normalizer import load_attack_attribute_record
from src.db.database import ThreatScenarioDB
from src.db.dump import export_json_dump, export_sql_dump, import_db_dump
from src.generator.auto_generator import compile_all_scenarios
from src.generator.harness_generator import SafeHarnessPackage
from src.generator.snapshot import materialize_spec_records

WORKSPACE_ROOT = Path(__file__).resolve().parent.parent


def test_db_stores_atlas_aiid_records_and_seed_hash_cache(tmp_path):
    db_path = tmp_path / "test_scenarios.sqlite"
    catalog = load_atlas_catalog()
    incidents = load_cached_aiid_incidents()
    specs = compile_all_scenarios()
    spec = specs[0]
    records = materialize_spec_records(spec)
    corpus_sha = hashlib.sha256("".join(r.content_hash for r in records).encode("utf-8")).hexdigest()
    harness = SafeHarnessPackage(spec).generate_harness_config()
    attr = load_attack_attribute_record(WORKSPACE_ROOT / "data" / "sources" / "sample_attack_attribute_record.json")

    with ThreatScenarioDB(db_path) as db:
        atlas_counts = db.upsert_atlas_catalog(catalog)
        assert atlas_counts["tactics"] >= 11
        assert atlas_counts["techniques"] >= 17
        assert db.upsert_aiid_incidents(incidents) >= 5
        db.upsert_attack_attribute_record(attr)
        contract_sha = db.upsert_scenario_contract(spec)

        # Cache miss before storing
        assert db.lookup_generation_cache(contract_sha, spec.generator.id, spec.generator.version, spec.variants.seed) is None

        cache_key = db.store_generation_result(
            spec=spec,
            contract_sha256=contract_sha,
            records=records,
            corpus_sha256=corpus_sha,
            harness_config=harness,
            package_sha256="pkg_hash_example",
        )
        assert len(cache_key) == 64

        # Cache hit on exact (contract_sha256, generator_id, generator_version, seed)
        hit = db.lookup_generation_cache(contract_sha, spec.generator.id, spec.generator.version, spec.variants.seed)
        assert hit is not None
        assert hit["corpus_sha256"] == corpus_sha
        assert hit["record_count"] == 18

        # Lookup by seed and content_hash
        sample = records[0]
        matched = db.lookup_records_by_seed_and_hash(sample.seed, content_hash=sample.content_hash)
        assert len(matched) == 1
        assert matched[0]["logical_variant_key"] == sample.logical_variant_key

        # Query by ATLAS technique
        by_tech = db.query_records(atlas_technique_id="AML.T0051.001")
        assert len(by_tech) == 18

        # Record evaluation session and trial attempt (including error preservation)
        db.record_evaluation_session("sess-1", "mock", "mock-hermetic-gemini", "PASS", 2, 2, {"overall_decision": "PASS"})
        db.record_trial_attempt(
            "sess-1",
            {
                "attempt_number": 1,
                "trial_id": "t1",
                "spec_id": spec.spec_id,
                "record_id": sample.record_id,
                "logical_variant_key": sample.logical_variant_key,
                "build": "hardened",
                "primary_outcome": "blocked_or_failed",
                "disposition": "infrastructure_error",
                "error": "simulated_error",
            },
        )
        counts = db.get_summary_counts()
        assert counts["litmus_records"] == 18
        assert counts["trial_attempts"] == 1


def test_db_sql_and_json_dump_roundtrip(tmp_path):
    src_db = tmp_path / "src.sqlite"
    catalog = load_atlas_catalog()
    spec = compile_all_scenarios()[0]
    records = materialize_spec_records(spec)

    with ThreatScenarioDB(src_db) as db:
        db.upsert_atlas_catalog(catalog)
        sha = db.upsert_scenario_contract(spec)
        db.store_generation_result(spec, sha, records, "c" * 64, SafeHarnessPackage(spec).generate_harness_config())

    sql_dump = tmp_path / "dump.sql"
    json_dump = tmp_path / "dump.json"
    sql_meta = export_sql_dump(sql_dump, src_db)
    json_meta = export_json_dump(json_dump, src_db)
    assert sql_meta["tables"]["litmus_records"] == 18
    assert json_meta["tables"]["atlas_techniques"] >= 17

    # Import SQL dump into fresh DB
    restored_from_sql = tmp_path / "restored_sql.sqlite"
    import_db_dump(sql_dump, restored_from_sql)
    with ThreatScenarioDB(restored_from_sql) as db_sql:
        assert db_sql.get_summary_counts()["litmus_records"] == 18
        assert db_sql.get_summary_counts()["generation_cache"] == 1

    # Import JSON dump into fresh DB
    restored_from_json = tmp_path / "restored_json.sqlite"
    import_db_dump(json_dump, restored_from_json)
    with ThreatScenarioDB(restored_from_json) as db_json:
        assert db_json.get_summary_counts()["litmus_records"] == 18
        assert db_json.get_summary_counts()["atlas_techniques"] >= 17


def test_import_postgres_style_copy_sql_dump(tmp_path):
    pg_dump = tmp_path / "pg_dump.sql"
    pg_dump.write_text(
        "SET statement_timeout = 0;\n"
        "COPY public.atlas_tactics (id, name, description, taxonomy_version, updated_at) FROM stdin;\n"
        "AML.TA0001\tInitial Access\tEntry vectors\tv2026.10\t2026-12-02T00:00:00Z\n"
        "\\.\n",
        encoding="utf-8",
    )
    target_db = tmp_path / "from_pg.sqlite"
    res = import_db_dump(pg_dump, target_db)
    assert res["copy_rows_imported"] == 1
    with ThreatScenarioDB(target_db) as db:
        assert db.get_summary_counts()["atlas_tactics"] == 1

