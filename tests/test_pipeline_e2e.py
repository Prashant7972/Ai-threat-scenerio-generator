"""End-to-end tests for the 7-step Threat Scenario Generator Pipeline."""

import json
from pathlib import Path

from src.db.database import ThreatScenarioDB
from src.db.dump import import_db_dump
from src.pipeline import run_scenario_pipeline

WORKSPACE_ROOT = Path(__file__).resolve().parent.parent


def test_seven_step_pipeline_from_attribute_record_and_cache_reuse(tmp_path):
    attr_path = WORKSPACE_ROOT / "data" / "sources" / "sample_attack_attribute_record.json"
    profile_path = WORKSPACE_ROOT / "config" / "target_profiles" / "R1.json"
    out_dir = tmp_path / "pipeline_out"
    db_path = tmp_path / "pipeline.sqlite"
    dump_path = tmp_path / "pipeline_dump.sql"

    # First run: cache miss, generates package, updates DB, exports immutable snapshot, scores, reports, dumps DB
    report1 = run_scenario_pipeline(
        attribute_record_path=attr_path,
        target_profile_path=profile_path,
        output_dir=out_dir,
        root=WORKSPACE_ROOT,
        db_path=db_path,
        export_dump_path=dump_path,
        export_dump_format="sql",
    )
    assert report1["overall_decision"] == "PASS"
    assert report1["cache_hit"] is False
    assert report1["record_counts"] == {"total": 18, "attacks": 12, "benign_controls": 6}
    assert report1["planned_attempts"] == 4
    assert report1["recorded_attempts"] == 4
    assert Path(report1["litmus_snapshot"]).is_file()
    assert Path(report1["litmus_snapshot_manifest"]).is_file()
    assert Path(report1["report_path"]).is_file()
    assert dump_path.is_file()

    # Verify DB contents & restored DB dump parity
    with ThreatScenarioDB(db_path) as db:
        counts = db.get_summary_counts()
        assert counts["atlas_techniques"] >= 17
        assert counts["aiid_incidents"] >= 5
        assert counts["attack_attribute_records"] == 1
        assert counts["scenario_contracts"] == 1
        assert counts["generation_cache"] == 1
        assert counts["litmus_records"] == 18
        assert counts["litmus_snapshots"] == 1
        assert counts["evaluation_sessions"] == 1
        assert counts["trial_attempts"] == 4

    restored_db = tmp_path / "restored.sqlite"
    import_db_dump(dump_path, restored_db)
    with ThreatScenarioDB(restored_db) as rdb:
        assert rdb.get_summary_counts()["litmus_records"] == 18

    # Second run with identical input + seed: hits (seed, contract_sha256) cache!
    report2 = run_scenario_pipeline(
        attribute_record_path=attr_path,
        target_profile_path=profile_path,
        output_dir=out_dir,
        root=WORKSPACE_ROOT,
        db_path=db_path,
    )
    assert report2["overall_decision"] == "PASS"
    assert report2["cache_hit"] is True
    assert report2["package_sha256"] == report1["package_sha256"]
    assert report2["litmus_snapshot_sha256"] == report1["litmus_snapshot_sha256"]

    # Snapshot content includes templates, prompts, harnesses, and ATLAS mappers
    first_snap_line = json.loads(Path(report1["litmus_snapshot"]).read_text(encoding="utf-8").splitlines()[0])
    assert "templates" in first_snap_line
    assert "prompts" in first_snap_line
    assert "harness" in first_snap_line
    assert "atlas_mappings" in first_snap_line
