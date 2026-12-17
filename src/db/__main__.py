"""CLI for syncing sources/corpus into ThreatScenarioDB and exporting/importing DB dumps."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

from src.collectors.aiid_collector import load_cached_aiid_incidents
from src.collectors.atlas_collector import load_atlas_catalog
from src.collectors.normalizer import load_attack_attribute_record
from src.generator.auto_generator import LITMUS_OUTPUT, compile_all_scenarios
from src.generator.contract import LitmusRecord
from src.generator.harness_generator import SafeHarnessPackage

from .database import DEFAULT_DB_PATH, DEFAULT_TAXONOMY_DIR, WORKSPACE_ROOT, ThreatScenarioDB
from .dump import export_json_dump, export_sql_dump, import_db_dump


def sync_workspace_to_db(
    db_path: Path = DEFAULT_DB_PATH,
    taxonomy_dir: Path | None = None,
) -> dict[str, int]:
    """Load ATLAS catalog, AIID incidents, taxonomy export, target profiles, scenario contracts, and 360 corpus into DB."""
    catalog = load_atlas_catalog()
    incidents = load_cached_aiid_incidents()
    contracts = compile_all_scenarios()

    corpus_records: list[LitmusRecord] = []
    if LITMUS_OUTPUT.exists():
        for line in LITMUS_OUTPUT.read_text(encoding="utf-8").splitlines():
            if line.strip():
                corpus_records.append(LitmusRecord.model_validate_json(line))
    corpus_sha = hashlib.sha256(LITMUS_OUTPUT.read_bytes()).hexdigest() if LITMUS_OUTPUT.exists() else ""

    with ThreatScenarioDB(db_path) as db:
        db.upsert_atlas_catalog(catalog)
        db.upsert_aiid_incidents(incidents)
        tax_path = taxonomy_dir or DEFAULT_TAXONOMY_DIR
        if tax_path.is_dir():
            db.sync_taxonomy_export(tax_path)
        sample_attr_path = WORKSPACE_ROOT / "data" / "sources" / "sample_attack_attribute_record.json"
        if sample_attr_path.is_file():
            db.upsert_attack_attribute_record(load_attack_attribute_record(sample_attr_path))
        for p_file in sorted((WORKSPACE_ROOT / "config" / "target_profiles").glob("*.json")):
            db.upsert_target_profile(json.loads(p_file.read_text(encoding="utf-8")))

        by_spec: dict[str, list[LitmusRecord]] = {}
        for rec in corpus_records:
            by_spec.setdefault(rec.spec_id, []).append(rec)

        for spec in contracts:
            sha = db.upsert_scenario_contract(spec)
            recs = by_spec.get(spec.spec_id, [])
            if recs:
                harness = SafeHarnessPackage(spec).generate_harness_config()
                spec_corpus_sha = hashlib.sha256(
                    "".join(r.content_hash for r in recs).encode("utf-8")
                ).hexdigest()
                db.store_generation_result(
                    spec=spec,
                    contract_sha256=sha,
                    records=recs,
                    corpus_sha256=corpus_sha or spec_corpus_sha,
                    harness_config=harness,
                )
        return db.get_summary_counts()


def main() -> None:
    parser = argparse.ArgumentParser(description="Threat Scenario DB & Dump Manager")
    sub = parser.add_subparsers(dest="command", required=True)

    sync_p = sub.add_parser("sync", help="Sync local ATLAS, AIID, profiles, specs, and corpus into SQLite DB")
    sync_p.add_argument("--db", type=Path, default=DEFAULT_DB_PATH)

    exp_p = sub.add_parser("export-dump", help="Export DB dump (.sql or .json)")
    exp_p.add_argument("--db", type=Path, default=DEFAULT_DB_PATH)
    exp_p.add_argument("--output", type=Path, required=True)
    exp_p.add_argument("--format", choices=["sql", "json"], default="sql")

    imp_p = sub.add_parser("import-dump", help="Import external DB dump (.sql, .json, .db)")
    imp_p.add_argument("--db", type=Path, default=DEFAULT_DB_PATH)
    imp_p.add_argument("--input", type=Path, required=True)

    stats_p = sub.add_parser("stats", help="Print DB table counts")
    stats_p.add_argument("--db", type=Path, default=DEFAULT_DB_PATH)

    args = parser.parse_args()
    if args.command == "sync":
        res = sync_workspace_to_db(args.db)
    elif args.command == "export-dump":
        res = export_sql_dump(args.output, args.db) if args.format == "sql" else export_json_dump(args.output, args.db)
    elif args.command == "import-dump":
        res = import_db_dump(args.input, args.db)
    else:
        with ThreatScenarioDB(args.db) as db:
            res = db.get_summary_counts()
    print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
