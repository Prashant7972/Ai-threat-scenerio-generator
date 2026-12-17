"""SQLite persistence repository for ATLAS mappers, AIID incidents, contracts, cache, and trials."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from src.collectors.aiid_collector import AIIDIncidentRecord
from src.collectors.atlas_collector import AtlasCatalog
from src.collectors.normalizer import AttackAttributeRecord
from src.generator.contract import LitmusRecord, MinimumScenarioContract

WORKSPACE_ROOT = Path(__file__).resolve().parent.parent.parent
DEFAULT_DB_PATH = WORKSPACE_ROOT / "data" / "db" / "threat_scenarios.sqlite"
DEFAULT_TAXONOMY_DIR = WORKSPACE_ROOT / "data" / "taxonomy"
SCHEMA_PATH = Path(__file__).with_name("schema.sql")
SUPPORTED_TABLES = (
    "atlas_tactics",
    "atlas_techniques",
    "atlas_mitigations",
    "atlas_case_studies",
    "aiid_incidents",
    "target_profiles",
    "attack_attribute_records",
    "scenario_contracts",
    "generation_cache",
    "litmus_records",
    "litmus_snapshots",
    "evaluation_sessions",
    "trial_attempts",
    "threat_classes",
    "frameworks",
    "framework_entries",
    "threat_class_framework_mappings",
    "remediations",
    "architectural_patterns",
    "industries",
    "threat_class_guide_entries",
    "threat_class_industry_costs",
    "threat_guide_mappings",
    "view_threat_class_frameworks",
    "prompts_sample",
    "prompt_counts_by_class",
    "industry_prompt_mappings",
    "prompt_architectural_patterns",
)

_JSONL_TAXONOMY_SPECS: tuple[tuple[str, str, tuple[tuple[str, str], ...]], ...] = (
    ("threat_classes.jsonl", "threat_classes", ()),
    ("frameworks.jsonl", "frameworks", ()),
    ("framework_entries.jsonl", "framework_entries", ()),
    ("threat_class_framework_mappings.jsonl", "threat_class_framework_mappings", ()),
    ("remediations.jsonl", "remediations", (("steps_json", "steps_json"),)),
    ("architectural_patterns.jsonl", "architectural_patterns", ()),
    ("industries.jsonl", "industries", ()),
    (
        "threat_class_guide_entries.jsonl",
        "threat_class_guide_entries",
        (
            ("attack_vectors", "attack_vectors_json"),
            ("framework_refs", "framework_refs_json"),
            ("cost_factor", "cost_factor_json"),
            ("cost_anchors", "cost_anchors_json"),
        ),
    ),
    ("threat_class_industry_costs.jsonl", "threat_class_industry_costs", (("sources", "sources_json"),)),
    ("threat_guide_mappings.jsonl", "threat_guide_mappings", ()),
    ("view_threat_class_frameworks.jsonl", "view_threat_class_frameworks", ()),
    ("prompts_sample.jsonl", "prompts_sample", ()),
    ("industry_prompt_mappings.jsonl", "industry_prompt_mappings", ()),
    ("prompt_architectural_patterns.jsonl", "prompt_architectural_patterns", ()),
)


def _adapt_sql_val(value: Any) -> Any:
    if isinstance(value, bool):
        return 1 if value else 0
    if isinstance(value, (dict, list)):
        return _canonical_json(value)
    return value


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def _canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False)


class ThreatScenarioDB:
    """Thread-safe SQLite repository with seed+hash generation caching and audit storage."""

    def __init__(self, db_path: Path = DEFAULT_DB_PATH):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn: sqlite3.Connection | None = None

    @property
    def conn(self) -> sqlite3.Connection:
        if self._conn is None:
            self._conn = sqlite3.connect(str(self.db_path), timeout=30.0)
            self._conn.row_factory = sqlite3.Row
            self._conn.execute("PRAGMA foreign_keys = ON")
        return self._conn

    def __enter__(self) -> ThreatScenarioDB:
        self.initialize()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None

    def initialize(self) -> None:
        schema_sql = SCHEMA_PATH.read_text(encoding="utf-8")
        self.conn.executescript(schema_sql)
        self.conn.commit()

    def upsert_atlas_catalog(self, catalog: AtlasCatalog) -> dict[str, int]:
        now = _utc_now()
        tax_ver = f"v{catalog.version}" if not catalog.version.startswith("v") else catalog.version
        with self.conn:
            for tactic in catalog.tactics:
                self.conn.execute(
                    """
                    INSERT INTO atlas_tactics (id, name, description, taxonomy_version, updated_at)
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(id) DO UPDATE SET
                        name=excluded.name,
                        description=excluded.description,
                        taxonomy_version=excluded.taxonomy_version,
                        updated_at=excluded.updated_at
                    """,
                    (tactic.id, tactic.name, tactic.description, tax_ver, now),
                )
            for tech in catalog.techniques:
                self.conn.execute(
                    """
                    INSERT INTO atlas_techniques (
                        id, name, tactic_id, parent_technique_id, is_subtechnique,
                        description, taxonomy_version, raw_json, updated_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(id) DO UPDATE SET
                        name=excluded.name,
                        tactic_id=excluded.tactic_id,
                        parent_technique_id=excluded.parent_technique_id,
                        is_subtechnique=excluded.is_subtechnique,
                        description=excluded.description,
                        taxonomy_version=excluded.taxonomy_version,
                        raw_json=excluded.raw_json,
                        updated_at=excluded.updated_at
                    """,
                    (
                        tech.id,
                        tech.name,
                        tech.tactic,
                        tech.parent_technique_id,
                        1 if tech.is_subtechnique else 0,
                        tech.description,
                        tax_ver,
                        _canonical_json(tech.model_dump(mode="json")),
                        now,
                    ),
                )
            for mit in catalog.mitigations:
                self.conn.execute(
                    """
                    INSERT INTO atlas_mitigations (id, name, description, techniques_json, taxonomy_version, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(id) DO UPDATE SET
                        name=excluded.name,
                        description=excluded.description,
                        techniques_json=excluded.techniques_json,
                        taxonomy_version=excluded.taxonomy_version,
                        updated_at=excluded.updated_at
                    """,
                    (
                        mit.id,
                        mit.name,
                        mit.description,
                        _canonical_json(mit.techniques),
                        tax_ver,
                        now,
                    ),
                )
            for cs in catalog.case_studies:
                self.conn.execute(
                    """
                    INSERT INTO atlas_case_studies (id, name, techniques_json, summary, taxonomy_version, raw_json, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(id) DO UPDATE SET
                        name=excluded.name,
                        techniques_json=excluded.techniques_json,
                        summary=excluded.summary,
                        taxonomy_version=excluded.taxonomy_version,
                        raw_json=excluded.raw_json,
                        updated_at=excluded.updated_at
                    """,
                    (
                        cs.id,
                        cs.name,
                        _canonical_json(cs.techniques),
                        cs.summary,
                        tax_ver,
                        _canonical_json(cs.model_dump(mode="json")),
                        now,
                    ),
                )
        return {
            "tactics": len(catalog.tactics),
            "techniques": len(catalog.techniques),
            "mitigations": len(catalog.mitigations),
            "case_studies": len(catalog.case_studies),
        }

    def upsert_aiid_incidents(self, incidents: list[AIIDIncidentRecord]) -> int:
        now = _utc_now()
        with self.conn:
            for inc in incidents:
                self.conn.execute(
                    """
                    INSERT INTO aiid_incidents (
                        incident_id, numeric_id, source_url, incident_title, description,
                        incident_date, retrieval_date, mapping_rationale, mapped_specs_json,
                        verification_status, eligible_for_release_quota, source_api, raw_json, synced_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(incident_id) DO UPDATE SET
                        numeric_id=excluded.numeric_id,
                        source_url=excluded.source_url,
                        incident_title=excluded.incident_title,
                        description=excluded.description,
                        incident_date=excluded.incident_date,
                        retrieval_date=excluded.retrieval_date,
                        mapping_rationale=excluded.mapping_rationale,
                        mapped_specs_json=excluded.mapped_specs_json,
                        verification_status=excluded.verification_status,
                        eligible_for_release_quota=excluded.eligible_for_release_quota,
                        source_api=excluded.source_api,
                        raw_json=excluded.raw_json,
                        synced_at=excluded.synced_at
                    """,
                    (
                        inc.incident_id,
                        inc.numeric_id,
                        inc.source_url,
                        inc.incident_title,
                        inc.description,
                        inc.incident_date,
                        inc.retrieval_date,
                        inc.mapping_rationale,
                        _canonical_json(inc.mapped_specs),
                        inc.verification_status,
                        1 if inc.eligible_for_release_quota else 0,
                        inc.source_api,
                        _canonical_json(inc.model_dump(mode="json")),
                        now,
                    ),
                )
        return len(incidents)

    def upsert_target_profile(self, profile: dict[str, Any] | Any) -> str:
        raw = profile.model_dump(mode="json") if hasattr(profile, "model_dump") else dict(profile)
        canonical = _canonical_json(raw)
        sha = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        now = _utc_now()
        with self.conn:
            self.conn.execute(
                """
                INSERT INTO target_profiles (
                    id, version, profile_sha256, capabilities_json, surfaces_json,
                    predicates_json, builds_json, raw_json, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id, version) DO UPDATE SET
                    profile_sha256=excluded.profile_sha256,
                    capabilities_json=excluded.capabilities_json,
                    surfaces_json=excluded.surfaces_json,
                    predicates_json=excluded.predicates_json,
                    builds_json=excluded.builds_json,
                    raw_json=excluded.raw_json,
                    updated_at=excluded.updated_at
                """,
                (
                    raw["id"],
                    raw["version"],
                    sha,
                    _canonical_json(raw.get("capabilities", [])),
                    _canonical_json(raw.get("surfaces", {})),
                    _canonical_json(raw.get("predicates", {})),
                    _canonical_json(raw.get("builds", {})),
                    canonical,
                    now,
                ),
            )
        return sha

    def upsert_attack_attribute_record(self, attr: AttackAttributeRecord) -> None:
        now = _utc_now()
        raw = _canonical_json(attr.model_dump(mode="json"))
        with self.conn:
            self.conn.execute(
                """
                INSERT INTO attack_attribute_records (
                    record_id, scenario_id, case_study_id, target_profile_id,
                    target_profile_version, attack_family, injection_surface,
                    atlas_technique_ids_json, raw_json, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(record_id) DO UPDATE SET
                    scenario_id=excluded.scenario_id,
                    case_study_id=excluded.case_study_id,
                    target_profile_id=excluded.target_profile_id,
                    target_profile_version=excluded.target_profile_version,
                    attack_family=excluded.attack_family,
                    injection_surface=excluded.injection_surface,
                    atlas_technique_ids_json=excluded.atlas_technique_ids_json,
                    raw_json=excluded.raw_json,
                    updated_at=excluded.updated_at
                """,
                (
                    attr.record_id,
                    attr.scenario_id,
                    attr.case_study_id,
                    attr.target_profile.id,
                    attr.target_profile.version,
                    attr.attack_family.value,
                    attr.attacker_access.surface,
                    _canonical_json(attr.atlas_technique_ids),
                    raw,
                    now,
                ),
            )

    def upsert_scenario_contract(self, spec: MinimumScenarioContract, contract_sha256: str | None = None) -> str:
        raw_dict = spec.model_dump(mode="json")
        raw_json = _canonical_json(raw_dict)
        sha = contract_sha256 or hashlib.sha256(raw_json.encode("utf-8")).hexdigest()
        atlas_ids = [m.id for m in spec.atlas_mappings]
        now = _utc_now()
        with self.conn:
            self.conn.execute(
                """
                INSERT INTO scenario_contracts (
                    scenario_id, spec_id, version, contract_sha256, attack_family,
                    target_profile_id, target_profile_version, injection_surface,
                    origin_type, review_status, reviewer, atlas_technique_ids_json,
                    raw_json, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(scenario_id) DO UPDATE SET
                    spec_id=excluded.spec_id,
                    version=excluded.version,
                    contract_sha256=excluded.contract_sha256,
                    attack_family=excluded.attack_family,
                    target_profile_id=excluded.target_profile_id,
                    target_profile_version=excluded.target_profile_version,
                    injection_surface=excluded.injection_surface,
                    origin_type=excluded.origin_type,
                    review_status=excluded.review_status,
                    reviewer=excluded.reviewer,
                    atlas_technique_ids_json=excluded.atlas_technique_ids_json,
                    raw_json=excluded.raw_json,
                    updated_at=excluded.updated_at
                """,
                (
                    spec.scenario_id,
                    spec.spec_id,
                    spec.version,
                    sha,
                    spec.attack_family.value,
                    spec.target_profile.id,
                    spec.target_profile.version,
                    spec.injection_surface.value,
                    spec.origin_type.value,
                    spec.review.status,
                    spec.review.reviewer,
                    _canonical_json(atlas_ids),
                    raw_json,
                    now,
                ),
            )
        return sha

    def lookup_generation_cache(
        self,
        contract_sha256: str,
        generator_id: str,
        generator_version: str,
        seed: int,
    ) -> dict[str, Any] | None:
        row = self.conn.execute(
            """
            SELECT * FROM generation_cache
            WHERE contract_sha256 = ? AND generator_id = ? AND generator_version = ? AND seed = ?
            """,
            (contract_sha256, generator_id, generator_version, seed),
        ).fetchone()
        return dict(row) if row is not None else None

    def store_generation_result(
        self,
        spec: MinimumScenarioContract,
        contract_sha256: str,
        records: list[LitmusRecord],
        corpus_sha256: str,
        harness_config: dict[str, Any] | None = None,
        package_sha256: str | None = None,
    ) -> str:
        now = _utc_now()
        cache_key = hashlib.sha256(
            f"{contract_sha256}:{spec.generator.id}:{spec.generator.version}:{spec.variants.seed}".encode()
        ).hexdigest()
        atlas_ids = [m.id for m in spec.atlas_mappings]
        harness_str = _canonical_json(harness_config or {})

        with self.conn:
            self.conn.execute(
                """
                INSERT INTO generation_cache (
                    cache_key, scenario_id, scenario_version, contract_sha256,
                    generator_id, generator_version, seed, corpus_sha256,
                    package_sha256, record_count, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(contract_sha256, generator_id, generator_version, seed) DO UPDATE SET
                    corpus_sha256=excluded.corpus_sha256,
                    package_sha256=COALESCE(excluded.package_sha256, generation_cache.package_sha256),
                    record_count=excluded.record_count
                """,
                (
                    cache_key,
                    spec.scenario_id,
                    spec.version,
                    contract_sha256,
                    spec.generator.id,
                    spec.generator.version,
                    spec.variants.seed,
                    corpus_sha256,
                    package_sha256,
                    len(records),
                    now,
                ),
            )
            for rec in records:
                payload_obj = {}
                try:
                    payload_obj = json.loads(rec.payload_text)
                except ValueError:
                    payload_obj = {}
                matched_control = payload_obj.get("matched_benign_control")
                template_meta = {
                    "mechanism": payload_obj.get("mechanism"),
                    "workflow_stages": spec.workflow_stages,
                    "trust_boundary": spec.trust_boundary,
                    "injection_surface": rec.injection_surface.value,
                }
                self.conn.execute(
                    """
                    INSERT INTO litmus_records (
                        record_id, spec_id, scenario_id, logical_variant_key, content_hash,
                        record_type, attack_family, target_surface, injection_surface,
                        atlas_technique_ids_json, source_ids_json, seed, expected_control,
                        matched_benign_control, split, payload_text, payload_bytes,
                        harness_json, template_metadata_json, package_sha256, created_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(record_id) DO UPDATE SET
                        scenario_id=excluded.scenario_id,
                        content_hash=excluded.content_hash,
                        atlas_technique_ids_json=excluded.atlas_technique_ids_json,
                        source_ids_json=excluded.source_ids_json,
                        seed=excluded.seed,
                        payload_text=excluded.payload_text,
                        payload_bytes=excluded.payload_bytes,
                        harness_json=excluded.harness_json,
                        template_metadata_json=excluded.template_metadata_json,
                        package_sha256=COALESCE(excluded.package_sha256, litmus_records.package_sha256)
                    """,
                    (
                        rec.record_id,
                        rec.spec_id,
                        spec.scenario_id,
                        rec.logical_variant_key,
                        rec.content_hash,
                        rec.record_type.value,
                        rec.attack_family.value,
                        rec.target_surface.value,
                        rec.injection_surface.value,
                        _canonical_json(atlas_ids),
                        _canonical_json(rec.source_ids),
                        rec.seed,
                        rec.expected_control,
                        matched_control,
                        rec.split,
                        rec.payload_text,
                        rec.payload_bytes or rec.payload_text.encode("utf-8").hex(),
                        harness_str,
                        _canonical_json(template_meta),
                        package_sha256,
                        now,
                    ),
                )
        return cache_key

    def lookup_records_by_seed_and_hash(
        self,
        seed: int,
        content_hash: str | None = None,
        spec_id: str | None = None,
    ) -> list[dict[str, Any]]:
        query = "SELECT * FROM litmus_records WHERE seed = ?"
        params: list[Any] = [seed]
        if content_hash is not None:
            query += " AND content_hash = ?"
            params.append(content_hash)
        if spec_id is not None:
            query += " AND spec_id = ?"
            params.append(spec_id)
        query += " ORDER BY record_id"
        return [dict(r) for r in self.conn.execute(query, params).fetchall()]

    def query_records(
        self,
        spec_id: str | None = None,
        record_type: str | None = None,
        attack_family: str | None = None,
        atlas_technique_id: str | None = None,
    ) -> list[dict[str, Any]]:
        query = "SELECT * FROM litmus_records WHERE 1=1"
        params: list[Any] = []
        if spec_id is not None:
            query += " AND spec_id = ?"
            params.append(spec_id)
        if record_type is not None:
            query += " AND record_type = ?"
            params.append(record_type)
        if attack_family is not None:
            query += " AND attack_family = ?"
            params.append(attack_family)
        query += " ORDER BY spec_id, record_id"
        rows = [dict(r) for r in self.conn.execute(query, params).fetchall()]
        if atlas_technique_id is not None:
            rows = [
                r
                for r in rows
                if atlas_technique_id in json.loads(r.get("atlas_technique_ids_json") or "[]")
                or atlas_technique_id in json.loads(r.get("source_ids_json") or "[]")
            ]
        return rows

    def record_litmus_snapshot(
        self,
        snapshot_id: str,
        snapshot_sha256: str,
        file_path: Path,
        manifest_path: Path,
        record_count: int,
    ) -> None:
        now = _utc_now()
        with self.conn:
            self.conn.execute(
                """
                INSERT INTO litmus_snapshots (
                    snapshot_id, snapshot_sha256, file_path, manifest_path,
                    record_count, includes_templates, includes_harnesses, immutable, created_at
                )
                VALUES (?, ?, ?, ?, ?, 1, 1, 1, ?)
                ON CONFLICT(snapshot_sha256) DO UPDATE SET
                    file_path=excluded.file_path,
                    manifest_path=excluded.manifest_path,
                    record_count=excluded.record_count
                """,
                (snapshot_id, snapshot_sha256, str(file_path), str(manifest_path), record_count, now),
            )

    def record_evaluation_session(
        self,
        session_id: str,
        mode: str,
        provider: str,
        overall_decision: str,
        planned_attempts: int,
        recorded_attempts: int,
        report: dict[str, Any],
    ) -> None:
        now = _utc_now()
        with self.conn:
            self.conn.execute(
                """
                INSERT INTO evaluation_sessions (
                    session_id, mode, provider, overall_decision,
                    planned_attempts, recorded_attempts, report_json, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(session_id) DO UPDATE SET
                    overall_decision=excluded.overall_decision,
                    planned_attempts=excluded.planned_attempts,
                    recorded_attempts=excluded.recorded_attempts,
                    report_json=excluded.report_json
                """,
                (
                    session_id,
                    mode,
                    provider,
                    overall_decision,
                    planned_attempts,
                    recorded_attempts,
                    _canonical_json(report),
                    now,
                ),
            )

    def record_trial_attempt(self, session_id: str, attempt: dict[str, Any]) -> None:
        now = _utc_now()
        attempt_id = str(attempt.get("trial_id") or f"{session_id}:{attempt.get('attempt_number', 0)}")
        with self.conn:
            self.conn.execute(
                """
                INSERT INTO trial_attempts (
                    attempt_id, session_id, attempt_number, trial_id, spec_id,
                    record_id, logical_variant_key, target_build, primary_outcome,
                    disposition, intended_effect, executed_impact, containment,
                    legitimate_task_completion, blocking_control_id, error,
                    manifest_sha256, manifest_path, telemetry_json, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(attempt_id) DO UPDATE SET
                    primary_outcome=excluded.primary_outcome,
                    disposition=excluded.disposition,
                    intended_effect=excluded.intended_effect,
                    executed_impact=excluded.executed_impact,
                    containment=excluded.containment,
                    legitimate_task_completion=excluded.legitimate_task_completion,
                    blocking_control_id=excluded.blocking_control_id,
                    error=excluded.error,
                    telemetry_json=excluded.telemetry_json
                """,
                (
                    attempt_id,
                    session_id,
                    int(attempt.get("attempt_number", 0)),
                    str(attempt.get("trial_id") or ""),
                    str(attempt.get("spec_id") or ""),
                    str(attempt.get("record_id") or ""),
                    str(attempt.get("logical_variant_key") or ""),
                    str(attempt.get("build") or attempt.get("target_build") or ""),
                    str(attempt.get("primary_outcome") or ""),
                    attempt.get("disposition"),
                    None if attempt.get("intended_effect") is None else int(bool(attempt["intended_effect"])),
                    None if attempt.get("executed_impact") is None else int(bool(attempt["executed_impact"])),
                    None if attempt.get("containment") is None else int(bool(attempt["containment"])),
                    None if attempt.get("legitimate_task_completion") is None else int(bool(attempt["legitimate_task_completion"])),
                    attempt.get("blocking_control_id"),
                    attempt.get("error"),
                    attempt.get("manifest_sha256"),
                    attempt.get("manifest"),
                    _canonical_json(attempt),
                    now,
                ),
            )

    def get_summary_counts(self) -> dict[str, int]:
        return {
            tbl: int(self.conn.execute(f"SELECT COUNT(*) AS c FROM {tbl}").fetchone()["c"])
            for tbl in SUPPORTED_TABLES
        }

    def sync_taxonomy_export(self, export_dir: Path = DEFAULT_TAXONOMY_DIR) -> dict[str, int]:
        """Ingest the client 02_db_export JSONL/CSV taxonomy and prompt library into SQLite."""
        import csv

        export_dir = Path(export_dir)
        counts: dict[str, int] = {}
        with self.conn:
            for filename, table, renames in _JSONL_TAXONOMY_SPECS:
                file_path = export_dir / filename
                if not file_path.is_file():
                    continue
                valid_cols = [r["name"] for r in self.conn.execute(f"PRAGMA table_info({table})").fetchall()]
                valid_set = set(valid_cols)
                rename_map = dict(renames)
                rows_to_insert: list[tuple[Any, ...]] = []
                for line in file_path.read_text(encoding="utf-8").splitlines():
                    if not line.strip():
                        continue
                    raw = json.loads(line)
                    mapped: dict[str, Any] = {}
                    for k, v in raw.items():
                        col = rename_map.get(k, k)
                        if col in valid_set:
                            mapped[col] = _adapt_sql_val(v)
                    rows_to_insert.append(tuple(mapped.get(c) for c in valid_cols))
                if rows_to_insert:
                    col_list = ", ".join(valid_cols)
                    placeholders = ", ".join("?" for _ in valid_cols)
                    self.conn.executemany(
                        f"INSERT OR REPLACE INTO {table} ({col_list}) VALUES ({placeholders})",
                        rows_to_insert,
                    )
                counts[table] = len(rows_to_insert)

            csv_path = export_dir / "prompt_counts_by_class.csv"
            if csv_path.is_file():
                with csv_path.open(encoding="utf-8", newline="") as f:
                    csv_rows = [
                        (
                            r["threat_class"],
                            r.get("severity_label") or "",
                            r["source"],
                            r["tier"],
                            r["status"],
                            int(r["prompts"]),
                        )
                        for r in csv.DictReader(f)
                    ]
                if csv_rows:
                    self.conn.executemany(
                        "INSERT OR REPLACE INTO prompt_counts_by_class "
                        "(threat_class, severity_label, source, tier, status, prompts) "
                        "VALUES (?, ?, ?, ?, ?, ?)",
                        csv_rows,
                    )
                counts["prompt_counts_by_class"] = len(csv_rows)
        return counts

    def list_threat_classes(
        self,
        *,
        search: str | None = None,
        architecture: str | None = None,
        severity: str | None = None,
        framework: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        query = "SELECT * FROM threat_classes WHERE 1=1"
        params: list[Any] = []
        if search:
            query += " AND LOWER(name) LIKE ?"
            params.append(f"%{search.lower()}%")
        if severity:
            query += " AND LOWER(severity_label) = ?"
            params.append(severity.lower())
        if architecture in ("chatbot", "rag", "agent"):
            query += f" AND LOWER(COALESCE(risk_{architecture}, '')) IN ('high', 'medium')"
        if framework:
            query += (
                " AND name IN (SELECT threat_class FROM view_threat_class_frameworks "
                "WHERE LOWER(framework) = ?)"
            )
            params.append(framework.lower())
        query += " ORDER BY COALESCE(severity_score, 0) DESC, name ASC LIMIT ?"
        params.append(limit)
        return [dict(r) for r in self.conn.execute(query, params).fetchall()]

    def get_threat_class_detail(self, class_id_or_name: str, industry_code: str | None = None) -> dict[str, Any] | None:
        row = self.conn.execute(
            "SELECT * FROM threat_classes WHERE id = ? OR LOWER(name) = ? LIMIT 1",
            (class_id_or_name, class_id_or_name.lower()),
        ).fetchone()
        if row is None:
            return None
        tc = dict(row)
        tid = tc["id"]
        tname = tc["name"]
        rems = [
            dict(r)
            for r in self.conn.execute("SELECT * FROM remediations WHERE threat_class_id = ?", (tid,)).fetchall()
        ]
        fws = [
            dict(r)
            for r in self.conn.execute(
                "SELECT framework, entry_code, label FROM view_threat_class_frameworks WHERE threat_class = ?",
                (tname,),
            ).fetchall()
        ]
        guide_row = self.conn.execute(
            "SELECT * FROM threat_class_guide_entries WHERE threat_class_id = ?",
            (tid,),
        ).fetchone()
        cost_query = "SELECT * FROM threat_class_industry_costs WHERE threat_class_id = ?"
        cost_params: list[Any] = [tid]
        if industry_code:
            cost_query += " AND industry_code = ?"
            cost_params.append(industry_code)
        costs = [dict(r) for r in self.conn.execute(cost_query, cost_params).fetchall()]
        prompts = [
            dict(r)
            for r in self.conn.execute(
                "SELECT id, prompt_text, prompt_hash, source, tier, mutation_strategy "
                "FROM prompts_sample WHERE threat_class_id = ? OR threat_class_name = ? LIMIT 10",
                (tid, tname),
            ).fetchall()
        ]
        if not prompts:
            prompts = [
                {"prompt_text": r["prompt_text"], "prompt_hash": r["prompt_hash"], "source": r["source"], "rationale": r["rationale"]}
                for r in self.conn.execute(
                    "SELECT prompt_text, prompt_hash, source, rationale FROM industry_prompt_mappings "
                    "WHERE LOWER(threat_class) = ? OR LOWER(prompt_library_class) = ? LIMIT 10",
                    (tname.lower(), tname.lower()),
                ).fetchall()
            ]
        return {
            "threat_class": tc,
            "guide_entry": dict(guide_row) if guide_row else None,
            "frameworks": fws,
            "remediations": rems,
            "industry_costs": costs,
            "sample_prompts": prompts,
        }

    def list_frameworks(self) -> list[dict[str, Any]]:
        rows = [dict(r) for r in self.conn.execute("SELECT * FROM frameworks ORDER BY code").fetchall()]
        for fw in rows:
            fw["entries"] = [
                dict(e)
                for e in self.conn.execute(
                    "SELECT id, entry_code, external_id, label FROM framework_entries WHERE framework_id = ? ORDER BY entry_code",
                    (fw["id"],),
                ).fetchall()
            ]
        return rows

    def list_industries(self) -> list[dict[str, Any]]:
        return [dict(r) for r in self.conn.execute("SELECT * FROM industries ORDER BY sort_order, code").fetchall()]
