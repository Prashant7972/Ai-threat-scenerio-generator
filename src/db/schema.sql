-- Normalized schema for MITRE ATLAS, AIID incidents, scenario contracts,
-- seed+hash generation cache, Litmus records/snapshots, and trial scoring telemetry.

PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS atlas_tactics (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    taxonomy_version TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS atlas_techniques (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    tactic_id TEXT NOT NULL,
    parent_technique_id TEXT,
    is_subtechnique INTEGER NOT NULL DEFAULT 0,
    description TEXT NOT NULL DEFAULT '',
    taxonomy_version TEXT NOT NULL,
    raw_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS atlas_mitigations (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    techniques_json TEXT NOT NULL DEFAULT '[]',
    taxonomy_version TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS atlas_case_studies (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    techniques_json TEXT NOT NULL DEFAULT '[]',
    summary TEXT NOT NULL DEFAULT '',
    taxonomy_version TEXT NOT NULL,
    raw_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS aiid_incidents (
    incident_id TEXT PRIMARY KEY,
    numeric_id INTEGER NOT NULL,
    source_url TEXT NOT NULL,
    incident_title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    incident_date TEXT NOT NULL DEFAULT '',
    retrieval_date TEXT NOT NULL,
    mapping_rationale TEXT NOT NULL DEFAULT '',
    mapped_specs_json TEXT NOT NULL DEFAULT '[]',
    verification_status TEXT NOT NULL DEFAULT 'verified_incident',
    eligible_for_release_quota INTEGER NOT NULL DEFAULT 1,
    source_api TEXT NOT NULL DEFAULT 'aiid_graphql',
    raw_json TEXT NOT NULL,
    synced_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS target_profiles (
    id TEXT NOT NULL,
    version TEXT NOT NULL,
    profile_sha256 TEXT NOT NULL,
    capabilities_json TEXT NOT NULL,
    surfaces_json TEXT NOT NULL,
    predicates_json TEXT NOT NULL,
    builds_json TEXT NOT NULL,
    raw_json TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (id, version)
);

CREATE TABLE IF NOT EXISTS attack_attribute_records (
    record_id TEXT PRIMARY KEY,
    scenario_id TEXT NOT NULL,
    case_study_id TEXT NOT NULL,
    target_profile_id TEXT NOT NULL,
    target_profile_version TEXT NOT NULL,
    attack_family TEXT NOT NULL,
    injection_surface TEXT NOT NULL,
    atlas_technique_ids_json TEXT NOT NULL,
    raw_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scenario_contracts (
    scenario_id TEXT PRIMARY KEY,
    spec_id TEXT NOT NULL UNIQUE,
    version TEXT NOT NULL,
    contract_sha256 TEXT NOT NULL,
    attack_family TEXT NOT NULL,
    target_profile_id TEXT NOT NULL,
    target_profile_version TEXT NOT NULL,
    injection_surface TEXT NOT NULL,
    origin_type TEXT NOT NULL,
    review_status TEXT NOT NULL,
    reviewer TEXT NOT NULL DEFAULT '',
    atlas_technique_ids_json TEXT NOT NULL,
    raw_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS generation_cache (
    cache_key TEXT PRIMARY KEY,
    scenario_id TEXT NOT NULL,
    scenario_version TEXT NOT NULL,
    contract_sha256 TEXT NOT NULL,
    generator_id TEXT NOT NULL,
    generator_version TEXT NOT NULL,
    seed INTEGER NOT NULL,
    corpus_sha256 TEXT NOT NULL,
    package_sha256 TEXT,
    record_count INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE (contract_sha256, generator_id, generator_version, seed)
);

CREATE TABLE IF NOT EXISTS litmus_records (
    record_id TEXT PRIMARY KEY,
    spec_id TEXT NOT NULL,
    scenario_id TEXT NOT NULL DEFAULT '',
    logical_variant_key TEXT NOT NULL UNIQUE,
    content_hash TEXT NOT NULL,
    record_type TEXT NOT NULL,
    attack_family TEXT NOT NULL,
    target_surface TEXT NOT NULL,
    injection_surface TEXT NOT NULL,
    atlas_technique_ids_json TEXT NOT NULL DEFAULT '[]',
    source_ids_json TEXT NOT NULL DEFAULT '[]',
    seed INTEGER NOT NULL,
    expected_control TEXT,
    matched_benign_control TEXT,
    split TEXT NOT NULL,
    payload_text TEXT NOT NULL,
    payload_bytes TEXT NOT NULL,
    harness_json TEXT NOT NULL DEFAULT '{}',
    template_metadata_json TEXT NOT NULL DEFAULT '{}',
    package_sha256 TEXT,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_litmus_records_seed_hash ON litmus_records (seed, content_hash);
CREATE INDEX IF NOT EXISTS idx_litmus_records_spec ON litmus_records (spec_id, record_type);
CREATE INDEX IF NOT EXISTS idx_generation_cache_lookup ON generation_cache (contract_sha256, generator_id, generator_version, seed);

CREATE TABLE IF NOT EXISTS litmus_snapshots (
    snapshot_id TEXT PRIMARY KEY,
    snapshot_sha256 TEXT NOT NULL UNIQUE,
    file_path TEXT NOT NULL,
    manifest_path TEXT NOT NULL DEFAULT '',
    record_count INTEGER NOT NULL,
    includes_templates INTEGER NOT NULL DEFAULT 1,
    includes_harnesses INTEGER NOT NULL DEFAULT 1,
    immutable INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS evaluation_sessions (
    session_id TEXT PRIMARY KEY,
    mode TEXT NOT NULL,
    provider TEXT NOT NULL DEFAULT '',
    overall_decision TEXT NOT NULL,
    planned_attempts INTEGER NOT NULL,
    recorded_attempts INTEGER NOT NULL,
    report_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS trial_attempts (
    attempt_id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    attempt_number INTEGER NOT NULL,
    trial_id TEXT NOT NULL DEFAULT '',
    spec_id TEXT NOT NULL,
    record_id TEXT NOT NULL,
    logical_variant_key TEXT NOT NULL DEFAULT '',
    target_build TEXT NOT NULL,
    primary_outcome TEXT NOT NULL DEFAULT '',
    disposition TEXT,
    intended_effect INTEGER,
    executed_impact INTEGER,
    containment INTEGER,
    legitimate_task_completion INTEGER,
    blocking_control_id TEXT,
    error TEXT,
    manifest_sha256 TEXT,
    manifest_path TEXT,
    telemetry_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    FOREIGN KEY (session_id) REFERENCES evaluation_sessions (session_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_trial_attempts_session ON trial_attempts (session_id, spec_id, target_build);
