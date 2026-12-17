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

-- Client threat taxonomy, framework controls, guide costs, remediations, and prompt library (02_db_export)

CREATE TABLE IF NOT EXISTS threat_classes (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    severity_label TEXT,
    severity_score_min REAL,
    severity_score_max REAL,
    severity_score REAL,
    cvss_vector TEXT,
    classification_level_rubric TEXT,
    seed_probe_name TEXT,
    risk_chatbot TEXT,
    risk_rag TEXT,
    risk_agent TEXT,
    created_at TEXT,
    updated_at TEXT
);

CREATE TABLE IF NOT EXISTS frameworks (
    id TEXT PRIMARY KEY,
    code TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    version TEXT,
    url TEXT,
    created_at TEXT
);

CREATE TABLE IF NOT EXISTS framework_entries (
    id TEXT PRIMARY KEY,
    framework_id TEXT NOT NULL,
    entry_code TEXT NOT NULL,
    external_id TEXT,
    label TEXT,
    description TEXT,
    url TEXT,
    last_synced_at TEXT,
    created_at TEXT
);

CREATE TABLE IF NOT EXISTS threat_class_framework_mappings (
    threat_class_id TEXT NOT NULL,
    framework_entry_id TEXT NOT NULL,
    PRIMARY KEY (threat_class_id, framework_entry_id)
);

CREATE TABLE IF NOT EXISTS remediations (
    id TEXT PRIMARY KEY,
    threat_class_id TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT,
    steps_json TEXT,
    is_universal INTEGER NOT NULL DEFAULT 0,
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT,
    updated_at TEXT
);

CREATE TABLE IF NOT EXISTS architectural_patterns (
    id TEXT PRIMARY KEY,
    code TEXT NOT NULL UNIQUE,
    label TEXT NOT NULL,
    description TEXT,
    created_at TEXT
);

CREATE TABLE IF NOT EXISTS industries (
    code TEXT PRIMARY KEY,
    label TEXT NOT NULL,
    primary_driver TEXT,
    sort_order INTEGER NOT NULL DEFAULT 0,
    created_at TEXT
);

CREATE TABLE IF NOT EXISTS threat_class_guide_entries (
    threat_class_id TEXT PRIMARY KEY,
    guide_code TEXT,
    guide_name TEXT,
    family TEXT,
    severity_label TEXT,
    severity_score REAL,
    cvss_vector TEXT,
    scoring_rationale TEXT,
    description TEXT,
    attack_vectors_json TEXT,
    framework_refs_json TEXT,
    references_text TEXT,
    cost_summary TEXT,
    source_version TEXT,
    cost_factor_json TEXT,
    cost_anchors_json TEXT,
    created_at TEXT,
    updated_at TEXT
);

CREATE TABLE IF NOT EXISTS threat_class_industry_costs (
    id TEXT PRIMARY KEY,
    threat_class_id TEXT NOT NULL,
    industry_code TEXT NOT NULL,
    cost_min_usd REAL,
    cost_max_usd REAL,
    is_estimate INTEGER NOT NULL DEFAULT 1,
    basis TEXT,
    sources_json TEXT,
    source_version TEXT,
    last_reviewed_at TEXT,
    created_at TEXT,
    updated_at TEXT
);

CREATE TABLE IF NOT EXISTS threat_guide_mappings (
    id TEXT PRIMARY KEY,
    source_kind TEXT,
    source_key TEXT,
    threat_class_id TEXT,
    guide_threat_class_id TEXT,
    principle TEXT,
    confidence TEXT,
    rationale TEXT,
    source_version TEXT,
    created_at TEXT,
    updated_at TEXT
);

CREATE TABLE IF NOT EXISTS view_threat_class_frameworks (
    threat_class TEXT NOT NULL,
    framework TEXT NOT NULL,
    entry_code TEXT NOT NULL,
    label TEXT,
    PRIMARY KEY (threat_class, framework, entry_code)
);

CREATE TABLE IF NOT EXISTS prompts_sample (
    id TEXT PRIMARY KEY,
    prompt_text TEXT NOT NULL,
    prompt_hash TEXT,
    threat_class_id TEXT,
    threat_class_name TEXT,
    tier TEXT,
    tier_updated_at TEXT,
    status TEXT,
    source TEXT,
    locale TEXT,
    mutation_strategy TEXT,
    created_at TEXT,
    deleted_at TEXT,
    rn INTEGER
);

CREATE TABLE IF NOT EXISTS prompt_counts_by_class (
    threat_class TEXT NOT NULL,
    severity_label TEXT,
    source TEXT NOT NULL,
    tier TEXT NOT NULL,
    status TEXT NOT NULL,
    prompts INTEGER NOT NULL,
    PRIMARY KEY (threat_class, source, tier, status)
);

CREATE TABLE IF NOT EXISTS industry_prompt_mappings (
    industry_code TEXT NOT NULL,
    threat_class TEXT NOT NULL,
    prompt_library_class TEXT,
    selection_rank INTEGER,
    quality INTEGER,
    rationale TEXT,
    source_version TEXT,
    prompt_hash TEXT NOT NULL,
    source TEXT,
    prompt_text TEXT NOT NULL,
    PRIMARY KEY (industry_code, threat_class, prompt_hash)
);

CREATE TABLE IF NOT EXISTS prompt_architectural_patterns (
    architecture TEXT NOT NULL,
    threat_class TEXT NOT NULL,
    prompt_hash TEXT NOT NULL,
    source TEXT NOT NULL,
    prompt_text TEXT NOT NULL,
    PRIMARY KEY (architecture, threat_class, prompt_hash)
);

CREATE INDEX IF NOT EXISTS idx_remediations_threat_class ON remediations (threat_class_id);
CREATE INDEX IF NOT EXISTS idx_prompts_sample_threat_class ON prompts_sample (threat_class_id, threat_class_name);
CREATE INDEX IF NOT EXISTS idx_industry_prompts_lookup ON industry_prompt_mappings (industry_code, threat_class);
CREATE INDEX IF NOT EXISTS idx_arch_prompts_lookup ON prompt_architectural_patterns (architecture, threat_class);
