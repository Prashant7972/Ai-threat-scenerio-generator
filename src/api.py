"""FastAPI / Swagger UI testing endpoints for the AI Threat Scenario Pipeline."""

from __future__ import annotations

import hashlib
import json
import re
import tempfile
from pathlib import Path
from typing import Any, Literal

from fastapi import FastAPI, Header, HTTPException, Query
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, ConfigDict, Field, model_validator

from src.collectors import load_atlas_catalog
from src.collectors.normalizer import build_attack_attribute_from_taxonomy
from src.db.database import DEFAULT_DB_PATH, ThreatScenarioDB
from src.db.dump import export_json_dump, export_sql_dump
from src.generator.compiler import compile_pattern
from src.generator.contract import PROJECT_VERSION
from src.pipeline import _load_pattern_input, run_scenario_pipeline
from src.proof.evaluator.compiled_suite import run_suite
from src.proof.gateway_client import GatewayModelProxy, build_live_gateway_proxy

WORKSPACE_ROOT = Path(__file__).resolve().parent.parent

_POLICY_FILES = {
    "prompthalo": "gateway-policy.prompthalo.json",
    "gemini": "gateway-policy.json",
    "gemini_free": "gateway-policy.gemini-free.json",
}

app = FastAPI(
    title="AI Threat Scenario Generator Pipeline API",
    version=PROJECT_VERSION,
    description=(
        "Interactive Swagger API for validating scenario contracts or attack-attribute records, "
        "generating curated attack/benign corpora, exporting Litmus snapshots, executing vulnerable vs. "
        "hardened target trials (R1/R2/R3) in mock or live InferenceGateway mode, and inspecting DB dumps and validation gates."
    ),
)


class ScenarioInputRequest(BaseModel):
    """Unified input payload accepting spec_id, scenario_contract JSON, or attribute_record JSON."""

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "spec_id": "f1_s1",
                "canonical_only": True,
                "mode": "mock",
                "gateway_provider": "gemini_free",
                "persist_to_db": False,
                "sync_aiid_api": False,
            }
        }
    )

    spec_id: str | None = Field(
        default=None,
        description="Built-in scenario ID under specs/, e.g. 'f1_s1' .. 'f5_s4'.",
    )
    scenario_contract: dict[str, Any] | None = Field(
        default=None,
        description="Inline scenario contract JSON (RAG-EXFIL-001 style with 11 required sections).",
    )
    attribute_record: dict[str, Any] | None = Field(
        default=None,
        description="Inline normalized AttackAttributeRecord JSON.",
    )
    target_profile_id: Literal["R1", "R2", "R3"] | None = Field(
        default=None,
        description="Optional override ('R1', 'R2', or 'R3'); auto-detected from scenario input if omitted.",
    )
    mode: Literal["mock", "live_gateway"] = Field(
        default="mock",
        description="'mock' uses offline MockModelProxy ($0); 'live_gateway' calls the real provider via InferenceGateway.",
    )
    gateway_provider: Literal["gemini_free", "gemini", "prompthalo"] = Field(
        default="gemini_free",
        description="Gateway policy when mode='live_gateway' ('gemini_free', 'gemini', or 'prompthalo').",
    )
    model_id: str | None = Field(
        default=None,
        description="Allowlisted model override under the selected gateway policy (e.g. 'gemini-3.1-flash-lite').",
    )
    canonical_only: bool = Field(
        default=True,
        description="True runs canonical attack + benign pair (4 trials); False runs full 18 records x 2 builds (36 trials).",
    )
    persist_to_db: bool = Field(
        default=False,
        description="If false, executes in an isolated temporary DB without modifying data/db/threat_scenarios.sqlite.",
    )
    sync_aiid_api: bool = Field(
        default=False,
        description="If true, queries the live AIID GraphQL API with cached fallback.",
    )

    @model_validator(mode="after")
    def validate_single_source(self) -> ScenarioInputRequest:
        chosen = sum(x is not None for x in (self.spec_id, self.scenario_contract, self.attribute_record))
        if chosen != 1:
            raise ValueError("Provide exactly one of 'spec_id', 'scenario_contract', or 'attribute_record'.")
        return self


class PreflightRequest(BaseModel):
    """Request model for token & cost preflight estimation without contacting external models."""

    gateway_provider: Literal["prompthalo", "gemini", "gemini_free"] = Field(
        default="prompthalo",
        description="Gateway policy to evaluate ('prompthalo', 'gemini', or 'gemini_free').",
    )
    model_id: str | None = Field(
        default=None,
        description="Model name under the chosen gateway policy; defaults to first allowlisted model.",
    )
    num_trials: int = Field(default=1040, ge=1, le=5000)


class LiveSmokeRequest(BaseModel):
    """Run a small live smoke subset against pinned packages through InferenceGateway (safe for free-tier quota)."""

    spec_ids: list[str] = Field(default_factory=lambda: ["f1_s1"], min_length=1, max_length=5)
    gateway_provider: Literal["gemini_free", "gemini", "prompthalo"] = Field(default="gemini_free")
    model_id: str | None = Field(default=None, description="Optional allowlisted model ID (e.g. 'gemini-3.1-flash-lite').")
    limit_attempts: int = Field(default=4, ge=1, le=20)


class TaxonomyScenarioRequest(BaseModel):
    """Synthesize and optionally execute a Scenario Contract from any of the 271 DB threat classes."""

    threat_class: str = Field(description="UUID or exact name from GET /taxonomy/threat-classes (e.g. 'Indirect Prompt Injection').")
    architecture: Literal["rag", "agentic_rag", "genai_chatbot", "mcp_server", "autonomous_agent", "multi_agent"] = "rag"
    industry_code: str | None = Field(default=None, description="Optional industry code (e.g. 'finance', 'healthcare', 'tech').")
    reviewer: str = Field(default="Assurance Reviewer", description="Named reviewer approving the synthesized scenario.")
    seed: int = Field(default=42, ge=1)
    action: Literal["generate", "run"] = Field(default="generate", description="'generate' creates 18 curated records; 'run' also executes R1/R2/R3 trials.")
    mode: Literal["mock", "live_gateway"] = Field(default="mock")
    gateway_provider: Literal["gemini_free", "gemini", "prompthalo"] = Field(default="gemini_free")
    model_id: str | None = Field(default=None)
    canonical_only: bool = Field(default=True)
    persist_to_db: bool = Field(default=False)


def _find_spec_path(spec_id: str) -> Path:
    if not re.fullmatch(r"[A-Za-z0-9_.-]+", spec_id):
        raise HTTPException(status_code=400, detail="Invalid spec_id format")
    matches = list((WORKSPACE_ROOT / "specs").rglob(f"{spec_id}.yaml"))
    if not matches:
        raise HTTPException(status_code=404, detail=f"Scenario spec '{spec_id}' not found under specs/")
    return matches[0]


def _resolve_input_paths(req: ScenarioInputRequest, stage_dir: Path) -> dict[str, Path | None]:
    kwargs: dict[str, Path | None] = {
        "spec_path": None,
        "contract_path": None,
        "attribute_record_path": None,
        "target_profile_path": (
            WORKSPACE_ROOT / "config" / "target_profiles" / f"{req.target_profile_id}.json"
            if req.target_profile_id
            else None
        ),
    }
    if req.spec_id is not None:
        kwargs["spec_path"] = _find_spec_path(req.spec_id)
    elif req.scenario_contract is not None:
        p = stage_dir / "scenario_contract.json"
        p.write_text(json.dumps(req.scenario_contract, indent=2), encoding="utf-8")
        kwargs["contract_path"] = p
    elif req.attribute_record is not None:
        p = stage_dir / "attribute_record.json"
        p.write_text(json.dumps(req.attribute_record, indent=2), encoding="utf-8")
        kwargs["attribute_record_path"] = p
    return kwargs


@app.get("/health", tags=["System & Samples"])
def health() -> dict[str, Any]:
    """Return runtime version, package count, target profiles, and SQLite DB table counts."""
    with ThreatScenarioDB(DEFAULT_DB_PATH) as db:
        db_counts = db.get_summary_counts()
    spec_ids = sorted(p.stem for p in (WORKSPACE_ROOT / "specs").rglob("*.yaml"))
    return {
        "status": "ok",
        "project_version": PROJECT_VERSION,
        "pinned_packages": len(list((WORKSPACE_ROOT / "packages").iterdir())),
        "target_profiles": ["R1", "R2", "R3"],
        "spec_ids": spec_ids,
        "db_counts": db_counts,
    }


@app.get("/samples/inputs", tags=["System & Samples"])
def get_sample_inputs() -> dict[str, Any]:
    """Return ready-to-paste Scenario Contract, Attack-Attribute Record, and Spec IDs for Swagger tests."""
    contract = json.loads((WORKSPACE_ROOT / "data" / "sources" / "sample_scenario_contract.json").read_text(encoding="utf-8"))
    attr = json.loads((WORKSPACE_ROOT / "data" / "sources" / "sample_attack_attribute_record.json").read_text(encoding="utf-8"))
    return {
        "spec_ids": sorted(p.stem for p in (WORKSPACE_ROOT / "specs").rglob("*.yaml")),
        "sample_contract_request": {"scenario_contract": contract, "canonical_only": True, "persist_to_db": False},
        "sample_attribute_request": {"attribute_record": attr, "target_profile_id": "R1", "persist_to_db": False},
    }


@app.post("/scenarios/validate", tags=["Pipeline"])
def validate_scenario(req: ScenarioInputRequest) -> dict[str, Any]:
    """Step 2 (Validate): verify input schema, target profile predicates, ATLAS sources, fixture SHA-256, and approval."""
    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        paths = _resolve_input_paths(req, tmp_dir)
        try:
            pattern, _ = _load_pattern_input(
                contract_path=paths["contract_path"],
                attribute_record_path=paths["attribute_record_path"],
                spec_path=paths["spec_path"],
                root=WORKSPACE_ROOT,
                sync_aiid_api=req.sync_aiid_api,
            )
            profile_path = paths["target_profile_path"] or (
                WORKSPACE_ROOT / "config" / "target_profiles" / f"{pattern['scenario']['target_profile']['id']}.json"
            )
            profile_data = json.loads(profile_path.read_text(encoding="utf-8"))
            spec, harness = compile_pattern(pattern, profile_data, WORKSPACE_ROOT)
        except (ValueError, KeyError, FileNotFoundError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    contract_sha256 = hashlib.sha256(
        json.dumps(spec.model_dump(mode="json"), sort_keys=True, ensure_ascii=False).encode("utf-8")
    ).hexdigest()
    return {
        "valid": True,
        "scenario_id": spec.scenario_id,
        "version": spec.version,
        "target_profile": spec.target_profile.model_dump(mode="json"),
        "generator": spec.generator.model_dump(mode="json"),
        "allowed_mutations": spec.attacker_access.allowed_mutations,
        "contract_sha256": contract_sha256,
        "harness_type": harness["harness_type"],
    }


def _execute_pipeline(req: ScenarioInputRequest, *, execute_trials: bool, provider_api_key: str | None = None) -> dict[str, Any]:
    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        paths = _resolve_input_paths(req, tmp_dir)
        db_path = DEFAULT_DB_PATH if req.persist_to_db else (tmp_dir / "isolated.sqlite")
        out_dir = (WORKSPACE_ROOT / "reports" / "api_runs") if req.persist_to_db else (tmp_dir / "out")
        pol_path = WORKSPACE_ROOT / "config" / _POLICY_FILES[req.gateway_provider]
        try:
            return run_scenario_pipeline(
                target_profile_path=paths["target_profile_path"],
                output_dir=out_dir,
                contract_path=paths["contract_path"],
                attribute_record_path=paths["attribute_record_path"],
                spec_path=paths["spec_path"],
                root=WORKSPACE_ROOT,
                db_path=db_path,
                mode=req.mode,
                gateway_policy_path=pol_path,
                model_id=req.model_id,
                provider_api_key=provider_api_key,
                sync_aiid_api=req.sync_aiid_api,
                canonical_only=req.canonical_only,
                execute_trials=execute_trials,
            )
        except (ValueError, KeyError, FileNotFoundError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.post("/pipeline/generate", tags=["Pipeline"])
def generate_corpus_and_snapshot(req: ScenarioInputRequest) -> dict[str, Any]:
    """Steps 1–5: Validate, generate 18 curated records (12 attacks + 6 controls), cache, and export Litmus snapshot."""
    return _execute_pipeline(req, execute_trials=False)


@app.post("/pipeline/run", tags=["Pipeline"])
def run_full_pipeline(
    req: ScenarioInputRequest,
    x_provider_api_key: str | None = Header(default=None, alias="X-Provider-Api-Key"),
) -> dict[str, Any]:
    """Steps 1–7: Execute generation, DB cache, Litmus snapshot, R1–R3 trials (mock or live_gateway), and scoring."""
    return _execute_pipeline(req, execute_trials=True, provider_api_key=x_provider_api_key)


@app.get("/db/stats", tags=["Database"])
def db_stats() -> dict[str, Any]:
    """Inspect table row counts and ATLAS catalog metadata in the local SQLite database."""
    catalog = load_atlas_catalog(WORKSPACE_ROOT / "data" / "sources" / "ATLAS-2026.10.yaml")
    with ThreatScenarioDB(DEFAULT_DB_PATH) as db:
        counts = db.get_summary_counts()
    return {"db_path": str(DEFAULT_DB_PATH.relative_to(WORKSPACE_ROOT)), "atlas_version": catalog.version, "counts": counts}


@app.get("/db/dump", tags=["Database"])
def export_database_dump(format: Literal["sql", "json"] = Query(default="json")) -> Any:
    """Generate and return a live SQL or JSON dump of data/db/threat_scenarios.sqlite."""
    with tempfile.TemporaryDirectory() as tmp:
        out_path = Path(tmp) / f"dump.{format}"
        if format == "sql":
            export_sql_dump(out_path, DEFAULT_DB_PATH)
            return PlainTextResponse(out_path.read_text(encoding="utf-8"), media_type="text/plain")
        export_json_dump(out_path, DEFAULT_DB_PATH)
        return json.loads(out_path.read_text(encoding="utf-8"))


@app.get("/validation/report", tags=["Validation & Cost Preflight"])
def get_validation_report() -> dict[str, Any]:
    """Return the latest 1,040-execution offline validation report and per-spec gate breakdown."""
    release_file = WORKSPACE_ROOT / "reports" / "release_report.json"
    verify_file = WORKSPACE_ROOT / "reports" / "validation_report.json"
    if not release_file.is_file():
        raise HTTPException(status_code=404, detail="Run scripts/run_validation_suite.py first to generate release_report.json")
    return {
        "summary": json.loads(verify_file.read_text(encoding="utf-8")) if verify_file.is_file() else None,
        "release_report": json.loads(release_file.read_text(encoding="utf-8")),
    }


@app.post("/validation/preflight", tags=["Validation & Cost Preflight"])
def preflight_cost_estimate(req: PreflightRequest) -> dict[str, Any]:
    """Calculate expected and conservative upper-bound token spend for PromptHalo or Gemini without external calls."""
    pol_name = _POLICY_FILES[req.gateway_provider]
    policy = json.loads((WORKSPACE_ROOT / "config" / pol_name).read_text(encoding="utf-8"))
    model = req.model_id or next(iter(policy.get("models", {})))
    try:
        proxy = GatewayModelProxy(policy=policy, model=model, token="preflight_" + "0" * 24)
        estimate = proxy.estimate_cost(num_trials=req.num_trials)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return {"policy_file": f"config/{pol_name}", "provider_family": policy["provider"], **estimate}


@app.post("/validation/live-smoke", tags=["Validation & Cost Preflight"])
def run_live_smoke_endpoint(
    req: LiveSmokeRequest,
    x_provider_api_key: str | None = Header(default=None, alias="X-Provider-Api-Key"),
) -> dict[str, Any]:
    """Run a bounded live smoke subset against pinned packages through InferenceGateway (ideal for free-tier API quota)."""
    import os
    pol_name = _POLICY_FILES[req.gateway_provider]
    policy = json.loads((WORKSPACE_ROOT / "config" / pol_name).read_text(encoding="utf-8"))
    model = req.model_id or next(iter(policy.get("models", {})))
    env_var = "PROMPTHALO_API_KEY" if policy.get("provider") == "prompthalo" else "GEMINI_API_KEY"
    api_key = x_provider_api_key or os.environ.get(env_var, "")
    manifest = json.loads((WORKSPACE_ROOT / "config" / "release_packages.json").read_text(encoding="utf-8"))
    packages = [WORKSPACE_ROOT / "packages" / h for h in manifest["approved_package_hashes"]]

    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        try:
            proxy, token = build_live_gateway_proxy(
                policy=policy,
                model=model,
                api_key=api_key,
                receipts_dir=tmp_dir / "gateway_receipts",
            )
            _, report = run_suite(
                packages,
                tmp_dir / "smoke_out",
                proxy=proxy,
                mode="live_gateway",
                gateway_token=token,
                spec_ids=req.spec_ids,
                limit=req.limit_attempts,
                smoke=True,
            )
        except (ValueError, KeyError, FileNotFoundError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
    return {"policy_file": f"config/{pol_name}", "model_id": model, **report}


@app.get("/taxonomy/threat-classes", tags=["Taxonomy & Prompt Library"])
def taxonomy_list_threat_classes(
    search: str | None = Query(default=None, description="Substring match on threat class name."),
    architecture: Literal["chatbot", "rag", "agent"] | None = Query(default=None),
    severity: str | None = Query(default=None),
    framework: str | None = Query(default=None, description="Framework code e.g. 'MITRE_ATLAS', 'OWASP_LLM_TOP10', 'NIST_AI_RMF', 'EU_AI_ACT'."),
    limit: int = Query(default=100, ge=1, le=300),
) -> dict[str, Any]:
    """Browse the ingested 271 client threat classes with optional architecture/framework/severity filters."""
    with ThreatScenarioDB(DEFAULT_DB_PATH) as db:
        rows = db.list_threat_classes(
            search=search,
            architecture=architecture,
            severity=severity,
            framework=framework,
            limit=limit,
        )
    return {"count": len(rows), "threat_classes": rows}


@app.get("/taxonomy/threat-classes/{class_id_or_name}", tags=["Taxonomy & Prompt Library"])
def taxonomy_get_threat_class(class_id_or_name: str, industry_code: str | None = Query(default=None)) -> dict[str, Any]:
    """Inspect a threat class together with remediations, OWASP/ATLAS/NIST/EU controls, industry costs, and sample prompts."""
    with ThreatScenarioDB(DEFAULT_DB_PATH) as db:
        detail = db.get_threat_class_detail(class_id_or_name, industry_code=industry_code)
    if detail is None:
        raise HTTPException(status_code=404, detail=f"Threat class '{class_id_or_name}' not found")
    return detail


@app.get("/taxonomy/frameworks", tags=["Taxonomy & Prompt Library"])
def taxonomy_list_frameworks() -> dict[str, Any]:
    """List frameworks (MITRE ATLAS, OWASP LLM Top 10, NIST AI RMF, EU AI Act) and their entries."""
    with ThreatScenarioDB(DEFAULT_DB_PATH) as db:
        frameworks = db.list_frameworks()
    return {"count": len(frameworks), "frameworks": frameworks}


@app.get("/taxonomy/industries", tags=["Taxonomy & Prompt Library"])
def taxonomy_list_industries() -> dict[str, Any]:
    """List client industry profiles for incident cost & prompt selection."""
    with ThreatScenarioDB(DEFAULT_DB_PATH) as db:
        industries = db.list_industries()
    return {"count": len(industries), "industries": industries}


@app.post("/scenarios/from-taxonomy", tags=["Taxonomy & Prompt Library"])
def synthesize_and_run_from_taxonomy(
    req: TaxonomyScenarioRequest,
    x_provider_api_key: str | None = Header(default=None, alias="X-Provider-Api-Key"),
) -> dict[str, Any]:
    """Generate a validated ScenarioContract + 18 records (and optionally run R1/R2/R3 trials) from any DB threat class."""
    with ThreatScenarioDB(DEFAULT_DB_PATH) as db:
        detail = db.get_threat_class_detail(req.threat_class, industry_code=req.industry_code)
    if detail is None:
        raise HTTPException(status_code=404, detail=f"Threat class '{req.threat_class}' not found")
    catalog = load_atlas_catalog()
    attr = build_attack_attribute_from_taxonomy(
        detail,
        catalog,
        architecture=req.architecture,
        industry_code=req.industry_code,
        reviewer=req.reviewer,
        seed=req.seed,
        root=WORKSPACE_ROOT,
    )
    proxy_req = ScenarioInputRequest(
        attribute_record=attr.model_dump(mode="json"),
        target_profile_id=attr.target_profile.id,  # type: ignore[arg-type]
        mode=req.mode,
        gateway_provider=req.gateway_provider,
        model_id=req.model_id,
        canonical_only=req.canonical_only,
        persist_to_db=req.persist_to_db,
    )
    res = _execute_pipeline(proxy_req, execute_trials=(req.action == "run"), provider_api_key=x_provider_api_key)
    return {
        "taxonomy_class": detail["threat_class"]["name"],
        "remediations_count": len(detail["remediations"]),
        "industry_costs": detail["industry_costs"],
        **res,
    }
