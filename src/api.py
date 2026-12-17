"""FastAPI / Swagger UI testing endpoints for the AI Threat Scenario Pipeline."""

from __future__ import annotations

import hashlib
import json
import re
import tempfile
from pathlib import Path
from typing import Any, Literal

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field, model_validator

from src.collectors import load_atlas_catalog
from src.db.database import DEFAULT_DB_PATH, ThreatScenarioDB
from src.db.dump import export_json_dump, export_sql_dump
from src.generator.compiler import compile_pattern
from src.generator.contract import PROJECT_VERSION
from src.pipeline import _load_pattern_input, run_scenario_pipeline
from src.proof.gateway_client import GatewayModelProxy

WORKSPACE_ROOT = Path(__file__).resolve().parent.parent

app = FastAPI(
    title="AI Threat Scenario Generator Pipeline API",
    version=PROJECT_VERSION,
    description=(
        "Interactive Swagger API for validating scenario contracts or attack-attribute records, "
        "generating curated attack/benign corpora, exporting Litmus snapshots, executing vulnerable vs. "
        "hardened target trials (R1/R2/R3), and inspecting DB dumps and 1,040-execution validation gates."
    ),
)


class ScenarioInputRequest(BaseModel):
    """Unified input payload accepting spec_id, scenario_contract JSON, or attribute_record JSON."""

    spec_id: str | None = Field(
        default=None,
        description="Built-in scenario ID under specs/, e.g. 'f1_s1' .. 'f5_s4'.",
        examples=["f1_s1"],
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

    gateway_provider: Literal["prompthalo", "gemini"] = Field(
        default="prompthalo",
        description="Gateway policy to evaluate ('prompthalo' or 'gemini').",
    )
    model_id: str | None = Field(
        default=None,
        description="Model name under the chosen gateway policy; defaults to first allowlisted model.",
    )
    num_trials: int = Field(default=1040, ge=1, le=5000)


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


def _execute_pipeline(req: ScenarioInputRequest, *, execute_trials: bool) -> dict[str, Any]:
    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        paths = _resolve_input_paths(req, tmp_dir)
        db_path = DEFAULT_DB_PATH if req.persist_to_db else (tmp_dir / "isolated.sqlite")
        out_dir = (WORKSPACE_ROOT / "reports" / "api_runs") if req.persist_to_db else (tmp_dir / "out")
        try:
            return run_scenario_pipeline(
                target_profile_path=paths["target_profile_path"],
                output_dir=out_dir,
                contract_path=paths["contract_path"],
                attribute_record_path=paths["attribute_record_path"],
                spec_path=paths["spec_path"],
                root=WORKSPACE_ROOT,
                db_path=db_path,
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
def run_full_pipeline(req: ScenarioInputRequest) -> dict[str, Any]:
    """Steps 1–7: Execute complete generation, DB cache, Litmus snapshot, R1–R3 vulnerable/hardened trials, and scoring."""
    return _execute_pipeline(req, execute_trials=True)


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
    pol_name = "gateway-policy.prompthalo.json" if req.gateway_provider == "prompthalo" else "gateway-policy.json"
    policy = json.loads((WORKSPACE_ROOT / "config" / pol_name).read_text(encoding="utf-8"))
    model = req.model_id or next(iter(policy.get("models", {})))
    try:
        proxy = GatewayModelProxy(policy=policy, model=model, token="preflight_" + "0" * 24)
        estimate = proxy.estimate_cost(num_trials=req.num_trials)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return {"policy_file": f"config/{pol_name}", "provider_family": policy["provider"], **estimate}
