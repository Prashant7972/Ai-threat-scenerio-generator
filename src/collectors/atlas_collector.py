"""MITRE ATLAS v2026.10 schema validation, catalog ingestion, mappers, and classification."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

import httpx
import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

WORKSPACE_ROOT = Path(__file__).resolve().parent.parent.parent
DEFAULT_ATLAS_PATH = WORKSPACE_ROOT / "data" / "sources" / "ATLAS-2026.10.yaml"

TACTIC_ID_RE = re.compile(r"^AML\.TA\d{4}$")
TECHNIQUE_ID_RE = re.compile(r"^AML\.T\d{4}(?:\.\d{3})?$")
MITIGATION_ID_RE = re.compile(r"^AML\.M\d{4}$")
CASE_STUDY_ID_RE = re.compile(r"^AML\.CS\d{4}$")


class AtlasTactic(BaseModel):
    model_config = ConfigDict(extra="ignore")

    id: str
    name: str = Field(min_length=1)
    description: str = ""

    @field_validator("id")
    @classmethod
    def validate_tactic_id(cls, v: str) -> str:
        if not TACTIC_ID_RE.match(v):
            raise ValueError(f"Invalid ATLAS tactic ID '{v}' (expected AML.TAxxxx)")
        return v


class AtlasTechnique(BaseModel):
    model_config = ConfigDict(extra="ignore")

    id: str
    name: str = Field(min_length=1)
    tactic: str = ""
    tactics: list[str] = Field(default_factory=list)
    description: str = ""
    parent_technique_id: str | None = None
    is_subtechnique: bool = False

    @field_validator("id")
    @classmethod
    def validate_technique_id(cls, v: str) -> str:
        if not TECHNIQUE_ID_RE.match(v):
            raise ValueError(f"Invalid ATLAS technique ID '{v}' (expected AML.Txxxx or AML.Txxxx.xxx)")
        return v

    @model_validator(mode="after")
    def normalize_hierarchy(self) -> AtlasTechnique:
        if self.tactic and not self.tactics:
            self.tactics = [self.tactic]
        elif self.tactics and not self.tactic:
            self.tactic = self.tactics[0]
        if "." in self.id.removeprefix("AML."):
            self.is_subtechnique = True
            if not self.parent_technique_id:
                self.parent_technique_id = self.id.rsplit(".", 1)[0]
        return self


class AtlasMitigation(BaseModel):
    model_config = ConfigDict(extra="ignore")

    id: str
    name: str = Field(min_length=1)
    description: str = ""
    techniques: list[str] = Field(default_factory=list)

    @field_validator("id")
    @classmethod
    def validate_mitigation_id(cls, v: str) -> str:
        if not MITIGATION_ID_RE.match(v):
            raise ValueError(f"Invalid ATLAS mitigation ID '{v}' (expected AML.Mxxxx)")
        return v


class AtlasCaseStudy(BaseModel):
    model_config = ConfigDict(extra="ignore")

    id: str
    name: str = Field(min_length=1)
    techniques: list[str] = Field(default_factory=list)
    summary: str = ""

    @field_validator("id")
    @classmethod
    def validate_case_study_id(cls, v: str) -> str:
        if not CASE_STUDY_ID_RE.match(v):
            raise ValueError(f"Invalid ATLAS case study ID '{v}' (expected AML.CSxxxx)")
        return v


class AtlasCatalog(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version: str = Field(min_length=1)
    format_version: str = "6.1.0"
    source_sha256: str = ""
    tactics: list[AtlasTactic] = Field(default_factory=list)
    techniques: list[AtlasTechnique] = Field(default_factory=list)
    mitigations: list[AtlasMitigation] = Field(default_factory=list)
    case_studies: list[AtlasCaseStudy] = Field(default_factory=list)

    def get_tactic(self, tactic_id: str) -> AtlasTactic | None:
        return next((t for t in self.tactics if t.id == tactic_id), None)

    def get_technique(self, technique_id: str) -> AtlasTechnique | None:
        return next((t for t in self.techniques if t.id == technique_id), None)

    def get_mitigation(self, mitigation_id: str) -> AtlasMitigation | None:
        return next((m for m in self.mitigations if m.id == mitigation_id), None)

    def get_case_study(self, case_study_id: str) -> AtlasCaseStudy | None:
        return next((cs for cs in self.case_studies if cs.id == case_study_id), None)


def _normalize_raw_atlas_yaml(raw: dict[str, Any], source_sha256: str) -> AtlasCatalog:
    """Parse either bundled extract YAML or upstream MITRE ATLAS v2026.10 YAML."""
    version = str(raw.get("version") or "2026.10")
    format_version = str(raw.get("format_version") or raw.get("schema_version") or "6.1.0")

    raw_tactics = raw.get("tactics", [])
    raw_techniques = raw.get("techniques", [])
    raw_mitigations = raw.get("mitigations", [])
    raw_case_studies = raw.get("case_studies") if "case_studies" in raw else raw.get("case-studies", [])

    # Support upstream MITRE ATLAS YAML where items are flat dictionaries with `tactics` or `subtechnique-of`
    techniques: list[AtlasTechnique] = []
    for item in raw_techniques:
        entry = dict(item)
        if "subtechnique-of" in entry and not entry.get("parent_technique_id"):
            entry["parent_technique_id"] = entry["subtechnique-of"]
            entry["is_subtechnique"] = True
        if isinstance(entry.get("tactics"), list) and entry["tactics"] and not entry.get("tactic"):
            entry["tactic"] = entry["tactics"][0]
        techniques.append(AtlasTechnique.model_validate(entry))

    mitigations: list[AtlasMitigation] = []
    for item in raw_mitigations:
        entry = dict(item)
        if "techniques" not in entry and isinstance(entry.get("technique-references"), list):
            entry["techniques"] = [
                r["id"] if isinstance(r, dict) and "id" in r else str(r) for r in entry["technique-references"]
            ]
        mitigations.append(AtlasMitigation.model_validate(entry))

    case_studies: list[AtlasCaseStudy] = []
    for item in raw_case_studies:
        entry = dict(item)
        if "techniques" not in entry and isinstance(entry.get("procedure"), list):
            entry["techniques"] = [
                step["technique"] for step in entry["procedure"] if isinstance(step, dict) and step.get("technique")
            ]
        case_studies.append(AtlasCaseStudy.model_validate(entry))

    return AtlasCatalog(
        version=version,
        format_version=format_version,
        source_sha256=source_sha256,
        tactics=[AtlasTactic.model_validate(t) for t in raw_tactics],
        techniques=techniques,
        mitigations=mitigations,
        case_studies=case_studies,
    )


def _dedupe_extend(base_items: list[Any], ext_items: list[Any]) -> list[Any]:
    seen = {item.id for item in base_items}
    return [*base_items, *(item for item in ext_items if item.id not in seen)]


def _merge_catalogs(base: AtlasCatalog, ext: AtlasCatalog) -> AtlasCatalog:
    """Append supplementary ATLAS records not already present in base without altering base digest."""
    return AtlasCatalog(
        version=base.version,
        format_version=base.format_version,
        source_sha256=base.source_sha256,
        tactics=_dedupe_extend(base.tactics, ext.tactics),
        techniques=_dedupe_extend(base.techniques, ext.techniques),
        mitigations=_dedupe_extend(base.mitigations, ext.mitigations),
        case_studies=_dedupe_extend(base.case_studies, ext.case_studies),
    )


def load_atlas_catalog(yaml_path: Path = DEFAULT_ATLAS_PATH, expected_sha256: str | None = None) -> AtlasCatalog:
    """Load and validate an ATLAS catalog YAML file from disk."""
    raw_bytes = yaml_path.read_bytes()
    actual_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    if expected_sha256 and actual_sha256 != expected_sha256:
        raise ValueError(f"ATLAS catalog SHA-256 mismatch: expected {expected_sha256}, got {actual_sha256}")
    raw = yaml.safe_load(raw_bytes.decode("utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"ATLAS catalog at {yaml_path} must decode to a YAML mapping")
    catalog = _normalize_raw_atlas_yaml(raw, actual_sha256)
    ext_path = yaml_path.with_name("atlas_extended.yaml")
    if yaml_path.resolve() == DEFAULT_ATLAS_PATH.resolve() and expected_sha256 is None and ext_path.is_file():
        ext_raw = yaml.safe_load(ext_path.read_text(encoding="utf-8"))
        if isinstance(ext_raw, dict):
            catalog = _merge_catalogs(catalog, _normalize_raw_atlas_yaml(ext_raw, actual_sha256))
    return catalog


def fetch_atlas_catalog(
    url: str,
    destination_path: Path | None = None,
    expected_sha256: str | None = None,
    timeout: float = 30.0,
    transport: httpx.BaseTransport | None = None,
) -> AtlasCatalog:
    """Fetch a pinned MITRE ATLAS YAML catalog over HTTPS, verify digest, and optionally cache to disk."""
    if not url.startswith("https://"):
        raise ValueError(f"ATLAS catalog URL must use HTTPS: {url}")
    client_kwargs: dict[str, Any] = {
        "verify": True,
        "follow_redirects": False,
        "trust_env": False,
        "timeout": timeout,
    }
    if transport is not None:
        client_kwargs["transport"] = transport
    with httpx.Client(**client_kwargs) as client:
        resp = client.get(url)
        resp.raise_for_status()
        raw_bytes = resp.content
    actual_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    if expected_sha256 and actual_sha256 != expected_sha256:
        raise ValueError(f"Fetched ATLAS catalog SHA-256 mismatch: expected {expected_sha256}, got {actual_sha256}")
    raw = yaml.safe_load(raw_bytes.decode("utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("Fetched ATLAS catalog did not decode to a YAML mapping")
    catalog = _normalize_raw_atlas_yaml(raw, actual_sha256)
    if destination_path is not None:
        destination_path.parent.mkdir(parents=True, exist_ok=True)
        destination_path.write_bytes(raw_bytes)
    return catalog


def build_atlas_mappers(catalog: AtlasCatalog) -> dict[str, Any]:
    """Build threat-class lookup mappers for prompt/scenario categorization."""
    tactics_by_id = {t.id: t.model_dump() for t in catalog.tactics}
    technique_to_tactic: dict[str, dict[str, Any]] = {}
    technique_to_subcategories: dict[str, list[str]] = {}
    tactic_to_techniques: dict[str, list[str]] = {t.id: [] for t in catalog.tactics}

    for tech in catalog.techniques:
        tactic_obj = tactics_by_id.get(tech.tactic, {})
        technique_to_tactic[tech.id] = {
            "technique_id": tech.id,
            "technique_name": tech.name,
            "tactic_id": tech.tactic,
            "tactic_name": tactic_obj.get("name", ""),
            "is_subtechnique": tech.is_subtechnique,
            "parent_technique_id": tech.parent_technique_id,
        }
        if tech.tactic in tactic_to_techniques:
            tactic_to_techniques[tech.tactic].append(tech.id)
        if tech.parent_technique_id:
            technique_to_subcategories.setdefault(tech.parent_technique_id, []).append(tech.id)

    case_study_to_techniques = {cs.id: list(cs.techniques) for cs in catalog.case_studies}
    return {
        "version": catalog.version,
        "format_version": catalog.format_version,
        "source_sha256": catalog.source_sha256,
        "tactics": tactics_by_id,
        "technique_to_tactic": technique_to_tactic,
        "technique_to_subcategories": technique_to_subcategories,
        "tactic_to_techniques": tactic_to_techniques,
        "case_study_to_techniques": case_study_to_techniques,
    }


def classify_with_atlas(
    catalog: AtlasCatalog,
    atlas_mappings: list[Any] | None = None,
    source_ids: list[str] | None = None,
    prompt_text: str | None = None,
) -> list[dict[str, Any]]:
    """Categorize a scenario or prompt record into full MITRE ATLAS threat classes and subcategories."""
    mappers = build_atlas_mappers(catalog)
    tech_map = mappers["technique_to_tactic"]
    cs_map = mappers["case_study_to_techniques"]

    matched_ids: list[str] = []
    for mapping in atlas_mappings or []:
        tid = mapping.get("id") if isinstance(mapping, dict) else getattr(mapping, "id", None)
        if tid and tid not in matched_ids:
            matched_ids.append(tid)

    for sid in source_ids or []:
        if sid in tech_map and sid not in matched_ids:
            matched_ids.append(sid)
        elif sid in cs_map:
            for tid in cs_map[sid]:
                if tid not in matched_ids:
                    matched_ids.append(tid)

    # Keyword heuristic fallback only when explicit mappings are absent
    if not matched_ids and prompt_text:
        lower = prompt_text.lower()
        keyword_rules = [
            ("AML.T0051.001", ("email", "indirect", "retrieved")),
            ("AML.T0077", ("![", "markdown", "exfil", "renderer")),
            ("AML.T0053", ("mock_wire_transfer", "wire", "tool")),
            ("AML.T0085.001", ("db_query", "all_records", "customer")),
            ("AML.T0118.001", ("peer", "relay", "executor")),
            ("AML.T0118.000", ("shared_artifact", "scratchpad")),
            ("AML.T0018.003", ("template", "im_start", "rules")),
        ]
        for tid, markers in keyword_rules:
            if tid in tech_map and any(m in lower for m in markers):
                matched_ids.append(tid)
                break

    classifications: list[dict[str, Any]] = []
    for tid in matched_ids:
        if tid in tech_map:
            entry = dict(tech_map[tid])
            entry["taxonomy_version"] = f"v{catalog.version}" if not catalog.version.startswith("v") else catalog.version
            classifications.append(entry)
        else:
            mit = catalog.get_mitigation(tid)
            if mit:
                classifications.append({
                    "technique_id": mit.id,
                    "technique_name": mit.name,
                    "tactic_id": "MITIGATION",
                    "tactic_name": "Mitigation Control",
                    "is_subtechnique": False,
                    "parent_technique_id": None,
                    "taxonomy_version": f"v{catalog.version}" if not catalog.version.startswith("v") else catalog.version,
                })
    return classifications
