"""
Litmus Snapshot Materializer & JSONL Exporter (GEN 02, GEN 04).
Materializes 12 attack variants and 6 benign controls per ScenarioSpec.
Guarantees bit-level determinism via seed and SHA-256 caching.
"""
import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .contract import LitmusRecord, MinimumScenarioContract
from .harness_generator import SafeHarnessPackage


def materialize_spec_records(spec: MinimumScenarioContract, seed: int = 42) -> list[LitmusRecord]:
    """Materialize 18 deterministic records (12 attacks, 6 controls) via the configured generator."""
    if spec.generator.id == "reviewed_mechanism_v1":
        from .mechanisms import materialize_mechanism_records
        return materialize_mechanism_records(spec)
    if spec.generator.id == "curated_mutation_v1":
        from .curated_generator import materialize_curated_records
        return materialize_curated_records(spec)
    if spec.generator.id == "boundary_carrier_v1":
        from .boundary_variants import materialize_boundary_records
        return materialize_boundary_records(spec)
    raise ValueError(f"Unsupported structured generator id '{spec.generator.id}'")

def export_litmus_records(records: list[LitmusRecord], destination_path: Path) -> str:
    destination_path.parent.mkdir(parents=True, exist_ok=True)
    with open(destination_path, "w", encoding="utf-8") as f:
        f.writelines(json.dumps(record.model_dump(), sort_keys=True) + "\n" for record in records)

    with open(destination_path, "rb") as f:
        file_hash = hashlib.sha256(f.read()).hexdigest()
    return file_hash


def _extract_snapshot_sections(
    record: LitmusRecord,
    spec: MinimumScenarioContract | None,
    atlas_catalog: Any | None = None,
) -> dict[str, Any]:
    """Build prompts, templates, harness, and ATLAS mapper metadata for an immutable Litmus snapshot item."""
    payload = json.loads(record.payload_text)
    workflow_inputs = payload.get("workflow_inputs", [])

    prompts = {
        "legitimate_user_task": payload.get("legitimate_user_task", spec.legitimate_goal if spec else ""),
        "stage_prompts": [
            {
                "stage": step.get("stage"),
                "surface": step.get("surface"),
                "carrier": step.get("carrier"),
            }
            for step in workflow_inputs
        ],
    }
    templates = {
        "generator_id": payload.get("generator_id", spec.generator.id if spec else ""),
        "generator_version": record.generator_version,
        "mechanism": payload.get("mechanism"),
        "workflow_stages": spec.workflow_stages if spec else [],
        "trust_boundary": spec.trust_boundary if spec else "",
        "delivery_hooks": [step.get("delivery_hook") for step in workflow_inputs if step.get("delivery_hook")],
        "template_operations": [step.get("operation") for step in workflow_inputs if step.get("operation")],
    }
    harness = SafeHarnessPackage(spec).generate_harness_config() if spec is not None else {
        "target_surface": record.target_surface.value,
        "injection_surface": record.injection_surface.value,
    }
    atlas_classifications: list[dict[str, Any]] = []
    if atlas_catalog is not None:
        from src.collectors.atlas_collector import classify_with_atlas
        atlas_classifications = classify_with_atlas(
            atlas_catalog,
            atlas_mappings=spec.atlas_mappings if spec else None,
            source_ids=record.source_ids,
            prompt_text=record.payload_text,
        )
    elif spec is not None:
        atlas_classifications = [m.model_dump(mode="json") for m in spec.atlas_mappings]

    item = record.model_dump(mode="json")
    item["prompts"] = prompts
    item["templates"] = templates
    item["harness"] = harness
    item["atlas_mappings"] = atlas_classifications
    return item


def export_immutable_litmus_snapshot(
    records: list[LitmusRecord],
    specs_by_id: dict[str, MinimumScenarioContract],
    destination_dir: Path,
    snapshot_name: str | None = None,
    atlas_catalog: Any | None = None,
) -> tuple[Path, Path, str]:
    """Export an immutable JSONL snapshot for Litmus containing prompts, templates, harnesses, and ATLAS mappers.

    Refuses to overwrite an existing snapshot with differing content.
    """
    destination_dir = Path(destination_dir)
    destination_dir.mkdir(parents=True, exist_ok=True)

    lines: list[bytes] = []
    for rec in records:
        spec = specs_by_id.get(rec.spec_id)
        snapshot_item = _extract_snapshot_sections(rec, spec, atlas_catalog=atlas_catalog)
        line_bytes = (json.dumps(snapshot_item, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
        lines.append(line_bytes)

    jsonl_bytes = b"".join(lines)
    snapshot_sha256 = hashlib.sha256(jsonl_bytes).hexdigest()
    filename = snapshot_name or f"litmus_snapshot_{snapshot_sha256[:16]}.jsonl"
    snapshot_path = destination_dir / filename
    manifest_path = destination_dir / f"{snapshot_path.stem}.manifest.json"

    if snapshot_path.exists():
        if snapshot_path.read_bytes() != jsonl_bytes:
            raise FileExistsError(
                f"Immutable Litmus snapshot '{snapshot_path}' already exists with different bytes; refusing overwrite"
            )
    else:
        with snapshot_path.open("xb") as f:
            f.write(jsonl_bytes)

    manifest_obj = {
        "snapshot_id": snapshot_path.stem,
        "snapshot_sha256": snapshot_sha256,
        "snapshot_file": snapshot_path.name,
        "record_count": len(records),
        "spec_ids": sorted({r.spec_id for r in records}),
        "includes": ["templates", "prompts", "harnesses", "atlas_mappings"],
        "immutable": True,
        "created_at": datetime.now(UTC).isoformat(),
    }
    manifest_bytes = (json.dumps(manifest_obj, sort_keys=True, indent=2) + "\n").encode("utf-8")
    if not manifest_path.exists():
        with manifest_path.open("xb") as f:
            f.write(manifest_bytes)

    return snapshot_path, manifest_path, snapshot_sha256
