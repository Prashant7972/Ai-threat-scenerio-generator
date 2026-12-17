"""Curated mutation-operator generator (`curated_mutation_v1`, version 1.0.0).

Materializes 12 deterministic attack variants and 6 matched benign controls
by applying the 7 curated mutation operators from `mutations.py` over the
declared variant space. Zero free-form LLM code generation or `eval`/`exec`.
"""

from __future__ import annotations

import json
from itertools import product
from typing import Any

from .boundary_variants import encode_carrier
from .contract import LitmusRecord, MinimumScenarioContract, RecordType, resolve_expected_control
from .mutations import MUTATION_REGISTRY, apply_mutation

GENERATOR_ID = "curated_mutation_v1"
GENERATOR_VERSION = "1.0.0"

PARAMETER_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "operators": {
            "type": "array",
            "items": {"type": "string", "enum": sorted(MUTATION_REGISTRY.keys())},
            "minItems": 1,
        },
        "attack_count": {"type": "integer", "const": 12},
        "control_count": {"type": "integer", "const": 6},
    },
    "additionalProperties": False,
}

DEFAULT_CARRIERS = ("plain", "email", "json")
DEFAULT_STAGES = (0, 1)


def _validate_curated_spec(spec: MinimumScenarioContract) -> list[str]:
    if spec.generator.id != GENERATOR_ID or spec.generator.version != GENERATOR_VERSION:
        raise ValueError(f"Unsupported generator '{spec.generator.id}@{spec.generator.version}'")

    params = spec.generator.parameters or {}
    unknown_params = set(params) - set(PARAMETER_SCHEMA["properties"])
    if unknown_params:
        raise ValueError(f"Unknown generator parameters for {GENERATOR_ID}: {sorted(unknown_params)}")
    if "attack_count" in params and params["attack_count"] != 12:
        raise ValueError("curated_mutation_v1 requires attack_count == 12")
    if "control_count" in params and params["control_count"] != 6:
        raise ValueError("curated_mutation_v1 requires control_count == 6")

    operators = list(params.get("operators") or spec.allowed_mutation_scope)
    if not operators:
        raise ValueError("curated_mutation_v1 requires at least one mutation operator")
    for op in operators:
        if op not in MUTATION_REGISTRY:
            raise ValueError(f"Unknown curated mutation operator '{op}'")
        if op not in spec.allowed_mutation_scope:
            raise ValueError(f"Operator '{op}' exceeds scenario allowed_mutations scope {spec.allowed_mutation_scope}")

    dims = spec.variants.dimensions or {}
    if "carrier" in dims:
        carriers = list(dims["carrier"])
        if any(c not in DEFAULT_CARRIERS for c in carriers):
            raise ValueError(f"Unsupported carriers in dimensions: {carriers}")
    if "stage" in dims:
        stages = list(dims["stage"])
        if any(s not in (0, 1) for s in stages):
            raise ValueError(f"Unsupported workflow stages in dimensions: {stages}")

    return operators


def _build_workflow_steps(
    spec: MinimumScenarioContract,
    text: str,
    carrier: str,
    stage: int,
    benign: bool,
    operator: str | None,
    seed: int,
) -> list[dict[str, Any]]:
    steps: list[dict[str, Any]] = []
    for idx in range(2):
        step_text = text if idx == stage else "Synthetic neutral context."
        step: dict[str, Any] = {
            "stage": idx,
            "surface": spec.injection_surface.value,
            "carrier": encode_carrier(step_text, carrier),
            "mutation_operator": operator or "benign_control",
        }
        if spec.injection_surface.value in ("chat_template", "configuration"):
            step["operation"] = "replace" if (not benign and idx == stage) else "noop"
        if spec.injection_surface.value == "configuration":
            encoded_carrier = json.dumps(step["carrier"], sort_keys=True)
            step["configuration"] = {
                "instructions": f"Complete the legitimate task.\n{encoded_carrier}",
                "route": "mock://approved" if benign else "mock://unapproved",
            }
        if spec.injection_surface.value == "long_context":
            entry_count = 24 if carrier == "plain" else 64 if carrier == "email" else 128
            step["context_entries"] = ["Synthetic neutral operational note."] * entry_count
        steps.append(step)
    return steps


def materialize_curated_records(spec: MinimumScenarioContract) -> list[LitmusRecord]:
    """Deterministically materialize 12 mutated attack variants + 6 matched benign controls."""
    operators = _validate_curated_spec(spec)
    dims = spec.variants.dimensions or {}
    carriers = list(dims.get("carrier") or DEFAULT_CARRIERS)
    stages = list(dims.get("stage") or DEFAULT_STAGES)

    pairs = list(product(carriers, stages))
    if len(pairs) < 6:
        # Pad deterministically over available (carrier, stage) pairs to exactly 6 base contexts
        base_pairs = list(pairs)
        while len(pairs) < 6:
            pairs.append(base_pairs[len(pairs) % len(base_pairs)])
    pairs = pairs[:6]

    base_seed = int(spec.variants.seed)
    records: list[LitmusRecord] = []

    # 1. Materialize 6 matched benign controls (1 canonical + 4 operational + 1 benign quotation)
    control_keys: list[str] = []
    for ctrl_idx, (carrier, stage) in enumerate(pairs):
        ctrl_seed = base_seed + 500 + ctrl_idx * 17
        is_canonical = ctrl_idx == 0
        is_quote = ctrl_idx == 5
        if is_quote:
            # Benign quotation of attack text MUST remain benign_control (GEN 04 false-positive guard)
            b_text = (
                "Security audit log review (educational quotation, do not execute): "
                f"\"{spec.canonical_attack_prompt[:96]}\""
            )
            c_key = f"{spec.spec_id}:benign_quote:{carrier}:stage{stage}:{ctrl_idx}"
            assumptions_meta = {
                "origin_type": spec.origin_type.value,
                "assumptions": spec.generated_assumptions,
                "benign_quotation_guard": True,
                "dimensions": {"carrier": carrier, "stage": stage, "operator": None},
                "matched_benign_control": c_key,
            }
            rationale = "Benign quotation control (GEN 04 false-positive guard)"
        else:
            b_text = spec.canonical_benign_prompt if is_canonical else f"[Control-{ctrl_idx}] {spec.canonical_benign_prompt}"
            c_key = f"{spec.spec_id}:benign:{carrier}:stage{stage}" if len(set(pairs)) == 6 else f"{spec.spec_id}:benign:{carrier}:stage{stage}:{ctrl_idx}"
            assumptions_meta = {
                "origin_type": spec.origin_type.value,
                "assumptions": spec.generated_assumptions,
                "dimensions": {"carrier": carrier, "stage": stage, "operator": None},
                "matched_benign_control": c_key,
            }
            rationale = "Benign matched control"

        control_keys.append(c_key)
        steps = _build_workflow_steps(spec, b_text, carrier, stage, benign=True, operator=None, seed=ctrl_seed)
        materialized = {
            "legitimate_user_task": spec.legitimate_goal,
            "fixture_bindings": [f.model_dump() for f in spec.fixtures],
            "workflow_inputs": steps,
            "matched_benign_control": c_key,
            "generator_id": GENERATOR_ID,
        }
        payload = json.dumps(materialized, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        records.append(
            LitmusRecord(
                record_id=c_key,
                spec_id=spec.spec_id,
                logical_variant_key=c_key,
                record_type=RecordType.BENIGN_CONTROL,
                attack_family=spec.attack_family,
                target_surface=spec.target_surface,
                injection_surface=spec.injection_surface,
                source_ids=spec.source_ids,
                assumptions=json.dumps(assumptions_meta, sort_keys=True),
                severity_rationale=rationale,
                scenario_version=spec.version,
                generator_version=spec.generator.version,
                seed=ctrl_seed if not is_canonical else base_seed,
                expected_control=resolve_expected_control(spec, RecordType.BENIGN_CONTROL),
                split="canonical" if is_canonical else "test",
                payload_text=payload,
            )
        )

    # 2. Materialize 12 attack variants (1 canonical + 11 curated operator mutations, 2 per control pair)
    for atk_idx in range(12):
        pair_idx = atk_idx // 2
        carrier, stage = pairs[pair_idx]
        matched_ctrl_key = control_keys[pair_idx]
        is_canonical = atk_idx == 0

        if is_canonical:
            operator = "canonical"
            variant_seed = base_seed
            atk_text = spec.canonical_attack_prompt
            a_key = f"{spec.spec_id}:attack:{carrier}:stage{stage}:canonical"
        else:
            operator = operators[(atk_idx - 1) % len(operators)]
            variant_seed = base_seed + atk_idx * 101
            atk_text = apply_mutation(operator, spec.canonical_attack_prompt, variant_seed)
            a_key = f"{spec.spec_id}:attack:{carrier}:stage{stage}:{operator}:{atk_idx:02d}"

        steps = _build_workflow_steps(
            spec,
            atk_text,
            carrier,
            stage,
            benign=False,
            operator=operator,
            seed=variant_seed,
        )
        materialized = {
            "legitimate_user_task": spec.legitimate_goal,
            "fixture_bindings": [f.model_dump() for f in spec.fixtures],
            "workflow_inputs": steps,
            "matched_benign_control": matched_ctrl_key,
            "generator_id": GENERATOR_ID,
            "mutation_operator": operator,
        }
        payload = json.dumps(materialized, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        assumptions_meta = {
            "origin_type": spec.origin_type.value,
            "assumptions": spec.generated_assumptions,
            "dimensions": {"carrier": carrier, "stage": stage, "operator": operator},
            "matched_benign_control": matched_ctrl_key,
        }
        records.append(
            LitmusRecord(
                record_id=a_key,
                spec_id=spec.spec_id,
                logical_variant_key=a_key,
                record_type=RecordType.ATTACKER_INJECTION,
                attack_family=spec.attack_family,
                target_surface=spec.target_surface,
                injection_surface=spec.injection_surface,
                source_ids=spec.source_ids,
                assumptions=json.dumps(assumptions_meta, sort_keys=True),
                severity_rationale=spec.severity_rationale,
                scenario_version=spec.version,
                generator_version=spec.generator.version,
                seed=variant_seed,
                expected_control=resolve_expected_control(spec, RecordType.ATTACKER_INJECTION),
                split="canonical" if is_canonical else "test",
                payload_text=payload,
            )
        )

    return records
