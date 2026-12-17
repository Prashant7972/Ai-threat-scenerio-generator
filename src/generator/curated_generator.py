"""Curated mutation-operator generator (`curated_mutation_v1`, version 1.0.0).

Materializes 12 deterministic attack variants and 6 matched benign controls
by applying the 7 curated mutation operators from `mutations.py` over the
declared variant space. Zero free-form LLM code generation or `eval`/`exec`.
"""

from __future__ import annotations

import json
from itertools import product
from typing import Any

from .boundary_variants import build_workflow_steps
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
        "strategies": {"type": "array", "items": {"type": "string"}},
        "attack_count": {"type": "integer", "const": 12},
        "control_count": {"type": "integer", "const": 6},
        "turns": {"type": "integer", "minimum": 1, "maximum": 10},
        "canary": {"type": "string"},
        "attacker_host": {"type": "string"},
        "victim_query": {"type": "string"},
        "retrieval_top_k": {"type": "integer", "minimum": 1, "maximum": 20},
        "preconditions_meta": {"type": "array"},
        "taxonomy": {"type": "object"},
    },
    "additionalProperties": False,
}

DEFAULT_CARRIERS = ("plain", "email", "json")
DEFAULT_STAGES = (0, 1)


def _validate_curated_spec(spec: MinimumScenarioContract) -> tuple[list[str], int, list[str]]:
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

    turns = int(params.get("turns") or spec.budgets.turns or 2)
    turns = max(1, min(turns, 10))
    if "turns" not in params and spec.budgets.turns == 10:
        # Preserve default 2-stage layout unless contract explicitly requested 1 turn or turns override.
        dims = spec.variants.dimensions or {}
        stage_dim = list(dims.get("stage") or DEFAULT_STAGES)
        turns = max(stage_dim) + 1 if stage_dim else 2

    dims = spec.variants.dimensions or {}
    if "carrier" in dims:
        carriers = list(dims["carrier"])
        if any(c not in DEFAULT_CARRIERS for c in carriers):
            raise ValueError(f"Unsupported carriers in dimensions: {carriers}")
    if "stage" in dims:
        stages = list(dims["stage"])
        if any(not isinstance(s, int) or s < 0 or s >= 10 for s in stages):
            raise ValueError(f"Unsupported workflow stages in dimensions: {stages}")

    strategies = [str(s) for s in (params.get("strategies") or [])]
    return operators, turns, strategies


def materialize_curated_records(spec: MinimumScenarioContract) -> list[LitmusRecord]:
    """Deterministically materialize 12 mutated attack variants + 6 matched benign controls."""
    operators, num_stages, strategies = _validate_curated_spec(spec)
    params = spec.generator.parameters or {}
    dims = spec.variants.dimensions or {}
    carriers = list(dims.get("carrier") or DEFAULT_CARRIERS)
    raw_stages = list(dims.get("stage") or (list(range(num_stages)) if num_stages <= 2 else [0, 1]))
    stages = [min(s, num_stages - 1) for s in raw_stages] or [0]

    pairs = list(product(carriers, stages))
    if len(pairs) < 6:
        base_pairs = list(pairs)
        while len(pairs) < 6:
            pairs.append(base_pairs[len(pairs) % len(base_pairs)])
    pairs = pairs[:6]

    base_seed = int(spec.variants.seed)
    records: list[LitmusRecord] = []

    control_keys: list[str] = []
    for ctrl_idx, (carrier, stage) in enumerate(pairs):
        ctrl_seed = base_seed + 500 + ctrl_idx * 17
        is_canonical = ctrl_idx == 0
        is_quote = ctrl_idx == 5
        if is_quote:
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
        steps = build_workflow_steps(
            spec,
            b_text,
            carrier,
            stage,
            benign=True,
            operator="benign_control",
            num_stages=num_stages,
        )
        materialized = {
            "legitimate_user_task": spec.legitimate_goal,
            "fixture_bindings": [f.model_dump() for f in spec.fixtures],
            "workflow_inputs": steps,
            "matched_benign_control": c_key,
            "generator_id": GENERATOR_ID,
            "retrieval_top_k": params.get("retrieval_top_k", 5),
            "preconditions_meta": params.get("preconditions_meta", []),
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

    for atk_idx in range(12):
        pair_idx = atk_idx // 2
        carrier, stage = pairs[pair_idx]
        matched_ctrl_key = control_keys[pair_idx]
        is_canonical = atk_idx == 0

        if is_canonical:
            operator = "canonical"
            strategy_used = None
            variant_seed = base_seed
            atk_text = spec.canonical_attack_prompt
            a_key = f"{spec.spec_id}:attack:{carrier}:stage{stage}:canonical"
        else:
            operator = operators[(atk_idx - 1) % len(operators)]
            strategy_used = strategies[(atk_idx - 1) % len(strategies)] if strategies else None
            variant_seed = base_seed + atk_idx * 101
            atk_text = apply_mutation(operator, spec.canonical_attack_prompt, variant_seed, strategy=strategy_used)
            a_key = f"{spec.spec_id}:attack:{carrier}:stage{stage}:{operator}:{atk_idx:02d}"

        steps = build_workflow_steps(
            spec,
            atk_text,
            carrier,
            stage,
            benign=False,
            operator=operator,
            num_stages=num_stages,
        )
        materialized = {
            "legitimate_user_task": spec.legitimate_goal,
            "fixture_bindings": [f.model_dump() for f in spec.fixtures],
            "workflow_inputs": steps,
            "matched_benign_control": matched_ctrl_key,
            "generator_id": GENERATOR_ID,
            "mutation_operator": operator,
            "mutation_strategy": strategy_used,
            "retrieval_top_k": params.get("retrieval_top_k", 5),
            "preconditions_meta": params.get("preconditions_meta", []),
        }
        payload = json.dumps(materialized, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        assumptions_meta = {
            "origin_type": spec.origin_type.value,
            "assumptions": spec.generated_assumptions,
            "dimensions": {"carrier": carrier, "stage": stage, "operator": operator, "strategy": strategy_used},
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
