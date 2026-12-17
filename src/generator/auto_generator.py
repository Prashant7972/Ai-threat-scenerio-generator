"""Scenario catalog loader & Litmus corpus generator backed by checked-in YAML specs."""
from pathlib import Path

import yaml

from .contract import LitmusRecord, MinimumScenarioContract
from .snapshot import export_litmus_records

WORKSPACE_ROOT = Path(__file__).resolve().parent.parent.parent
SPECS_DIR = WORKSPACE_ROOT / "specs"
LITMUS_OUTPUT = WORKSPACE_ROOT / "data" / "litmus" / "litmus_360.jsonl"


def compile_all_scenarios(specs_dir: Path = SPECS_DIR) -> list[MinimumScenarioContract]:
    contracts = [
        MinimumScenarioContract.model_validate(yaml.safe_load(p.read_text(encoding="utf-8")))
        for p in sorted(specs_dir.glob("*/*.yaml"))
    ]
    assert len(contracts) == 20, f"Expected 20 scenario contracts, got {len(contracts)}"
    return contracts


load_all_specs = compile_all_scenarios


def generate_litmus_corpus(output_path: Path = LITMUS_OUTPUT, seed: int = 42) -> str:
    from .mechanisms import materialize_mechanism_records

    all_records: list[LitmusRecord] = []
    for c in compile_all_scenarios():
        all_records.extend(materialize_mechanism_records(c))
    assert len(all_records) == 360, f"Expected 360 records across 20 specs, got {len(all_records)}"
    return export_litmus_records(all_records, output_path)
