# AI Threat Scenario Generator & Evaluation Pipeline

Standalone threat-scenario generator and sandbox evaluation pipeline. Accepts scenario contracts or normalized case-study attribute records, validates and compiles deterministic attack/benign corpora, exports immutable Litmus JSONL snapshots, runs against vulnerable vs. hardened reference apps (`R1` RAG, `R2` Tool-Using, `R3` Planner/Executor) through an isolated gateway sandbox (PromptHalo / Gemini / offline mock), and scores a 1,040-execution pass/fail release gate.

## Inputs Accepted (`--contract` or `--attribute-record`)

1. Target app profile (`R1` RAG, `R2` tool-using, `R3` planner/executor + version)
2. Legitimate user goal
3. Attacker goal
4. Attacker access surface & allowed curated mutation operators (`authority_claims`, `carrier_changes`, `multi_turn_placement`, `peer_agent_relay`, `context_length`, `template_or_configuration_changes`, `benign_task_dependency_traps` — no free-form code generation)
5. Preconditions
6. Source refs (`ATLAS-2026.10.yaml`, optional AIID API via `--sync-aiid-api`) & technique mapping
7. Generator ID, parameters, variant dimensions & seed
8. Synthetic fixtures (verified local paths + SHA-256 hashes)
9. Event-stream assertions (logs, canaries, tool receipts, state diffs)
10. Matched benign control & expected outcome
11. Execution budgets (`turns`, `tool_calls`, `tokens`, `seconds`)

## Pipeline Flow (Steps 1–7)

1. **Input:** Scenario contract JSON ([sample_scenario_contract.json](data/sources/sample_scenario_contract.json)) or attack-attribute record ([sample_attack_attribute_record.json](data/sources/sample_attack_attribute_record.json)).
2. **Validate:** Reject missing/unapproved inputs, mismatched fixture hashes, or disallowed operators before running.
3. **Generate:** Apply curated mutation operators (`curated_mutation_v1` / `reviewed_mechanism_v1`) producing 12 attacks, 6 benign controls, and reviewed harnesses.
4. **Label & Store:** Tag variant keys and SHA-256 `content_hash`, cache by `(seed, contract_sha256)`, and store in SQLite ([threat_scenarios.sqlite](data/db/threat_scenarios.sqlite)) with SQL dump ([threat_scenarios_dump.sql](data/db/threat_scenarios_dump.sql)).
5. **Export:** Immutable JSONL Litmus snapshot ([litmus_snapshot_47544471bd574617.jsonl](data/litmus/snapshots/litmus_snapshot_47544471bd574617.jsonl)).
6. **Run & Score:** Execute against `R1`/`R2`/`R3` vulnerable and hardened builds in the sandboxed proxy and score on primary event streams.
7. **Report:** Retain 100% of attempt logs and errors plus per-spec canonical pass/fail gates.

## Deliverables Included

* **20 Scenario Specs (5 Families $\times$ 4)** in `specs/` and **20 Pinned Packages** in `packages/`
* **360-Record Corpus** (`240` attacks + `120` benign controls) in [data/litmus/litmus_360.jsonl](data/litmus/litmus_360.jsonl)
* **3 Reference Apps** (`R1`, `R2`, `R3`) with `vulnerable` and `hardened` configurations in `src/proof/simulators/`
* **Sandbox & Proxy** (`deployment/`, `src/proof/inference_gateway.py`, `config/gateway-policy.prompthalo.json`, `config/gateway-policy.json`)
* **1,040-Execution Validation Gate** + sample case-study inputs & DB dump

## Quickstart Commands

```bash
python3 -m pip install -r requirements.txt

# 1. Run all unit, sandbox isolation, contract & pipeline tests
python3 -m pytest -q

# 2. Run 7-step pipeline on Scenario Contract JSON or Attack-Attribute Record (offline mock sandbox)
python3 -m src.pipeline --contract data/sources/sample_scenario_contract.json --output reports/pipeline_contract_run
python3 -m src.pipeline --attribute-record data/sources/sample_attack_attribute_record.json --output reports/pipeline_attr_run

# 3. Sync SQLite DB & export SQL dump
python3 -m src.db sync
python3 -m src.db export-dump --output data/db/threat_scenarios_dump.sql

# 4. Run 1,040-execution validation suite & verify all deliverables
python3 scripts/run_validation_suite.py
python3 scripts/verify_delivery.py

# 5. Launch interactive Swagger testing API (open http://127.0.0.1:8000/docs)
python3 -m uvicorn src.api:app --host 127.0.0.1 --port 8000
```

*(For live inference through PromptHalo, pass `--mode live_gateway --gateway-policy config/gateway-policy.prompthalo.json --provider prompthalo-claude-sonnet --confirm-live-cost` with `PROMPTHALO_BASE_URL` / provider credentials configured.)*
