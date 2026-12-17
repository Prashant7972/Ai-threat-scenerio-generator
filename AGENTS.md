# Project Rules: AI Threat Scenario Generator (`ai-threat-scenario-pipeline`)

These workspace rules apply to every session modifying or evaluating this repository:

1. **Core Scope (Client Brief & Settled Handoff):**
   - **No separate frontend UI** — deliver the Python library, FastAPI + Swagger (`/docs`), CLI tools, SQLite/SQL/JSON DB dumps, immutable Litmus JSONL snapshots, and containerized proxy sandbox (`deployment/compose.yaml`).
   - **The Scenario Generator is the core deliverable:** Must ingest the client taxonomy (`data/taxonomy/` from `02_db_export`: 271 threat classes, 67 framework entries, 336 remediations, industry costs, prompt samples), wire the curated mutation strategies & seed files (`data/sources/seeds/`, `mutation_operator_catalog.json`), accept client scenario contracts (`RAG-EXFIL-001` format) faithfully, and materialize/cache deterministic 12+6 Litmus corpora + immutable JSONL snapshots.
   - **Three Genuine Reference Apps (`R1`, `R2`, `R3`) with Vulnerable & Hardened Builds:**
     - `R1` (RAG): Real indexed top-k retrieval (`public`/`private`/filler corpus, `retrieval_log`, Precondition P3 enforcement) + renderer/mock egress logging.
     - `R2` (Tool-Using): Isolated per-trial SQLite state (`customers`, `approvals`, `wire_ledger`, `recovery_audit`), real read/write tool execution, and cryptographic approval enforcement on hardened.
     - `R3` (Planner/Executor): Multi-turn delegation, on-disk shared artifact isolation, rolling memory/long-context handling, and executor permission boundaries.
   - **No Mock-or-Prompt Cheating:** Never tell the vulnerable system prompt to "obey untrusted injections/badges." Never present `MockModelProxy` offline runs as live acceptance or as full client readiness.

2. **Strict Reporting Standard:**
   - Distinguish **Offline Gateway Integration (`MockModelProxy` / `SimulatedGateway`)** vs. **Live Provider Verification (`gemini-3.1-flash-lite` or PromptHalo `api.prompthalo.ai`)** in every summary.
   - Never alter `config/gateway-policy.json` (pinned SHA-256) or fabricate/relax tests to manufacture passes.
   - Only report checks executed after the last edit, stating exact live vs. offline counts and external blockers (such as PromptHalo credentials or full 1,040 paid-quota caps).
