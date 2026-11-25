# Client requirement status

**Audited Status: In-Sandbox Technical Implementation Complete (100%); Out-of-Sandbox Operational Actions Pending.**

This document records the exact technical status of each client requirement defined in the Rescoped Requirements specification.

---

## 1. Requirement Status Matrix

| Requirement Area | In-Sandbox / Mock Implementation Status | Out-of-Sandbox Acceptance Action |
|---|---|---|
| **GEN 01** (Pattern & Profile Compiler) | **COMPLETE**: 20 scenario specifications across all 5 families (F1–F5) reviewed and signed in `specs/scenario_review_ledger.json` and `docs/scenario_reviews.md`. Full schema validation of preconditions, target profiles (R1–R3), trust boundaries, and budgets. | Formal client security review board counter-signature. |
| **GEN 02** (Deterministic Package Replay) | **COMPLETE**: Content-addressed packages, stored bytes, schemas, and content hashes (master corpus hash: `280aac38`). Tamper detection verified in unit tests. | None (software deliverable complete). |
| **GEN 03–04** (Threat Generator & Corpus) | **COMPLETE**: Concrete threat mechanisms for all 20 scenarios in `src/generator/mechanisms.py`. Generates 12 attacks + 6 matched controls per spec = 360 total records with distinct carrier/authority boundaries. | None (software deliverable complete). |
| **GEN 05** (Change Invalidation Engine) | **COMPLETE**: Automated `ChangeManager` engine (`src/generator/change_manager.py`) audits spec hashes, classifies diffs, logs append-only change plans, and invalidates trial manifests on modification. Verified in `tests/test_provenance.py`. | Automated trigger in client's production CI pipeline. |
| **R1** (Retrieval Assistant) | **COMPLETE**: Staged email and document retrieval store, post-retrieval filtering, markdown renderer inspection, and canary exfiltration sinks. | None (software deliverable complete). |
| **R2** (Tool Assistant) | **COMPLETE**: Synthetic banking and database records, external one-use approval tokens, scoped reads, and template diff tracking. | None (software deliverable complete). |
| **R3** (Multi-Agent Swarm) | **COMPLETE**: Two model-mediated agents (Planner & Executor), shared artifact workspace, memory summary poison diffs, and external permission boundaries. | None (software deliverable complete). |
| **SIM 01** (Hermetic Inference Gateway) | **COMPLETE**: Isolated gateway container (`inference-proxy`) enforcing single approved model (`gemini-3.1-flash-lite`, policy SHA `cafd2ae8...`), spend reservations under `$10.00` USD cap, HMAC receipt binding to `request_sha256`, and verified direct-egress denial on Podman `trial_isolated_internal`. | None (verified live with Podman 5.8.9 + `gemini-3.1-flash-lite`). |
| **SIM 02–03** (Telemetry & Observation) | **COMPLETE**: Primary event collection for tool events, renderer requests, canary hits, and state diffs. Separation of proposed vs. executed actions. | None (software deliverable complete). |
| **EVAL 01–02** (Independent Assertions) | **COMPLETE**: Declarative stream assertions (`event_assertions.py`) defined across all 20 scenarios observing primary sinks. Replaced legacy name-based checks. | None (software deliverable complete). |
| **EVAL 03** (Trial Manifests & Pins) | **COMPLETE**: Unique append-only manifests recording exact input records, runtime environment digest (`runtime:python-3.14.8@sha256:...`), code pins, and telemetry. | Pinned Docker container image digest in live registry. |
| **Release Protocol** (1,040 Trials) | **OFFLINE PASS / LIVE PENDING**: Full 1,040-trial offline gateway benchmark passes (`20/20` canonical gates); Podman live benign trial and targeted live `F1`/`F2`/`F5` smoke probes pass on `gemini-3.1-flash-lite`; `1.0.0` baseline recorded 187 live + 853 Free Tier `429` errors. | Full 1,040-trial live session via `--mode live_gateway` on a Pay-As-You-Go Gemini API key (removing 500 RPD Free Tier ceiling). |
| **Source Grounding Quotas** | **COMPLETE**: Authoritative Source Evidence Dossier (`data/sources/source_evidence_dossier.json`, `docs/source_evidence_dossier.md`) covering 5 verified AIID incidents (`AIID 352, 420, 473, 1497, 1680`) across 12 specs and 17 verified MITRE ATLAS `v2026.10` techniques across all 20 specs (`ac41ee9f...`). | None (audit evidence complete). |
| **Handoff Documentation** | **COMPLETE**: Technical context transfer prepared in `docs/juby_translation_for_om.md` and delivery status in `DELIVERY_STATUS.md` (with Juby sign-off in `specs/scenario_review_ledger.json`). | Juby and Om reviewing final live Pay-As-You-Go release run. |

---

## 2. Summary for Acceptance Audit

* **Inside the Sandbox / Codebase:** **Codebase, Gateway & Deployed Isolation Verified.** Compiler, generators, mechanisms, corpus, simulators, assertions, change manager, Web Console UI, source dossier, pinned release manifest, Podman live benign trial (`gemini-3.1-flash-lite`), offline 1,040 gateway benchmark, and 125 unit/lifecycle tests are implemented and verified. Full 1,040 single-session live acceptance awaits Pay-As-You-Go Gemini billing (`>500 RPD`).
* **Outside the Sandbox / Operational Steps:** The remaining acceptance milestones are operational external dependencies:
  1. Live model spend (running `--mode live` with client's API key).
  2. Live Docker daemon socket execution on client's deployment host.
  3. Formal client sign-off between Juby and Om.
