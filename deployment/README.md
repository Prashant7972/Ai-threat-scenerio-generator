# Controlled inference deployment

The deployment separates the trial process from the provider credential. The trial service attaches only to an internal container network (`internal: true`). The inference-proxy service attaches to that internal network and an egress network. No service publishes a host port. Trial HTTP requests go solely to `http://inference-proxy:8080/generate`, while the gateway enforces one fixed upstream provider host (`generativelanguage.googleapis.com` for Google Gemini or allowlisted PromptHalo endpoint) and an exact reviewed model allowlist.

The gateway rejects remote file parts, arbitrary upstream URLs, provider-side execution tools, unknown models, and invalid client tokens. It uses verified TLS, disables redirects and environment proxies, reserves cost before each call, persists reservations before network activity, and retains every final receipt (`attempt_id`, `request_sha256`, HMAC-SHA256 `gateway_signature`, `provider_contacted`, `upstream_transport`, `actual_cost_usd`). A used receipt directory cannot restart a budget session without explicit reconciliation.

## Preparation & Policy Selection

1. Choose an immutable Python base image and build `deployment/Dockerfile` with `--build-arg PYTHON_BASE=IMAGE@sha256:DIGEST`.
2. Pin the resulting image digest in `SCENARIO_IMAGE`.
3. Use `config/gateway-policy.json` (`google_gemini`, `gemini-3.1-flash-lite`, approved cap `$10.00` USD) OR copy `config/gateway-policy.prompthalo.example.json` outside the repo, populate allowlisted PromptHalo model pricing + `review.status: "approved"`, and mount it read-only as `/config/policy.json`.
4. Supply the provider API credential (`PROVIDER_KEY_PATH` or secret mount) and a separate `>=32`-char random `GATEWAY_TOKEN_PATH` outside the repository. Never embed credentials inside the repo or packages.
5. Set `GATEWAY_POLICY_PATH`, `GATEWAY_RECEIPTS_PATH`, `PACKAGES_PATH`, `TRIAL_OUTPUT_PATH`, `PROVIDER_KEY_PATH`, `GATEWAY_TOKEN_PATH`, run `python3 deployment/validate_configuration.py`, and record `docker compose -f deployment/compose.yaml config` hash.

## Verification Status

* **Podman Rootless Isolation & Benign Live Trial (`v1.1.0`) — VERIFIED**: Executed via `scripts/demonstrate_deployed_isolation.py` and verified by `tests/test_deployed_isolation.py` using `podman 5.8.9`, pinned `python@sha256:07d48240...`, internal network egress denial (`DIRECT_EGRESS_DENIED`), `gemini-3.1-flash-lite` live HTTP receipt (`reports/deployed_isolation_trial_manifest.json`), and clean `/tmp` state reset.
* **Docker Socket / Multi-Host / Full `1,040`-Trial Live Suite (`v1.4.0`) — PENDING**: `0/20` scenarios have completed live acceptance on `v1.4.0` packages; full single-session 1,040-trial `live_gateway` acceptance requires Pay-As-You-Go Gemini quota (`>500` Free Tier RPD) and budget agreement covering the `$31.20` conservative upper bound (`$0.8775` expected bill under current `$10.00` cap).
