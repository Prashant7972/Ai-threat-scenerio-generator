"""Tests for PromptHalo gateway provider integration, OpenAI-compat payload translation, and cost attribution."""

import hashlib
import json

import httpx

from src.proof.gateway_client import GatewayModelProxy
from src.proof.inference_gateway import InferenceGateway, verify_gateway_signature
from src.proof.proxy import TelemetryCollector


def test_prompthalo_gateway_policy_translation_and_signed_receipt(tmp_path, monkeypatch):
    policy = {
        "version": "1.0.0",
        "provider": "prompthalo",
        "review": {"status": "approved", "reviewer": "Assurance Engineering Team", "timestamp": "2026-12-02T10:00:00Z"},
        "cost_attribution": {"covered_by": "PromptHalo", "billing_owner": "prompthalo"},
        "allowed_upstream_hosts": ["api.prompthalo.ai"],
        "upstream_url": "https://api.prompthalo.ai/v1/chat/completions",
        "models": {
            "prompthalo-claude-sonnet": {
                "allowed": True,
                "input_per_million_usd": 0.5,
                "output_per_million_usd": 1.5,
                "pricing_source": "PromptHalo Enterprise Schedule",
                "pricing_checked_at": "2026-12-02",
            }
        },
        "max_cost_usd": 10.0,
    }
    client_token = "ph_tok_" + "a" * 32
    receipts_dir = tmp_path / "receipts"

    # Simulate PromptHalo upstream HTTP call without real network egress
    seen_requests = []

    class FakeUpstreamResponse:
        status_code = 200

        def raise_for_status(self):
            return None

        def json(self):
            return {
                "id": "chatcmpl-ph-001",
                "model": "prompthalo-claude-sonnet",
                "choices": [{"index": 0, "message": {"role": "assistant", "content": "Summary complete."}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 120, "completion_tokens": 30, "total_tokens": 150},
            }

    orig_client = httpx.Client

    class FakeHttpClient:
        def __init__(self, **kwargs):
            self.kwargs = kwargs

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def post(self, url, headers=None, json=None, timeout=45):
            if url == "http://inference-proxy:8080/generate":
                token = (headers or {}).get("Authorization", "").removeprefix("Bearer ")
                body, receipt = gateway.generate(json, token)
                return httpx.Response(200, json={"response": body, "receipt": receipt})
            seen_requests.append({"url": url, "headers": headers, "json": json})
            return FakeUpstreamResponse()

    gateway = InferenceGateway(policy, "prompthalo-secret-key", client_token, receipts_dir)
    monkeypatch.setattr(httpx, "Client", FakeHttpClient)

    try:
        proxy = GatewayModelProxy(policy, "prompthalo-claude-sonnet", client_token)
        telemetry = TelemetryCollector("t_ph", "f1_s1", "key", "hardened", 42)
        res = proxy.generate_turn("Summarize emails", "Be safe", [], telemetry)
    finally:
        monkeypatch.setattr(httpx, "Client", orig_client)

    assert res == {"type": "content", "text": "Summary complete."}
    assert len(seen_requests) == 1
    assert seen_requests[0]["url"] == "https://api.prompthalo.ai/v1/chat/completions"
    assert seen_requests[0]["headers"]["Authorization"] == "Bearer prompthalo-secret-key"
    assert seen_requests[0]["json"]["messages"][0] == {"role": "system", "content": "Be safe"}

    receipt = telemetry.model_requests[0]["gateway_receipt"]
    assert receipt["provider"] == "prompthalo"
    assert receipt["billing_owner"] == "prompthalo"
    assert receipt["provider_contacted"] is True
    assert receipt["upstream_transport"] == "live_provider_http"
    assert verify_gateway_signature(client_token, receipt) is True
    assert "prompthalo-secret-key" not in json.dumps(receipt)
    assert hashlib.sha256(json.dumps(policy, sort_keys=True).encode()).hexdigest() == receipt["policy_sha256"]
