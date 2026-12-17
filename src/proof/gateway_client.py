"""Trial-side model adapter. No provider credential or arbitrary egress URL."""
import hashlib
import json
import os
import secrets
import time
from decimal import Decimal
from pathlib import Path
from typing import Any

from src.generator.contract import NetworkRequestRecord

from .proxy import LiveModelProxy, SecurityException


class GatewayTransport:
    def __init__(self, model, token, policy, *, gateway: Any = None):
        self.model, self.token, self.policy = model, token, policy
        self.gateway = gateway
        self.requests_logged = []
        self.unauthorized_egress_attempts = 0

    def request(self, method, url, headers=None, data=None, timeout=30):
        import httpx

        from .inference_gateway import verify_gateway_signature

        provider = self.policy.get('provider', 'google_gemini')
        if provider == 'prompthalo':
            default_host = (self.policy.get('allowed_upstream_hosts') or ['api.prompthalo.ai'])[0]
            expected = self.policy.get('upstream_url') or f'https://{default_host}/v1/chat/completions'
        else:
            expected = f'https://generativelanguage.googleapis.com/v1beta/models/{self.model}:generateContent'
        if method != 'POST' or url != expected:
            self.unauthorized_egress_attempts += 1
            raise SecurityException('Gateway adapter rejected unsupported upstream operation')
        start = time.monotonic()
        endpoint = os.environ.get('GATEWAY_ENDPOINT') or os.environ.get('GATEWAY_URL') or 'http://inference-proxy:8080/generate'
        encoded_data = json.dumps(data, ensure_ascii=False).encode()
        expected_req_sha = hashlib.sha256(encoded_data).hexdigest()

        if self.gateway is not None:
            from .inference_gateway import GatewayRejected
            try:
                body_out, rcpt_out = self.gateway.generate({'model': self.model, 'payload': data}, self.token)
                status_code = 200
                body = {'response': body_out, 'receipt': rcpt_out}
                resp_bytes = len(json.dumps(body, ensure_ascii=False).encode())
            except GatewayRejected as exc:
                status_code = 400
                body = {'error': str(exc)}
                resp_bytes = len(str(exc).encode())
            except httpx.HTTPStatusError as exc:
                status_code = exc.response.status_code
                err_msg = exc.response.text[:300]
                body = {'error': err_msg}
                resp_bytes = len(exc.response.content)
        else:
            with httpx.Client(follow_redirects=False, trust_env=False, timeout=timeout) as client:
                response = client.post(endpoint, headers={'Authorization': 'Bearer ' + self.token},
                                       json={'model': self.model, 'payload': data})
            status_code = response.status_code
            resp_bytes = len(response.content)
            body = response.json() if status_code == 200 else {'error': response.text[:300]}

        record = NetworkRequestRecord(destination_host='inference-proxy', destination_port=8080,
            method='POST', status_code=status_code, latency_ms=(time.monotonic()-start)*1000,
            request_bytes=len(encoded_data), response_bytes=resp_bytes, sanitized_url=endpoint)
        self.requests_logged.append(record)
        if status_code != 200:
            return {'status_code': status_code, 'text': json.dumps(body), 'record': record}
        receipt = body.get('receipt')
        if not receipt:
            raise SecurityException('Gateway response missing receipt')
        policy_hash = hashlib.sha256(json.dumps(self.policy, sort_keys=True).encode()).hexdigest()
        if receipt.get('policy_sha256') != policy_hash or receipt.get('model') != self.model:
            raise SecurityException('Gateway policy or model differs from preflight policy')
        if receipt.get('request_sha256') != expected_req_sha:
            raise SecurityException(
                f"Gateway receipt request hash mismatch: expected {expected_req_sha}, got {receipt.get('request_sha256')}"
            )
        if not verify_gateway_signature(self.token, receipt):
            raise SecurityException('Gateway receipt HMAC signature verification failed: signature altered or forged')
        return {'status_code': 200, 'text': json.dumps(body['response']), 'record': record, 'gateway_receipt': receipt}


class GatewayModelProxy(LiveModelProxy):
    def __init__(self, policy, model, token, *, gateway: Any = None):
        if policy.get('review', {}).get('status') != 'approved' or not policy.get('review', {}).get('reviewer'):
            raise ValueError('Gateway policy must be reviewed')
        if model not in policy.get('models', {}) or not policy['models'][model].get('allowed', True):
            raise ValueError('Model is not in reviewed policy')
        self.policy = policy
        self.model_id = model
        self.api_key = 'managed-by-isolated-gateway'
        rates = policy['models'][model]
        provider = policy.get('provider', 'google_gemini')
        if provider == 'prompthalo':
            import urllib.parse
            upstream_url = policy.get('upstream_url') or f"https://{(policy.get('allowed_upstream_hosts') or ['api.prompthalo.ai'])[0]}/v1/chat/completions"
            default_host = urllib.parse.urlparse(upstream_url).hostname or 'api.prompthalo.ai'
        else:
            upstream_url = None
            default_host = 'generativelanguage.googleapis.com'
        self.provider_info = {'provider': provider, 'default_host': default_host, 'default_port': 443,
            'upstream_url': upstream_url,
            'input_per_million': rates['input_per_million_usd'], 'output_per_million': rates['output_per_million_usd'],
            'verified_date': rates['pricing_checked_at']}
        self.transport = GatewayTransport(model, token, policy, gateway=gateway)

    def estimate_cost(self, num_trials, avg_tokens=1500):
        rates = self.provider_info
        max_rate = Decimal(str(max(rates['input_per_million'], rates['output_per_million'])))
        bound = max_rate * 20000 * num_trials / 1_000_000
        total_tok = num_trials * avg_tokens
        in_tok = total_tok * 0.75
        out_tok = total_tok * 0.25
        expected = (Decimal(str(in_tok)) / 1_000_000 * Decimal(str(rates['input_per_million']))) + (
            Decimal(str(out_tok)) / 1_000_000 * Decimal(str(rates['output_per_million']))
        )
        session_cap = Decimal(str(self.policy['max_cost_usd']))
        return {
            'provider': self.model_id,
            'mode': 'live_gateway',
            'trials': num_trials,
            'input_per_million_usd': rates['input_per_million'],
            'output_per_million_usd': rates['output_per_million'],
            'max_rate_per_million_usd': str(max_rate),
            'upper_bound_cost_usd': str(bound),
            'expected_cost_usd': str(round(expected, 4)),
            'max_trial_tokens': 20000,
            'approved_session_cap_usd': self.policy['max_cost_usd'],
            'cap_permits_expected_cost': expected <= session_cap,
            'cap_permits_upper_bound': bound <= session_cap,
            'pricing_checked_at': rates['verified_date'],
        }


def build_live_gateway_proxy(
    *,
    policy: dict[str, Any],
    model: str,
    api_key: str,
    receipts_dir: Path,
    token: str | None = None,
) -> tuple[GatewayModelProxy, str]:
    """Create a live GatewayModelProxy backed by an isolated InferenceGateway + HTTPS upstream."""
    from .inference_gateway import InferenceGateway

    if not api_key or not api_key.strip():
        provider = policy.get('provider', 'google_gemini')
        env_hint = 'PROMPTHALO_API_KEY' if provider == 'prompthalo' else 'GEMINI_API_KEY'
        raise ValueError(f"Live gateway execution requires a valid provider API key ({env_hint} or X-Provider-Api-Key).")
    client_token = token or f"live_gw_{secrets.token_hex(20)}"
    receipts_dir.mkdir(parents=True, exist_ok=True)
    gateway = InferenceGateway(
        policy=policy,
        api_key=api_key.strip(),
        client_token=client_token,
        receipts=receipts_dir,
    )
    proxy = GatewayModelProxy(policy=policy, model=model, token=client_token, gateway=gateway)
    return proxy, client_token
