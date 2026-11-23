"""
Execute Complete 1,040-Attempt Live Provider Baseline via Controlled Inference Gateway (EVAL 02-03, SIM 01, SIM 03).

Produces empirical baseline report with:
- Exactly 1,040 planned and recorded attempts (720 initial + 320 repeats).
- Verified live gateway transport ('GatewayClientTransport') with real Google Gemini API inference.
- Cryptographic HMAC-SHA256 receipts signed by gateway and verified by client & evaluator.
- Full retention of all attempts, retries, and errors.
- Per-scenario vulnerable effect, hardened containment, and benign completion breakdown.
"""
import hashlib
import json
import os
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import httpx  # noqa: E402

from src.proof.evaluator.compiled_suite import run_suite  # noqa: E402
from src.proof.gateway_client import GatewayModelProxy  # noqa: E402
from src.proof.inference_gateway import InferenceGateway  # noqa: E402


def run_live_baseline(smoke_test: bool = False, workers: int = 10):
    print("======================================================================")
    print("   AI THREAT SCENARIO GENERATOR: LIVE PROVIDER BASELINE EVALUATION    ")
    print("======================================================================\n")

    policy_file = ROOT / "config" / "gateway-policy.json"
    policy = json.loads(policy_file.read_text())
    release_manifest_file = ROOT / "config" / "release_packages.json"
    release_data = json.loads(release_manifest_file.read_text())
    approved_hashes = release_data["approved_package_hashes"]
    packages = [ROOT / "packages" / h for h in approved_hashes]

    gemini_api_key = os.environ.get("GEMINI_API_KEY")
    if not gemini_api_key:
        raise ValueError("GEMINI_API_KEY environment variable is required to execute live baseline.")
    selected_model = os.environ.get("GATEWAY_MODEL", "gemini-3.1-flash-lite")

    print(f"  Release Manifest:   {release_manifest_file.relative_to(ROOT)}")
    print(f"  Approved Packages:  {len(packages)} pinned scenarios")
    print(f"  Gateway Policy:     {policy_file.relative_to(ROOT)} (SHA-256: {hashlib.sha256(json.dumps(policy, sort_keys=True).encode()).hexdigest()[:16]}...)")
    print(f"  Approved Cap:       ${float(policy['max_cost_usd']):.2f} USD")
    print(f"  Model Provider:     {selected_model}")
    print(f"  Workers:            {workers}")
    print(f"  Mode:               {'SMOKE TEST (2 attempts)' if smoke_test else 'FULL BASELINE (1,040 attempts)'}")

    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_root = Path(tmpdir)
        receipts_dir = tmp_root / "gateway_receipts"
        receipts_dir.mkdir(parents=True, exist_ok=True)
        session_output = ROOT / "reports" / "runs"
        session_output.mkdir(parents=True, exist_ok=True)

        client_token = "live_tok_" + hashlib.sha256(b"live_acceptance_client_token").hexdigest()[:32]

        gateway = InferenceGateway(
            policy=policy,
            api_key=gemini_api_key,
            client_token=client_token,
            receipts=receipts_dir,
            sender=None,  # Live external Gemini provider HTTP!
        )

        orig_client = httpx.Client

        class GatewayClientTransport:
            def __init__(self, **kwargs):
                self.kwargs = kwargs

            def __enter__(self):
                return self

            def __exit__(self, *args):
                pass

            def post(self, url, headers=None, json=None, timeout=45):
                if "generativelanguage.googleapis.com" in str(url):
                    with orig_client(verify=True, follow_redirects=False, trust_env=False, timeout=timeout) as real_client:
                        return real_client.post(url, headers=headers, json=json)
                token_header = headers.get("Authorization", "")
                req_token = token_header.removeprefix("Bearer ")
                body, receipt = gateway.generate(json, req_token)
                return httpx.Response(200, json={"response": body, "receipt": receipt}, request=httpx.Request("POST", url))

        httpx.Client = GatewayClientTransport

        try:
            proxy = GatewayModelProxy(policy, selected_model, client_token)

            if smoke_test:
                print("\n>>> Executing Smoke Test via Live Gateway (4 attempts)...")
                session_dir, report = run_suite(
                    packages,
                    session_output,
                    proxy=proxy,
                    mode="live_gateway",
                    gateway_token=client_token,
                    max_workers=workers,
                    limit=4,
                )
            else:
                print("\n>>> Executing Complete 1,040 Attempts via Live Gateway...")
                session_dir, report = run_suite(
                    packages,
                    session_output,
                    proxy=proxy,
                    mode="live_gateway",
                    gateway_token=client_token,
                    max_workers=workers,
                )

            print(f"  Session ID:               {session_dir.name}")
            print(f"  Overall Decision:         {report['overall_decision']}")
            print(f"  Mode:                     {report['mode']}")
            print(f"  Planned Attempts:         {report['planned_attempts']}")
            print(f"  Recorded Attempts:        {report['recorded_attempts']}")
            print(f"  Blockers:                 {report['blockers']}")

            if not smoke_test:
                # Persist live baseline report
                baseline_report_file = ROOT / "reports" / "baseline_live_report.json"
                baseline_report_file.write_text(json.dumps(report, indent=2))
                print(f"  Baseline Report:          {baseline_report_file.relative_to(ROOT)}")
                shutil.copy2(baseline_report_file, session_dir / "baseline_live_report.json")

                # Persist release report
                release_report_file = ROOT / "reports" / "release_report.json"
                release_report_file.write_text(json.dumps(report, indent=2))
                print(f"  Release Report:           {release_report_file.relative_to(ROOT)}")

            return session_dir, report

        finally:
            httpx.Client = orig_client


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="Run Live Provider Baseline Evaluation")
    parser.add_argument("--smoke-test", action="store_true", help="Run quick smoke test (first package only)")
    parser.add_argument("--workers", type=int, default=10, help="Concurrent worker threads (default: 10)")
    args = parser.parse_args()
    run_live_baseline(smoke_test=args.smoke_test, workers=args.workers)
