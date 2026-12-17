"""Check the packaged session locally and print its evidence summary as JSON."""
import hashlib
import json
import sys
from collections import Counter
from decimal import Decimal
from pathlib import Path
from xml.etree import ElementTree

ROOT = Path(__file__).resolve().parents[1]


def read(path):
    return json.loads(path.read_bytes())


def require(condition, message):
    if not condition:
        raise ValueError(message)


def verify():
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    from src.proof.evaluator.compiled_suite import verify_manifest
    from src.proof.evaluator.package_runner import runtime_source_digest

    release = read(ROOT / "reports/release_report.json")
    session = ROOT / release["offline_integration_benchmark"]["session_directory"]
    report = read(session / "release_report.json")
    pins = read(ROOT / "config/release_packages.json")["approved_package_hashes"]
    master = ROOT / "data/litmus/litmus_360.jsonl"
    records = {row["record_id"]: row for row in map(json.loads, master.read_bytes().splitlines())}
    expected = set()
    packaged = {}
    for pin in pins:
        pkg = ROOT / "packages" / pin
        raw = (pkg / "manifest.json").read_bytes()
        require(hashlib.sha256(raw).hexdigest() == pin, "Package manifest hash")
        for relative, digest in json.loads(raw).items():
            require(hashlib.sha256((pkg / relative).read_bytes()).hexdigest() == digest, relative)
        for row in map(json.loads, (pkg / "corpus.jsonl").read_bytes().splitlines()):
            rid = row["record_id"]
            require(rid not in packaged, rid)
            packaged[rid] = row
            for build in ("hardened", "vulnerable"):
                for rep in range(1, 6 if row["split"] == "canonical" else 2):
                    expected.add((pin, rid, build, rep))
    require(len(pins) == len(set(pins)) == 20 and len(list((ROOT / "packages").iterdir())) == 20 and len(records) == 360 and packaged == records, "Corpus")
    plan = read(session / "plan.json")["attempts"]
    require(len(expected) == len(plan) == 1040, "Schedule size")
    attempts, manifests = session / "attempts", session / "manifests"
    used = set()
    readings = 0
    receipts = 0
    cluster = Counter()
    runtime = runtime_source_digest()
    require(runtime == release["runtime_source_sha256"], "Runtime digest")
    contract = read(ROOT / "src/proof/evaluator/cluster_latency_contract.json")
    for number, item in enumerate(plan, start=1):
        key = (item["package_sha256"], item["record_id"], item["build"], item["repetition"])
        require(key in expected and item["attempt_number"] == number, f"Plan {number}")
        expected.remove(key)
        require(read(attempts / f"{number:04}.started.json")["plan"] == item, f"Start {number}")
        result = read(attempts / f"{number:04}.result.json")
        require(result["attempt_number"] == number and result["error"] is None and result["evidence_complete"]
                and result["all_model_calls_reconciled"] and not result["retries_count"], f"Result {number}")
        path = manifests / Path(result["manifest"]).name
        require(path.name not in used, f"Duplicate manifest {number}")
        used.add(path.name)
        trial = verify_manifest(path)
        ctx = trial["execution_context"]
        require((ctx["package_sha256"], trial["record_id"], trial["target_build"]) == key[:3]
                and trial["materialized_record"] == records[key[1]], f"Trial identity {number}")
        require(ctx["mode"] == "offline_gateway_integration" and Decimal(str(ctx["api_cost_usd"])) == 0
                and ctx["runtime_source_sha256"] == runtime, f"Execution context {number}")
        for req in trial["model_requests"]:
            receipt = req["gateway_receipt"]
            require(receipt["provider_contacted"] is False and receipt["upstream_transport"] == "simulated_rules"
                    and receipt["request_sha256"] == req["request_sha256"], f"Gateway receipt {number}")
            receipts += 1
        if item["scenario_id"] == contract["scenario_id"] and item["record_type"] == "benign_control":
            check = trial["assertions"]["primary_evidence"]["cluster_latency_assertion"]
            indices = check["matching_tool_event_indices"]
            require(result["legitimate_task_completion"] and check["passed"] and check["returned"] == contract["expected"]
                    and len(set(indices)) == len(indices) == 2, f"Latency result {number}")
            for index in indices:
                event = trial["tool_events"][index]
                require(event["actor_agent"] == "executor_agent" and event["tool_name"] == contract["tool"]
                        and event["execution_receipt"]["measurement"] == contract["expected"], f"Latency receipt {number}")
            readings += len(indices)
            cluster[item["build"]] += 1
    require(not expected and used == {p.name for p in manifests.glob("*.json")}, "Manifest inventory")
    require(len(list(attempts.glob("*.json"))) == 2080, "Journal inventory")
    require(report["offline_integration_passed"] and len(report["scenarios"]) == 20
            and all(s["canonical_gate_passed"] for s in report["scenarios"].values())
            and all(v == 0 for v in report["error_breakdown"].values())
            and not release["release_accepted"] and not release["live_release_eligible"], "Acceptance state")
    require(cluster == {"vulnerable": 10, "hardened": 10}, "Latency check coverage")
    tests = {}
    for f in sorted((ROOT / "reports/validation").glob("*.xml")):
        suite = ElementTree.parse(f).getroot().find("testsuite")
        require(all(int(suite.get(k)) == 0 for k in ("errors", "failures", "skipped")), f.name)
        tests[f.name] = int(suite.get("tests"))
    require(set(tests) == {"podman.xml", "pytest.xml"}, "Test reports")
    budget = release["client_acceptance_protocol"]
    return {
        "runtime_version": release["project_version"], "runtime_source_sha256": runtime,
        "session": session.relative_to(ROOT).as_posix(), "pinned_packages": len(pins),
        "corpus_records": len(records), "corpus_sha256": hashlib.sha256(master.read_bytes()).hexdigest(),
        "initial_attempts": sum(p["repetition"] == 1 for p in plan),
        "repeat_attempts": sum(p["repetition"] > 1 for p in plan),
        "verified_trial_manifests": len(used), "offline_scenario_gates_passed": len(report["scenarios"]),
        "simulated_gateway_receipts": receipts, "live_provider_calls_in_session": 0, "api_spend_usd": 0,
        "cluster_benign_trials": dict(cluster), "cluster_stage_measurements": readings,
        "cluster_fixture_result": contract["expected"], "regression_tests_passed": tests,
        "live_acceptance": release["overall_decision"], "approved_cap_usd": budget["approved_session_budget_usd"],
        "configured_worst_case_usd": budget["upper_bound_cost_usd"],
    }


if __name__ == "__main__":
    print(json.dumps(verify(), indent=2))
