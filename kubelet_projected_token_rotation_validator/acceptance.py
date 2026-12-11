"""Acceptance gate evaluation and artifact generation."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Sequence

from .pressure import run_memory_pressure
from .scenario import run_canonical

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_REPORT_PATH = PROJECT_ROOT / "artifacts" / "kubelet-projected-token-rotation-report.json"
DEFAULT_SUMMARY_PATH = PROJECT_ROOT / "artifacts" / "acceptance-summary.json"
DEFAULT_TRACE_PATH = PROJECT_ROOT / "artifacts" / "trace.jsonl"


def gate(
    gate_id: str,
    name: str,
    passed: bool,
    detail: str,
    *,
    actual: Any = None,
    threshold: Any = None,
) -> dict[str, Any]:
    return {
        "id": gate_id,
        "name": name,
        "pass": bool(passed),
        "detail": detail,
        "actual": actual,
        "threshold": threshold,
    }


def _memory_gates(memory: dict[str, dict[str, Any]], prefix: str) -> list[dict[str, Any]]:
    gates: list[dict[str, Any]] = []
    for resource, snapshot in sorted(memory.items()):
        max_entries = int(snapshot["max_entries"])
        peak_entries = int(snapshot.get("peak_entries", 0))
        max_bytes = snapshot.get("max_bytes")
        peak_bytes = int(snapshot.get("peak_bytes", 0))
        entry_ok = peak_entries <= max_entries
        byte_ok = max_bytes is None or peak_bytes <= int(max_bytes)
        gates.append(
            gate(
                f"{prefix}:memory:{resource}",
                f"Hard memory bound: {resource}",
                entry_ok and byte_ok,
                f"peak {peak_entries}/{max_entries} entries, {peak_bytes}/{max_bytes} bytes",
                actual={"peak_entries": peak_entries, "peak_bytes": peak_bytes,
                        "rejections": snapshot.get("rejections", 0),
                        "evictions": snapshot.get("evictions", 0)},
                threshold={"max_entries": max_entries, "max_bytes": max_bytes},
            )
        )
    return gates


def evaluate_canonical(result: dict[str, Any]) -> list[dict[str, Any]]:
    critical = result["critical"]
    rotation = critical["rotation"]
    deletion = critical["service_account_deletion"]
    old_revocation = critical["old_generation_revocation"]
    cross = critical["cross_namespace"]
    partial = critical["partial_write_control"]
    performance = result["performance"]
    config = result["config"]
    naive = result["naive_control"]
    gates: list[dict[str, Any]] = []

    violations = result["violations"]
    gates.append(gate(
        "independent-invariants",
        "Safe scenario monitor reports zero invariant violations",
        not violations,
        "atomic reads, identity binding, revocation, namespace isolation and bounds all passed"
        if not violations else f"{len(violations)} violations: " + ", ".join(v["code"] for v in violations),
        actual=violations,
        threshold=[],
    ))
    gates.append(gate(
        "rotation-convergence-3s",
        "Rotation converges for projection and all API replicas within 3 seconds",
        result["rotation_convergence_ms"] <= config["rotation_convergence_deadline_ms"],
        f"convergence {result['rotation_convergence_ms']} ms <= "
        f"{config['rotation_convergence_deadline_ms']} ms",
        actual=result["rotation_convergence_ms"],
        threshold=config["rotation_convergence_deadline_ms"],
    ))
    gates.append(gate(
        "throughput-ratio-85pct",
        "Protected authentication throughput remains at least 85% of baseline",
        performance["throughput_ratio"] >= config["min_throughput_ratio"],
        f"throughput ratio {performance['throughput_ratio']:.4f}",
        actual=performance["throughput_ratio"],
        threshold=f">= {config['min_throughput_ratio']}",
    ))
    gates.append(gate(
        "p99-growth-10pct",
        "Protected authentication P99 latency grows by at most 10%",
        performance["p99_ratio"] <= config["max_p99_ratio"] + 1e-9,
        f"P99 ratio {performance['p99_ratio']:.4f}",
        actual=performance["p99_ratio"],
        threshold=f"<= {config['max_p99_ratio']}",
    ))

    safe_read = rotation["safe_new_read"]
    gates.append(gate(
        "atomic-token-file-complete",
        "Stable projected token path reads one complete signed new token",
        safe_read["accepted"] and safe_read["complete"] and safe_read["generation"] == 2,
        f"code={safe_read['code']}, generation={safe_read['generation']}, bytes={safe_read['bytes_read']}",
        actual=safe_read,
    ))
    post_restart = rotation["post_restart_read"]
    gates.append(gate(
        "pod-restart-current-credential",
        "Pod restart re-reads the same current namespace-scoped credential",
        post_restart["accepted"] and post_restart["token_id"] == safe_read["token_id"],
        f"post-restart token={post_restart['token_id']} generation={post_restart['generation']}",
        actual=post_restart,
    ))
    convergence_read = rotation["convergence_read"]
    gates.append(gate(
        "convergence-projection-generation",
        "Convergence probe reads generation 2",
        convergence_read["generation"] == 2 and convergence_read["accepted"],
        f"generation={convergence_read['generation']}",
        actual=convergence_read,
    ))
    new_decisions = rotation["api_decisions"]
    gates.append(gate(
        "all-api-replicas-accept-new-token",
        "Every rolling-upgraded API replica accepts the new current token",
        all(item["accepted"] and item["code"] == "AUTH_OK" and item["generation"] == 2
            for item in new_decisions.values()),
        ", ".join(f"{api}:{item['code']}" for api, item in new_decisions.items()),
        actual=new_decisions,
    ))
    gates.append(gate(
        "audience-exact-binding",
        "Token audience must match the requested audience",
        critical["audience_negative"]["code"] == "AUDIENCE_MISMATCH"
        and not critical["audience_negative"]["accepted"],
        critical["audience_negative"]["reason"],
        actual=critical["audience_negative"],
    ))

    gates.append(gate(
        "naive-partial-read-reproduced",
        "Unsafe direct write control reproduces a half-version read",
        partial["complete_credential_read"] is False and partial["parser_code"] == "TOKEN_MALFORMED",
        f"observed {partial['observed_bytes']}/{partial['full_bytes']} bytes; parser={partial['parser_code']}",
        actual=partial,
    ))
    safe_cross = cross["safe"]
    gates.append(gate(
        "cross-namespace-path-isolation",
        "Same volume basename in another namespace uses distinct pod/namespace scope",
        safe_cross["namespace_isolated"] and safe_cross["paths_distinct"]
        and safe_cross["token_fingerprints_distinct"],
        f"billing={safe_cross['billing_read']['namespace']}, paths_distinct={safe_cross['paths_distinct']}",
        actual=safe_cross,
    ))
    gates.append(gate(
        "naive-cross-namespace-leak-reproduced",
        "Naive shared path control reproduces cross-namespace credential reuse",
        cross["naive"]["leak"] is True and cross["naive"]["observed_namespace"] == "payments",
        f"reader=billing observed={cross['naive']['observed_namespace']}",
        actual=cross["naive"],
    ))

    old_final = old_revocation["final_decisions"]
    gates.append(gate(
        "old-token-revoked-all-api",
        "Previous generation is rejected by every API after revocation propagation",
        all(not item["accepted"] and item["code"] == "TOKEN_REVOKED" for item in old_final.values()),
        ", ".join(f"{api}:{item['code']}" for api, item in old_final.items()),
        actual=old_final,
    ))
    gates.append(gate(
        "old-revocation-convergence-bound",
        "Old-token revocation fan-out converges within 1200 ms",
        old_revocation["convergence_ms"] <= config["revocation_convergence_deadline_ms"],
        f"{old_revocation['convergence_ms']} ms <= {config['revocation_convergence_deadline_ms']} ms",
        actual=old_revocation["convergence_ms"],
        threshold=config["revocation_convergence_deadline_ms"],
    ))

    sa_final = deletion["final_decisions"]
    gates.append(gate(
        "sa-deletion-token-rejected-all-api",
        "Deleted ServiceAccount token is rejected by every API after fan-out",
        all(not item["accepted"] and item["code"] == "SERVICE_ACCOUNT_REVOKED" for item in sa_final.values()),
        ", ".join(f"{api}:{item['code']}" for api, item in sa_final.items()),
        actual=sa_final,
    ))
    gates.append(gate(
        "sa-deletion-revocation-convergence-bound",
        "ServiceAccount deletion revocation converges within 1200 ms",
        deletion["convergence_ms"] <= config["revocation_convergence_deadline_ms"],
        f"{deletion['convergence_ms']} ms <= {config['revocation_convergence_deadline_ms']} ms",
        actual=deletion["convergence_ms"],
        threshold=config["revocation_convergence_deadline_ms"],
    ))
    invalidations = deletion["cache_invalidations"]
    gates.append(gate(
        "auth-cache-invalidated-on-revocation",
        "Positive auth cache entries for deleted SA are invalidated",
        all(count > 0 for count in invalidations.values()) and sum(invalidations.values()) >= 3,
        f"invalidations={invalidations}",
        actual=invalidations,
        threshold={"each_api_gt": 0, "total_gte": 3},
    ))

    unaffected = critical["unaffected"]
    gates.append(gate(
        "unaffected-pods-keep-access",
        "All unrelated namespaces/pods retain complete tokens and accepted auth",
        all(item["all_accepted"] for item in unaffected.values()),
        ", ".join(f"{role}:{item['all_accepted']}" for role, item in unaffected.items()),
        actual=unaffected,
    ))
    negative = critical["negative_probes"]
    gates.append(gate(
        "expired-token-rejected",
        "Expired credential is rejected",
        not negative["expired"]["accepted"] and negative["expired"]["code"] == "TOKEN_EXPIRED",
        negative["expired"]["reason"],
        actual=negative["expired"],
    ))
    gates.append(gate(
        "malformed-token-rejected",
        "Malformed/truncated credential is rejected at authentication boundary",
        not negative["malformed"]["accepted"] and negative["malformed"]["code"] == "TOKEN_MALFORMED",
        negative["malformed"]["reason"],
        actual=negative["malformed"],
    ))
    gates.append(gate(
        "baseline-workload-all-accepted",
        f"Baseline workload of {critical['baseline']['requests']} requests has zero failures",
        critical["baseline"]["accepted"] == critical["baseline"]["requests"],
        f"accepted={critical['baseline']['accepted']}/{critical['baseline']['requests']}",
        actual=critical["baseline"],
    ))

    gates.extend(_memory_gates(result["memory"], "canonical"))
    canonical_rejections = sum(int(snapshot.get("rejections", 0)) for snapshot in result["memory"].values())
    gates.append(gate(
        "canonical-capacity-rejections-zero",
        "Canonical load stays inside all hard memory caps without overflow rejection",
        canonical_rejections == 0,
        f"canonical capacity rejections={canonical_rejections}",
        actual=canonical_rejections,
        threshold=0,
    ))
    gates.append(gate(
        "naive-control-four-pathologies",
        "Unsafe control reproduces all required failure modes",
        naive["control_reproduction_ok"] and naive["pathology_count"] >= 4,
        f"reproduced {naive['pathology_count']}/{naive['required_pathology_count']}: {naive['codes']}",
        actual={"codes": naive["codes"]},
        threshold=4,
    ))
    return gates


def evaluate_pressure(pressure: dict[str, Any]) -> list[dict[str, Any]]:
    gates = [
        gate(
            "pressure-hard-caps-enforced",
            "Every bounded token/projection/cache/queue structure enforces its cap",
            bool(pressure["cap_reproduction_ok"]),
            "overflow resources: " + ", ".join(pressure["rejection_resources"]),
            actual=pressure["rejection_resources"],
            threshold=pressure["expected_rejection_resources"],
        )
    ]
    gates.extend(_memory_gates(pressure["memory"], "pressure"))
    return gates


def build_report(canonical: dict[str, Any], pressure: dict[str, Any]) -> dict[str, Any]:
    canonical_gates = evaluate_canonical(canonical)
    pressure_gates = evaluate_pressure(pressure)
    all_gates = canonical_gates + pressure_gates
    passed = sum(1 for item in all_gates if item["pass"])
    failed_ids = [item["id"] for item in all_gates if not item["pass"]]
    verdict = "PASS" if not failed_ids and canonical["ok"] and pressure["cap_reproduction_ok"] else "FAIL"
    return {
        "project": "kubelet-projected-token-rotation-validator",
        "verdict": verdict,
        "ok": verdict == "PASS",
        "gate_summary": {
            "total": len(all_gates),
            "passed": passed,
            "failed": len(failed_ids),
            "failed_gate_ids": failed_ids,
        },
        "rotation_convergence_ms": canonical["rotation_convergence_ms"],
        "old_revocation_convergence_ms": canonical["old_revocation_convergence_ms"],
        "sa_deletion_revocation_convergence_ms": canonical["revocation_convergence_ms"],
        "slo": canonical["performance"],
        "canonical": {
            "ok": canonical["ok"],
            "violations": canonical["violations"],
            "critical": canonical["critical"],
            "memory": canonical["memory"],
            "timeline": canonical["timeline"],
        },
        "naive_control": {
            "pathology_count": canonical["naive_control"]["pathology_count"],
            "required_pathology_count": canonical["naive_control"]["required_pathology_count"],
            "control_reproduction_ok": canonical["naive_control"]["control_reproduction_ok"],
            "codes": canonical["naive_control"]["codes"],
            "pathologies": canonical["naive_control"]["pathologies"],
        },
        "memory_pressure": pressure,
        "gates": all_gates,
    }


def run_acceptance(
    output_path: Path | str = DEFAULT_REPORT_PATH,
    summary_path: Path | str = DEFAULT_SUMMARY_PATH,
    trace_path: Path | str = DEFAULT_TRACE_PATH,
) -> dict[str, Any]:
    canonical = run_canonical(trace_path=trace_path)
    pressure = run_memory_pressure()
    report = build_report(canonical, pressure)
    output = Path(output_path)
    summary = Path(summary_path)
    output.parent.mkdir(parents=True, exist_ok=True)
    summary.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    summary_payload = {
        "project": report["project"],
        "verdict": report["verdict"],
        "ok": report["ok"],
        "gate_total": report["gate_summary"]["total"],
        "gate_passed": report["gate_summary"]["passed"],
        "gate_failed": report["gate_summary"]["failed"],
        "failed_gate_ids": report["gate_summary"]["failed_gate_ids"],
        "rotation_convergence_ms": report["rotation_convergence_ms"],
        "rotation_deadline_ms": canonical["config"]["rotation_convergence_deadline_ms"],
        "old_revocation_convergence_ms": report["old_revocation_convergence_ms"],
        "sa_deletion_revocation_convergence_ms": report["sa_deletion_revocation_convergence_ms"],
        "throughput_ratio": report["slo"]["throughput_ratio"],
        "p99_ratio": report["slo"]["p99_ratio"],
        "violation_count": len(report["canonical"]["violations"]),
        "naive_pathology_count": report["naive_control"]["pathology_count"],
        "memory_pressure_ok": pressure["cap_reproduction_ok"],
        "report_path": str(output.resolve()),
        "trace_path": str(Path(trace_path).resolve()) if trace_path else None,
    }
    summary.write_text(json.dumps(summary_payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return report
