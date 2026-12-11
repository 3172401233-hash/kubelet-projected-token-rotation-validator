"""Command-line interface for the projected token rotation validator."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from .acceptance import DEFAULT_REPORT_PATH, DEFAULT_SUMMARY_PATH, DEFAULT_TRACE_PATH, run_acceptance
from .pressure import run_memory_pressure
from .scenario import run_canonical


def _print_summary(report: dict) -> None:
    summary = report["gate_summary"]
    print(f"Verdict: {report['verdict']}")
    print(f"Gates: {summary['passed']}/{summary['total']} passed")
    if summary["failed_gate_ids"]:
        print(f"Failed gates: {', '.join(summary['failed_gate_ids'])}")
    print(f"Rotation convergence: {report['rotation_convergence_ms']} ms (deadline 3000 ms)")
    print(
        "Revocation convergence: "
        f"old generation {report['old_revocation_convergence_ms']} ms; "
        f"ServiceAccount deletion {report['sa_deletion_revocation_convergence_ms']} ms"
    )
    slo = report["slo"]
    print(
        "SLO ratios: "
        f"throughput={slo['throughput_ratio']:.4f} (>=0.85), "
        f"P99={slo['p99_ratio']:.4f} (<=1.10)"
    )
    print(f"Naive pathologies reproduced: {report['naive_control']['pathology_count']}/4")
    print(f"Memory pressure: {'PASS' if report['memory_pressure']['cap_reproduction_ok'] else 'FAIL'}")
    print(f"Report: {DEFAULT_REPORT_PATH}")


def _command_acceptance(args: argparse.Namespace) -> int:
    report = run_acceptance(output_path=args.output, summary_path=args.summary, trace_path=args.trace)
    _print_summary(report)
    return 0 if report.get("ok") else 1


def _command_run(args: argparse.Namespace) -> int:
    result = run_canonical(workspace_root=args.workspace, trace_path=args.trace)
    payload = {
        "ok": result["ok"],
        "rotation_convergence_ms": result["rotation_convergence_ms"],
        "old_revocation_convergence_ms": result["old_revocation_convergence_ms"],
        "sa_deletion_revocation_convergence_ms": result["revocation_convergence_ms"],
        "performance": result["performance"],
        "violations": result["violations"],
        "naive_control": {
            "pathology_count": result["naive_control"]["pathology_count"],
            "codes": result["naive_control"]["codes"],
        },
        "critical": {
            "rotation": result["critical"]["rotation"],
            "cross_namespace": result["critical"]["cross_namespace"],
            "service_account_deletion": {
                "convergence_ms": result["critical"]["service_account_deletion"]["convergence_ms"],
                "final_decisions": result["critical"]["service_account_deletion"]["final_decisions"],
            },
        },
    }
    if args.report:
        output = Path(args.report)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    return 0 if result["ok"] and not result["violations"] else 1


def _command_pressure(args: argparse.Namespace) -> int:
    pressure = run_memory_pressure()
    payload = {
        "cap_reproduction_ok": pressure["cap_reproduction_ok"],
        "bounds_ok": pressure["bounds_ok"],
        "rejection_resources": pressure["rejection_resources"],
        "expected_rejection_resources": pressure["expected_rejection_resources"],
        "memory": pressure["memory"],
    }
    if args.output:
        output = Path(args.output)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    return 0 if pressure["cap_reproduction_ok"] else 1


def _command_demo(args: argparse.Namespace) -> int:
    report = run_acceptance()
    _print_summary(report)
    return 0 if report.get("ok") else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="kubelet-projected-token-rotation-validator",
        description="Deterministic projected token rotation, atomic read and revocation validator",
    )
    subparsers = parser.add_subparsers(dest="command")

    acceptance = subparsers.add_parser("acceptance", help="Run all gates and write artifacts")
    acceptance.add_argument("--output", default=str(DEFAULT_REPORT_PATH))
    acceptance.add_argument("--summary", default=str(DEFAULT_SUMMARY_PATH))
    acceptance.add_argument("--trace", default=str(DEFAULT_TRACE_PATH))
    acceptance.set_defaults(func=_command_acceptance)

    run = subparsers.add_parser("run", help="Run the canonical chaotic scenario")
    run.add_argument("--workspace", default=None, help="Keep and inspect the generated filesystem workspace")
    run.add_argument("--trace", default=None)
    run.add_argument("--report", default=None)
    run.set_defaults(func=_command_run)

    pressure = subparsers.add_parser("pressure", help="Run bounded-memory pressure cases")
    pressure.add_argument("--output", default=None)
    pressure.set_defaults(func=_command_pressure)

    demo = subparsers.add_parser("demo", help="Run acceptance and print a concise summary")
    demo.set_defaults(func=_command_demo)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "func", None):
        args = parser.parse_args(["acceptance"] + list(sys.argv[1:]))
    return int(args.func(args))
