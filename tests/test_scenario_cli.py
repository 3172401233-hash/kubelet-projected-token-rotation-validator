import json
import tempfile
import unittest
from pathlib import Path

from kubelet_projected_token_rotation_validator.cli import main
from kubelet_projected_token_rotation_validator.pressure import run_memory_pressure
from kubelet_projected_token_rotation_validator.scenario import run_canonical


class CanonicalScenarioTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="kpt-scenario-test-")
        self.root = Path(self.temp.name)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_canonical_scenario_meets_all_safety_and_slo_requirements(self) -> None:
        result = run_canonical(
            workspace_root=self.root / "workspace",
            trace_path=self.root / "trace.jsonl",
        )
        self.assertTrue(result["ok"], msg=json.dumps(result["violations"], ensure_ascii=False, indent=2))
        self.assertEqual(result["violations"], [])
        self.assertLessEqual(result["rotation_convergence_ms"], 3_000)
        self.assertLessEqual(result["old_revocation_convergence_ms"], 1_200)
        self.assertLessEqual(result["revocation_convergence_ms"], 1_200)

        slo = result["performance"]
        self.assertGreaterEqual(slo["throughput_ratio"], 0.85)
        self.assertLessEqual(slo["p99_ratio"], 1.10)

        naive = result["naive_control"]
        self.assertTrue(naive["control_reproduction_ok"])
        self.assertEqual(naive["pathology_count"], 4)
        self.assertEqual(set(naive["codes"]), {
            "PARTIAL_TOKEN_READ",
            "CROSS_NAMESPACE_PATH_REUSE",
            "STALE_OLD_TOKEN_ACCEPTED_AFTER_REVOCATION",
            "SA_DELETION_CACHE_STILL_ACCEPTED",
        })

        critical = result["critical"]
        new_apis = critical["rotation"]["api_decisions"]
        self.assertTrue(all(item["accepted"] for item in new_apis.values()))
        old_final = critical["old_generation_revocation"]["final_decisions"]
        self.assertTrue(all(item["code"] == "TOKEN_REVOKED" for item in old_final.values()))
        sa_final = critical["service_account_deletion"]["final_decisions"]
        self.assertTrue(all(item["code"] == "SERVICE_ACCOUNT_REVOKED" for item in sa_final.values()))
        self.assertTrue(all(item["all_accepted"] for item in critical["unaffected"].values()))

        for resource, snapshot in result["memory"].items():
            self.assertLessEqual(snapshot["peak_entries"], int(snapshot["max_entries"]), resource)
            if snapshot["max_bytes"] is not None:
                self.assertLessEqual(snapshot["peak_bytes"], int(snapshot["max_bytes"]), resource)
            self.assertEqual(snapshot["rejections"], 0, resource)

        trace_lines = (self.root / "trace.jsonl").read_text(encoding="utf-8").splitlines()
        self.assertGreater(len(trace_lines), 10)
        for line in trace_lines:
            event = json.loads(line)
            self.assertIn("sequence", event)
            self.assertIn("kind", event)

    def test_memory_pressure_reproduces_hard_limits(self) -> None:
        pressure = run_memory_pressure()
        self.assertTrue(pressure["cap_reproduction_ok"])
        self.assertIn("revocation-wait-queue:entries", pressure["rejection_resources"])
        for resource, snapshot in pressure["memory"].items():
            self.assertLessEqual(snapshot["peak_entries"], int(snapshot["max_entries"]), resource)
            if snapshot["max_bytes"] is not None:
                self.assertLessEqual(snapshot["peak_bytes"], int(snapshot["max_bytes"]), resource)


class CliAcceptanceTests(unittest.TestCase):
    def test_acceptance_cli_writes_pass_summary_and_report(self) -> None:
        with tempfile.TemporaryDirectory(prefix="kpt-cli-test-") as temporary:
            root = Path(temporary)
            output = root / "report.json"
            summary = root / "summary.json"
            trace = root / "trace.jsonl"
            exit_code = main([
                "acceptance",
                "--output", str(output),
                "--summary", str(summary),
                "--trace", str(trace),
            ])
            self.assertEqual(exit_code, 0)
            report = json.loads(output.read_text(encoding="utf-8"))
            summary_payload = json.loads(summary.read_text(encoding="utf-8"))
            self.assertEqual(report["verdict"], "PASS")
            self.assertEqual(report["gate_summary"]["failed"], 0)
            self.assertTrue(summary_payload["ok"])
            self.assertTrue(trace.exists())


if __name__ == "__main__":
    unittest.main()
