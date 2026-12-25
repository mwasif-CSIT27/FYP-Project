import sys
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from start_system import app as launcher


class TestSystemLauncher(unittest.TestCase):
    def test_selects_the_operator_chosen_adapter(self):
        adapters = [
            {"name": "Ethernet", "description": "Intel Adapter", "ipv4": "192.0.2.10"},
            {"name": "Wi-Fi", "description": "Wireless Adapter", "ipv4": "192.0.2.11"},
        ]
        with patch("builtins.input", side_effect=["3", "2"]):
            selected = launcher._select_capture_interface(adapters)
        self.assertEqual(selected, "Wi-Fi")

    def test_quit_returns_without_selecting_an_adapter(self):
        with patch("builtins.input", return_value="q"):
            selected = launcher._select_capture_interface(
                [{"name": "Ethernet", "description": "Adapter", "ipv4": "192.0.2.10"}]
            )
        self.assertEqual(selected, "")

    def test_capture_adapter_uses_the_started_npcap_device(self):
        adapters = [
            {
                "name": "Wi-Fi",
                "description": "Wireless adapter",
                "ipv4": "192.168.1.9",
                "npcap_device": r"\Device\NPF_{wifi}",
            },
            {
                "name": "Ethernet",
                "description": "Wired adapter",
                "ipv4": "192.168.1.10",
                "npcap_device": r"\Device\NPF_{ethernet}",
            },
        ]
        selected = launcher._capture_adapter(
            adapters, "Wi-Fi", r"\Device\NPF_{ethernet}"
        )
        self.assertEqual(selected["name"], "Ethernet")
        self.assertEqual(selected["ipv4"], "192.168.1.10")

    def test_dashboard_addresses_keep_unconfigured_lan_access_disabled(self):
        lines = launcher._dashboard_access_lines(
            SimpleNamespace(production_mode=False),
            8000,
            {"name": "Wi-Fi", "ipv4": "192.168.1.9"},
        )
        self.assertIn("  Dashboard (local)    : http://127.0.0.1:8000", lines)
        self.assertIn(
            "  Dashboard (LAN)     : Disabled until authenticated HTTPS proxy is configured",
            lines,
        )
        self.assertIn("  Capture NIC IP      : 192.168.1.9 (not a dashboard URL)", lines)

    def test_dashboard_prints_configured_authenticated_https_endpoint(self):
        lines = launcher._dashboard_access_lines(
            SimpleNamespace(
                production_mode=True,
                oidc_configured=True,
                public_base_url="https://soc.example.internal",
            ),
            8000,
            {},
        )
        self.assertIn("  Dashboard (HTTPS)   : https://soc.example.internal", lines)
        self.assertTrue(any("app remains loopback-bound" in line for line in lines))

    def test_empty_adapter_list_fails_clearly(self):
        with self.assertRaisesRegex(RuntimeError, "No active capture interfaces"):
            launcher._select_capture_interface([])

    def test_runtime_status_reports_layer_counts_and_errors(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            eve_path = Path(tmp_dir) / "eve.json"
            eve_path.write_text("{}\n", encoding="utf-8")
            orchestrator = SimpleNamespace(
                dashboard_config=SimpleNamespace(host="127.0.0.1", port=8000),
                suricata=SimpleNamespace(
                    is_running=lambda: True,
                    config=SimpleNamespace(eve_path=eve_path),
                ),
                ingestor=SimpleNamespace(
                    metrics=lambda: {
                        "lines_read": 6,
                        "alerts_cached": 1,
                        "errors": 0,
                        "backend": "memory",
                        "broker_health": {"fallback_reason": None},
                    }
                ),
                ml_worker=SimpleNamespace(
                    metrics=lambda: {
                        "flows_processed": 5,
                        "known_attacks": 1,
                        "behavioral_anomalies": 0,
                        "errors": 0,
                    }
                ),
                fusion_worker=SimpleNamespace(
                    metrics=lambda: {"decisions_total": 5, "errors": 0}
                ),
                xai_worker=SimpleNamespace(
                    metrics=lambda: {"explained_total": 1, "errors": 0}
                ),
            )
            panel, counters = launcher._runtime_status_panel(orchestrator, True, {})

        self.assertIn("STATUS: HEALTHY", panel)
        self.assertIn("L2 INGEST  MEMORY", panel)
        self.assertIn("6 lines (+6)", panel)
        self.assertIn("5 flows (+5), suspicious 1", panel)
        self.assertIn("Errors 0", panel)
        self.assertEqual(counters["xai"], 1)

    def test_runtime_status_marks_worker_errors_as_degraded(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            eve_path = Path(tmp_dir) / "eve.json"
            eve_path.write_text("{}\n", encoding="utf-8")
            orchestrator = SimpleNamespace(
                dashboard_config=SimpleNamespace(host="127.0.0.1", port=8000),
                suricata=SimpleNamespace(
                    is_running=lambda: True,
                    config=SimpleNamespace(eve_path=eve_path),
                ),
                ingestor=SimpleNamespace(
                    metrics=lambda: {
                        "lines_read": 0,
                        "alerts_cached": 0,
                        "errors": 2,
                        "backend": "memory",
                        "broker_health": {"fallback_reason": None},
                    }
                ),
                ml_worker=SimpleNamespace(metrics=lambda: {"errors": 0}),
                fusion_worker=SimpleNamespace(metrics=lambda: {"errors": 0}),
                xai_worker=SimpleNamespace(metrics=lambda: {"errors": 0}),
            )
            panel, _ = launcher._runtime_status_panel(orchestrator, True, {})

        self.assertIn("STATUS: DEGRADED", panel)
        self.assertIn("L2: 2 error(s)", panel)

    def test_live_capture_failure_does_not_start_dashboard(self):
        orchestrator = SimpleNamespace(
            suricata=SimpleNamespace(list_interfaces=lambda: []),
            start_live_suricata=lambda interface: {"running": False, "message": "capture denied"},
            stop_live_suricata=lambda: None,
            broker=SimpleNamespace(backend_name="memory", close=lambda: None),
            store=SimpleNamespace(close=lambda: None),
        )
        dashboard_config = SimpleNamespace(production_mode=False)
        with ExitStack() as stack:
            stack.enter_context(patch.object(sys, "argv", ["app.py", "--interface", "Ethernet"]))
            stack.enter_context(
                patch.object(launcher, "DashboardConfig", return_value=dashboard_config)
            )
            stack.enter_context(patch.object(launcher, "IngestionConfig", return_value=object()))
            stack.enter_context(
                patch.object(launcher, "PipelineOrchestrator", return_value=orchestrator)
            )
            stack.enter_context(patch.object(launcher.atexit, "register"))
            create_app = stack.enter_context(patch.object(launcher, "create_app"))
            self.assertEqual(launcher.main(), 1)
        create_app.assert_not_called()


if __name__ == "__main__":
    unittest.main()
