"""
Unified 1-Command Launcher for the Complete 6-Layer Hybrid Suricata + ML-NIDPS System.

Usage:
    # Start all 6 layers (Suricata Live Capture + Ingestion + ML + Fusion + XAI + SIEM Dashboard):
    .\\.venv\\Scripts\\python.exe start_system\\app.py

    # Start Layers 2-6 + SIEM Dashboard without live Suricata (e.g., non-Admin or simulation mode):
    .\\.venv\\Scripts\\python.exe start_system\\app.py --no-suricata

    # Preflight check of all 6 layers:
    .\\.venv\\Scripts\\python.exe start_system\\app.py --check
"""
from __future__ import annotations

import argparse
import atexit
import os
import sys
from pathlib import Path
from typing import Any, Dict

_REPO_ROOT = Path(__file__).resolve().parent.parent
_PIPELINE_DIR = _REPO_ROOT / "nidps_pipeline"
for _p in (str(_REPO_ROOT), str(_PIPELINE_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)


def _load_dotenv(path: Path) -> None:
    """Load KEY=VALUE lines from `.env` without overriding existing env vars.

    The PowerShell launcher already does this; replicating it here means the
    tuned latency settings in `.env` apply no matter how `app.py` is started.
    """
    if not path.is_file():
        return
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        name, _, value = line.partition("=")
        name = name.strip()
        value = value.strip().strip('"').strip("'")
        if name and name not in os.environ:
            os.environ[name] = value


_load_dotenv(_REPO_ROOT / ".env")

import warnings as _warnings

# authlib's deprecate.py calls simplefilter("always", AuthlibDeprecationWarning)
# at import time, which wipes any filterwarnings() set beforehand. Intercept
# showwarning instead so the one-time "httpx module is deprecated" line that
# fires when soc_dashboard pulls in authlib.integrations.starlette_client is
# suppressed without hiding any other warning.
_orig_showwarning = _warnings.showwarning

def _quiet_authlib_httpx_warning(message, category, filename, lineno, file=None, line=None):
    if "httpx module is deprecated" in str(message):
        return
    _orig_showwarning(message, category, filename, lineno, file, line)

_warnings.showwarning = _quiet_authlib_httpx_warning
try:
    from ingestion import IngestionConfig
    from soc_dashboard import DashboardConfig, PipelineOrchestrator, create_app
finally:
    _warnings.showwarning = _orig_showwarning


def _print_preflight_summary(health: Dict[str, Any]) -> None:
    """Render a compact 6-layer preflight status instead of the full JSON dump."""
    layers = health.get("layers", {})
    sur = layers.get("layer1_suricata", {})
    l2 = layers.get("layer2_ingestion", {})
    l3 = layers.get("layer3_ml_inference", {})
    l4 = layers.get("layer4_decision_fusion", {})
    l5 = layers.get("layer5_async_xai", {})
    l6 = layers.get("layer6_siem_dashboard", {})
    readiness = health.get("production_readiness", {})

    def _ok(flag: Any) -> str:
        return "OK" if flag else "DEGRADED"

    print("=" * 68)
    print("  DEFENSE GUARD - PREFLIGHT STATUS (6 layers)")
    print("=" * 68)
    print(f"  Overall status       : {health.get('status', 'unknown')}")
    print(f"  L1 Suricata sensor   : {_ok(sur.get('ready'))} "
          f"(v{sur.get('version') or '?'}, npcap={sur.get('npcap')})")
    print(f"  L2 Ingestion broker  : {_ok(l2.get('errors', 0) == 0)} "
          f"backend={l2.get('backend', 'unknown')}")
    print(f"  L3 ML inference      : {_ok(l3.get('errors', 0) == 0)} "
          f"(avg {l3.get('avg_latency_ms', 0)}ms, max {l3.get('max_latency_ms', 0)}ms)")
    print(f"  L4 Decision fusion   : {_ok(l4.get('errors', 0) == 0)} "
          f"({l4.get('decisions_total', 0)} decisions, "
          f"{l4.get('duplicates_suppressed', 0)} dupes suppressed)")
    print(f"  L5 Async XAI         : {_ok(l5.get('errors', 0) == 0)} "
          f"(avg {l5.get('avg_xai_ms', 0)}ms, backend={l5.get('backend', 'unknown')})")
    print(f"  L6 SIEM dashboard    : {_ok(True)} db={l6.get('db_target', '?')}")

    for warning in health.get("warnings", []):
        print(f"  WARNING              : {warning}")

    failed = [c for c in readiness.get("checks", []) if c.get("status") != "PASS"]
    print(f"  Production readiness : {readiness.get('status', 'UNKNOWN')} "
          f"({len(failed)} of {len(readiness.get('checks', []))} checks pending)")
    for check in failed:
        print(f"    - {check.get('name')}: {check.get('status')} ({check.get('evidence')})")
    print("=" * 68)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Unified 6-Layer Hybrid Suricata + ML-NIDPS Enterprise SIEM Launcher"
    )
    parser.add_argument("--check", action="store_true", help="Verify all 6 layers and exit")
    parser.add_argument("--no-suricata", action="store_true", help="Skip starting live Suricata process")
    parser.add_argument("--interface", default="auto", help="Capture adapter name, IP, NPF device, or 'auto'")
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Loopback bind host; remote access requires configured authentication",
    )
    parser.add_argument("--port", type=int, default=8000, help="Dashboard bind port (default 8000)")
    default_backend = os.environ.get(
        "NIDPS_STREAM_BACKEND",
        "redis" if os.environ.get("NIDPS_ENVIRONMENT", "").strip().lower() == "production" else "auto",
    )
    parser.add_argument(
        "--backend",
        choices=["auto", "redis", "memory"],
        default=default_backend,
    )
    args = parser.parse_args()

    dash_cfg = DashboardConfig(host=args.host, port=args.port)
    if dash_cfg.production_mode and args.backend != "redis":
        raise ValueError("Production mode requires the Redis stream backend.")
    ing_cfg = IngestionConfig(backend=args.backend)
    orchestrator = PipelineOrchestrator(dashboard_config=dash_cfg, ingestion_config=ing_cfg)

    def _cleanup() -> None:
        try:
            orchestrator.stop_live_suricata()
        except Exception:
            pass
        try:
            orchestrator.broker.close()
        except Exception:
            pass
        try:
            orchestrator.store.close()
        except Exception:
            pass

    atexit.register(_cleanup)

    if args.check:
        health = orchestrator.system_health()
        _print_preflight_summary(health)
        _cleanup()
        return 0

    suricata_msg = "Skipped (--no-suricata)"
    if not args.no_suricata:
        try:
            res = orchestrator.start_live_suricata(interface=args.interface)
            suricata_msg = (
                f"LIVE (PID={res.get('pid')}, device={res.get('device')})"
                if res.get("running")
                else f"STANDBY ({res.get('message')})"
            )
        except Exception as exc:
            suricata_msg = f"STANDBY ({exc})"

    print("\n" + "=" * 68)
    print("  Defense Guard — Hybrid Suricata + ML-NIDPS initialized")
    print("=" * 68)
    print(f"  Layer 1 (Suricata)   : {suricata_msg}")
    print(f"  Layer 2 (Ingestion)  : {orchestrator.broker.backend_name.upper()} Streams + Live eve.json Tailer")
    print("  Layer 3 (ML Engine)  : LightGBM Binary + 4-Class + IsoForest + 60s Window")
    print("  Layer 4 (Fusion)     : Conflict-Free 6-Rule Decision Fusion + 10s Dedup")
    print("  Layer 5 (Async XAI)  : Role-Aware TreeSHAP (Tier-1 / Tier-2 / Tier-3)")
    print(f"  Layer 6 (Defense Guard UI) : http://127.0.0.1:{args.port}")
    print("  Remote access        : Disabled until server-side authentication is configured")
    print("=" * 68 + "\n")

    import uvicorn

    app = create_app(orchestrator=orchestrator, enable_live_tail=True)
    # warning level + no access log: per-request INFO lines would drown the
    # terminal during live traffic; real errors still surface.
    uvicorn.run(app, host=args.host, port=args.port, log_level="warning", access_log=False)
    return 0


if __name__ == "__main__":
    sys.exit(main())
