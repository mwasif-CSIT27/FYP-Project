"""
Unified 1-Command Launcher for the Complete 6-Layer Hybrid Suricata + ML-NIDPS System.

Usage:
    # Select a live network adapter, then start all 6 layers:
    .\\.venv\\Scripts\\python.exe start_system\\app.py

    # Select a specific adapter without prompting:
    .\\.venv\\Scripts\\python.exe start_system\\app.py --interface "Ethernet"

    # Explicitly start only Layers 2-6 + SIEM Dashboard:
    .\\.venv\\Scripts\\python.exe start_system\\app.py --no-suricata

    # Preflight check of all 6 layers:
    .\\.venv\\Scripts\\python.exe start_system\\app.py --check
"""
from __future__ import annotations

import argparse
import atexit
import os
import subprocess
import sys
import threading
import time
from datetime import datetime
from pathlib import Path
import textwrap
from typing import Any, Dict, List, Tuple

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


def _select_capture_interface(interfaces: List[Dict[str, str]]) -> str:
    """Prompt the operator to choose one of the currently active capture adapters."""
    if not interfaces:
        raise RuntimeError(
            "No active capture interfaces were found. Check network adapter status and Suricata/Npcap."
        )

    print("\n  LIVE NETWORK ADAPTERS")
    print("  " + "-" * 64)
    for index, adapter in enumerate(interfaces, start=1):
        name = adapter.get("name") or adapter.get("npcap_device") or "Unknown"
        description = adapter.get("description", "")
        ipv4 = adapter.get("ipv4", "")
        details = " | ".join(value for value in (description, ipv4) if value)
        print(f"  {index:>2}. {name}" + (f"  ({details})" if details else ""))
    print("  " + "-" * 64)

    while True:
        choice = input("  Select interface number [Q to quit]: ").strip()
        if choice.lower() == "q":
            return ""
        if choice.isdecimal() and 1 <= int(choice) <= len(interfaces):
            adapter = interfaces[int(choice) - 1]
            return adapter.get("name") or adapter["npcap_device"]
        print(f"  Invalid selection. Enter a number from 1 to {len(interfaces)}, or Q to quit.")


def _capture_adapter(
    interfaces: List[Dict[str, str]],
    interface: str,
    device: str,
) -> Dict[str, str]:
    """Return adapter metadata for the device Suricata actually started on."""
    for adapter in interfaces:
        if device and adapter.get("npcap_device", "").lower() == device.lower():
            return adapter
    requested = interface.strip().lower()
    for adapter in interfaces:
        if requested and requested in {
            adapter.get("name", "").lower(),
            adapter.get("ipv4", "").lower(),
            adapter.get("npcap_device", "").lower(),
        }:
            return adapter
    return {}


def _dashboard_access_lines(config: DashboardConfig, port: int, adapter: Dict[str, str]) -> List[str]:
    lines = [f"  Dashboard (local)    : http://127.0.0.1:{port}"]
    if adapter:
        lines.append(
            "  Capture interface   : "
            f"{adapter.get('name') or 'Selected adapter'}"
            + (f" | {adapter.get('ipv4')}" if adapter.get("ipv4") else "")
        )
    if config.production_mode and config.oidc_configured:
        lines.extend([
            f"  Dashboard (HTTPS)   : {config.public_base_url}",
            "  Access path         : Authenticated HTTPS reverse proxy; app remains loopback-bound",
        ])
    else:
        lines.append("  Dashboard (LAN)     : Disabled until authenticated HTTPS proxy is configured")
        if adapter.get("ipv4"):
            lines.append(f"  Capture NIC IP      : {adapter['ipv4']} (not a dashboard URL)")
    return lines


def _print_startup_header() -> None:
    print("\n" + "=" * 68)
    print("  DEFENSE GUARD | LIVE NETWORK DETECTION")
    print("=" * 68)


def _runtime_status_panel(
    orchestrator: PipelineOrchestrator,
    dashboard_ready: bool,
    previous: Dict[str, int],
    last_runtime_error: str = "",
) -> Tuple[str, Dict[str, int]]:
    """Build a compact terminal panel from real layer metrics."""
    layer2 = orchestrator.ingestor.metrics()
    layer3 = orchestrator.ml_worker.metrics()
    layer4 = orchestrator.fusion_worker.metrics()
    layer5 = orchestrator.xai_worker.metrics()

    counters = {
        "eve": int(layer2.get("lines_read", 0)),
        "alerts": int(layer2.get("alerts_cached", 0)),
        "flows": int(layer3.get("flows_processed", 0)),
        "threats": int(layer3.get("known_attacks", 0))
        + int(layer3.get("behavioral_anomalies", 0)),
        "decisions": int(layer4.get("decisions_total", 0)),
        "xai": int(layer5.get("explained_total", 0)),
    }
    errors = {
        "L2": int(layer2.get("errors", 0)),
        "L3": int(layer3.get("errors", 0)),
        "L4": int(layer4.get("errors", 0)),
        "L5": int(layer5.get("errors", 0)),
    }
    broker_health = layer2.get("broker_health") or {}
    fallback_reason = broker_health.get("fallback_reason")
    broker_connected = bool(broker_health.get("connected", True))
    sensor_running = orchestrator.suricata.is_running()
    eve_path = orchestrator.suricata.config.eve_path
    eve_age = None
    if eve_path.is_file():
        eve_age = max(0, int(time.time() - eve_path.stat().st_mtime))

    if (
        not sensor_running
        or eve_age is None
        or any(errors.values())
        or fallback_reason
        or not broker_connected
    ):
        state = "DEGRADED"
    elif not dashboard_ready:
        state = "STARTING"
    elif eve_age > 30:
        state = "IDLE"
    else:
        state = "HEALTHY"

    delta = {
        key: value - previous.get(key, 0)
        for key, value in counters.items()
    }
    if eve_age is None:
        eve_state = "MISSING"
    else:
        eve_state = f"updated {eve_age}s ago" if eve_age <= 30 else f"idle {eve_age}s"
    issues = []
    if not sensor_running:
        issues.append("Suricata process is not running.")
    if eve_age is None:
        issues.append(f"EVE output is missing: {eve_path}")
    elif eve_age > 30:
        issues.append(f"No recent EVE writes for {eve_age}s.")
    if not broker_connected:
        issues.append("Stream broker is disconnected.")
    if fallback_reason:
        issues.append(f"Stream broker fallback: {fallback_reason}")
    for layer_name, metrics in (
        ("L2", layer2),
        ("L3", layer3),
        ("L4", layer4),
        ("L5", layer5),
    ):
        if errors[layer_name]:
            detail = metrics.get("last_error") or f"{errors[layer_name]} error(s)"
            issues.append(f"{layer_name}: {detail}")
    if last_runtime_error:
        issues.append(f"EVE pipeline: {last_runtime_error}")
    if not dashboard_ready:
        issues.append("Dashboard is still starting.")
    issue_text = textwrap.shorten("; ".join(issues) or "None", width=104, placeholder="...")
    broker_name = str(layer2.get("backend", "unknown")).upper()

    panel = "\n".join(
        [
            "=" * 82,
            "  DEFENSE GUARD | LIVE OPERATIONS",
            f"  STATUS: {state:<9}  {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            "-" * 82,
            f"  CAPTURE    {'RUNNING' if sensor_running else 'DOWN':<9}  EVE {eve_state}",
            f"  L2 INGEST  {broker_name:<9}  {counters['eve']} lines (+{delta['eve']}), "
            f"{counters['alerts']} Suricata alerts (+{delta['alerts']})  | Errors {errors['L2']}",
            f"  L3 ML      {'ACTIVE' if counters['flows'] else 'READY':<9}  "
            f"{counters['flows']} flows (+{delta['flows']}), suspicious {counters['threats']}  "
            f"| Errors {errors['L3']}",
            f"  L4 FUSION  {'ACTIVE' if counters['decisions'] else 'READY':<9}  "
            f"{counters['decisions']} decisions (+{delta['decisions']})  | Errors {errors['L4']}",
            f"  L5 XAI     {'ACTIVE' if counters['xai'] else 'READY':<9}  "
            f"{counters['xai']} explanations (+{delta['xai']})  | Errors {errors['L5']}",
            f"  L6 DASHBOARD {'READY' if dashboard_ready else 'STARTING':<9}  "
            f"http://{orchestrator.dashboard_config.host}:{orchestrator.dashboard_config.port}",
            "-" * 82,
            f"  EVE FILE   {textwrap.shorten(str(eve_path), width=72, placeholder='...')}",
            f"  ISSUE      {issue_text}",
            "  Refresh: 10 seconds  |  Ctrl+C: stop system",
            "=" * 82,
            "",
        ]
    )
    return panel, counters


def _clear_terminal() -> None:
    """Clear the interactive console before drawing the refreshed status panel."""
    if not sys.stdout.isatty():
        return
    if os.name == "nt":
        try:
            import ctypes

            kernel32 = ctypes.windll.kernel32
            handle = kernel32.GetStdHandle(-11)
            mode = ctypes.c_uint()
            if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
                kernel32.SetConsoleMode(handle, mode.value | 0x0004)
        except (AttributeError, OSError):
            pass
    sys.stdout.write("\033[2J\033[H")


def _track_runtime(
    orchestrator: PipelineOrchestrator,
    app: Any,
    stop_event: threading.Event,
) -> None:
    """Periodically report live capture, processing counters, and layer errors."""
    previous: Dict[str, int] = {}
    last_monitor_error = None
    while not stop_event.is_set():
        try:
            panel, previous = _runtime_status_panel(
                orchestrator,
                bool(getattr(app.state, "dashboard_ready", False)),
                previous,
                str(getattr(app.state, "last_runtime_error", "") or ""),
            )
            _clear_terminal()
            sys.stdout.write(panel)
            sys.stdout.flush()
            last_monitor_error = None
        except Exception as exc:
            message = f"{type(exc).__name__}: {exc}"
            if message != last_monitor_error:
                print(
                    f"  ERROR | Runtime status monitor failed: {message}",
                    file=sys.stderr,
                    flush=True,
                )
                last_monitor_error = message
        stop_event.wait(10)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Unified 6-Layer Hybrid Suricata + ML-NIDPS Enterprise SIEM Launcher"
    )
    parser.add_argument("--check", action="store_true", help="Verify all 6 layers and exit")
    parser.add_argument(
        "--no-suricata",
        action="store_true",
        help="Explicitly run without Layer 1 live capture (partial system)",
    )
    parser.add_argument(
        "--interface",
        default=None,
        help="Capture adapter name, IP, NPF device; omit to select interactively",
    )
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

    _print_startup_header()
    suricata_msg = "NOT STARTED"
    capture_adapter: Dict[str, str] = {}
    if not args.no_suricata:
        try:
            interface = args.interface
            if interface is None:
                interfaces = orchestrator.suricata.list_interfaces()
                interface = _select_capture_interface(interfaces)
            else:
                try:
                    interfaces = orchestrator.suricata.list_interfaces()
                except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
                    interfaces = []
                    print(
                        "  Capture interface details unavailable "
                        f"({type(exc).__name__}); trying the requested adapter."
                    )
            if not interface:
                print("\n  Startup cancelled. No system layers were started.")
                _cleanup()
                return 0
            res = orchestrator.start_live_suricata(interface=interface)
            if not res.get("running"):
                raise RuntimeError(res.get("message") or "Suricata did not remain running.")
            capture_adapter = _capture_adapter(
                interfaces,
                interface,
                str(res.get("device") or ""),
            )
            suricata_msg = f"LIVE (PID={res.get('pid')}, device={res.get('device')})"
        except KeyboardInterrupt:
            print("\n  Startup cancelled by operator.")
            _cleanup()
            return 130
        except Exception as exc:
            print(f"\n  STARTUP FAILED: Live Suricata could not start: {exc}")
            print("  The dashboard and downstream layers were not started.")
            _cleanup()
            return 1
    else:
        suricata_msg = "SKIPPED BY OPERATOR (--no-suricata)"

    print("\n  SYSTEM STATUS")
    print("  " + "-" * 64)
    print(f"  Layer 1 (Suricata)   : {suricata_msg}")
    print(f"  Layer 2 (Ingestion)  : {orchestrator.broker.backend_name.upper()} + live EVE tail")
    print("  Layer 3 (ML Engine)  : Live inference")
    print("  Layer 4 (Fusion)     : Live decision fusion")
    print("  Layer 5 (Async XAI)  : Live role-aware explanations")
    print(f"  Layer 6 (SOC UI)     : http://{args.host}:{args.port}")
    for line in _dashboard_access_lines(dash_cfg, args.port, capture_adapter):
        print(line)
    print(
        "  Capture mode         : LIVE (no PCAP replay)"
        if not args.no_suricata
        else "  Capture mode         : Layer 1 capture skipped by operator"
    )
    print("  Remote access        : Disabled unless authenticated configuration is enabled")
    print(f"  Tracking             : Live layer counters and errors every 10 seconds")
    print(f"  EVE log              : {orchestrator.suricata.config.eve_path}")
    print("  " + "-" * 64)
    print("  Press Ctrl+C to stop the system cleanly.\n")

    import uvicorn

    app = create_app(orchestrator=orchestrator, enable_live_tail=True)
    tracker_stop = threading.Event()
    tracker = threading.Thread(
        target=_track_runtime,
        args=(orchestrator, app, tracker_stop),
        name="nidps-console-status",
        daemon=True,
    )
    tracker.start()
    # warning level + no access log: per-request INFO lines would drown the
    # terminal during live traffic; real errors still surface.
    try:
        uvicorn.run(app, host=args.host, port=args.port, log_level="warning", access_log=False)
    except Exception as exc:
        print(f"\n  STARTUP FAILED: Dashboard server error: {type(exc).__name__}: {exc}")
        _cleanup()
        return 1
    finally:
        tracker_stop.set()
        tracker.join(timeout=2)
    if not getattr(app.state, "dashboard_startup_complete", False):
        print("\n  STARTUP FAILED: Dashboard server did not complete startup.")
        _cleanup()
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
