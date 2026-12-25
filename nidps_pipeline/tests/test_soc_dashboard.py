import asyncio
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import AsyncMock, patch

import fakeredis
import psycopg2
from fastapi.testclient import TestClient

_PIPELINE_DIR = Path(__file__).resolve().parent.parent
_REPO_ROOT = _PIPELINE_DIR.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))
if str(_PIPELINE_DIR) not in sys.path:
    sys.path.insert(0, str(_PIPELINE_DIR))

# The DashboardConfig dataclass reads NIDPS_* environment variables at class
# definition (import) time for its field defaults.  Sanitize the environment
# BEFORE importing the package so leaked live/CI settings (e.g.
# NIDPS_ALLOW_UNAUTHENTICATED_LOCAL_ACTIONS=true, NIDPS_LAST_RESTORE_TEST_AT)
# never become the defaults a test relies on.
_PG_KEYS = {
    "NIDPS_DB_HOST",
    "NIDPS_DB_PORT",
    "NIDPS_DB_NAME",
    "NIDPS_DB_USER",
    "NIDPS_DB_PASSWORD",
}


def _load_pg_env(path: Path) -> None:
    """Load ONLY the PostgreSQL connection vars from `.env` (never the rest of
    the live configuration), so the local credentials apply when running tests
    directly while the test environment stays otherwise deterministic."""
    if not path.is_file():
        return
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        name, _, value = line.partition("=")
        name = name.strip()
        if name not in _PG_KEYS or name in os.environ:
            continue
        os.environ[name] = value.strip().strip('"').strip("'")


def _sanitize_test_env() -> None:
    """Drop live/leaked NIDPS configuration from the environment so the test
    process is deterministic regardless of how it was launched.

    Only the PostgreSQL connection vars may come from `.env` (the local
    credentials needed to reach the scratch databases); everything else
    (auth flags, backup dirs, restore timestamps, model reports) must come
    from the test itself, never from a parent shell or the live config."""
    for name in list(os.environ):
        if name.startswith("NIDPS_") and name not in _PG_KEYS:
            del os.environ[name]
    _load_pg_env(_REPO_ROOT / ".env")


_sanitize_test_env()

from ingestion import IngestionConfig, RedisStreamBroker
from nidps_pipeline.config import ATTACK_ML_CLASS_NAMES
from predictor import NIDPSPipeline
from soc_dashboard import (
    DashboardConfig,
    PipelineOrchestrator,
    SIEMStore,
    SafeIPSEnforcer,
    create_app,
)
from soc_dashboard.backup import create_scheduled_backup
from soc_dashboard.gemini_xai import build_explanation_input, explain_with_gemini
from suricata_layer import SuricataConfig, SuricataEngine


_SCRATCH_SEQ = 0


@contextmanager
def _scratch_pg_database():
    """Create a disposable PostgreSQL database, yield its name, and drop it on exit."""
    global _SCRATCH_SEQ
    _SCRATCH_SEQ += 1
    cfg = DashboardConfig()
    admin = psycopg2.connect(
        host=cfg.db_host,
        port=int(cfg.db_port),
        dbname="postgres",
        user=cfg.db_user,
        password=cfg.db_password,
        connect_timeout=10,
    )
    try:
        admin.autocommit = True
        dbname = f"nidps_test_{os.getpid()}_{_SCRATCH_SEQ}"
        with admin.cursor() as cur:
            cur.execute('DROP DATABASE IF EXISTS "%s"' % dbname)
            cur.execute('CREATE DATABASE "%s"' % dbname)
        yield dbname
    finally:
        admin.autocommit = True
        with admin.cursor() as cur:
            cur.execute('DROP DATABASE IF EXISTS "%s"' % dbname)
        admin.close()


class TestSOCDashboard(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.shared_pipeline = NIDPSPipeline(enable_xai=True, enable_window_state=True)

    def setUp(self):
        self.shared_pipeline.reset_window_state()
        self.tmpdir = tempfile.TemporaryDirectory()
        tmp = Path(self.tmpdir.name)
        self.rules_path = tmp / "ml_dynamic.rules"
        self.rules_path.write_text("# test dynamic rules\n", encoding="utf-8")

        self._pg_db_cm = _scratch_pg_database()
        self.scratch_db = self._pg_db_cm.__enter__()

        self.dash_cfg = DashboardConfig(
            db_name=self.scratch_db,
            validate_suricata_on_approve=False,
            allow_unauthenticated_local_actions=True,
            local_manager_auth_enabled=False,
            log_retention_days=30,
        )
        self.ing_cfg = IngestionConfig(backend="redis")
        self.fake_redis = fakeredis.FakeRedis(decode_responses=True)
        self.broker = RedisStreamBroker(self.ing_cfg, redis_client=self.fake_redis)
        self.sur_engine = SuricataEngine(SuricataConfig(dynamic_rules_path=self.rules_path))

        self.orch = PipelineOrchestrator(
            dashboard_config=self.dash_cfg,
            ingestion_config=self.ing_cfg,
            broker=self.broker,
            pipeline_with_xai=self.shared_pipeline,
            suricata_engine=self.sur_engine,
        )
        self.app = create_app(self.orch, enable_live_tail=False)
        self.client = TestClient(self.app)

    def tearDown(self):
        self.orch.store.close()
        if self.scratch_db is not None:
            try:
                self._pg_db_cm.__exit__(None, None, None)
            finally:
                self._pg_db_cm = None
        self.tmpdir.cleanup()

    def test_remote_dashboard_bind_is_rejected_without_auth(self):
        with self.assertRaisesRegex(ValueError, "Remote dashboard binding is disabled"):
            DashboardConfig(host="0.0.0.0")

    def test_container_dashboard_bind_requires_explicit_container_mode(self):
        with patch.dict(os.environ, {"NIDPS_CONTAINERIZED": "true"}):
            config = DashboardConfig(host="0.0.0.0")
        self.assertEqual(config.host, "0.0.0.0")
        with patch.dict(os.environ, {"NIDPS_CONTAINERIZED": "true"}):
            with self.assertRaisesRegex(ValueError, "Remote dashboard binding is disabled"):
                DashboardConfig(environment="production", host="0.0.0.0")

    def test_production_configuration_requires_encrypted_oidc_and_service_credentials(self):
        production_values = {
            "environment": "production",
            "public_base_url": "https://soc.example.test",
            "entra_tenant_id": "123e4567-e89b-12d3-a456-426614174000",
            "entra_client_id": "test-client-id",
            "entra_client_secret": "test-client-secret",
            "ingest_token": "x" * 32,
            "db_host": "db.internal",
            "db_name": "nidps_prod",
            "db_user": "svc_nidps",
            "allow_unauthenticated_local_actions": False,
        }
        config = DashboardConfig(**production_values)
        self.assertTrue(config.production_mode)
        self.assertTrue(config.oidc_configured)

        invalid_values = dict(production_values)
        invalid_values["ingest_token"] = ""
        with self.assertRaisesRegex(ValueError, "NIDPS_INGEST_TOKEN"):
            DashboardConfig(**invalid_values)

        # Legacy file-based database targets (the old SQLite path) are rejected.
        invalid_values = dict(production_values)
        invalid_values["db_name"] = Path(self.tmpdir.name) / "siem.db"
        with self.assertRaisesRegex(ValueError, "PostgreSQL host/database name"):
            DashboardConfig(**invalid_values)

    def test_production_requests_enforce_session_csrf_roles_and_service_token(self):
        with _scratch_pg_database() as dbname:
            cfg = DashboardConfig(
                environment="production",
                public_base_url="https://soc.example.test",
                entra_tenant_id="123e4567-e89b-12d3-a456-426614174000",
                entra_client_id="test-client-id",
                entra_client_secret="test-client-secret",
                ingest_token="x" * 32,
                db_host="127.0.0.1",
                db_name=dbname,
                db_user=DashboardConfig().db_user,
                allow_unauthenticated_local_actions=False,
            )
            production_ingestion = IngestionConfig(
                backend="redis",
                redis_url="redis://nidps:test-password@127.0.0.1:6379/0",
            )
            production_orch = PipelineOrchestrator(
                dashboard_config=cfg,
                ingestion_config=production_ingestion,
                broker=self.broker,
                pipeline_with_xai=self.shared_pipeline,
                suricata_engine=self.sur_engine,
            )
            production_app = create_app(production_orch, enable_live_tail=False)
            client = TestClient(
                production_app,
                base_url=cfg.public_base_url,
                follow_redirects=False,
                client=("127.0.0.1", 54321),
            )
            try:
                self.assertEqual(client.get("/").status_code, 303)
                self.assertEqual(client.get("/api/alerts").status_code, 401)
                session_status = client.get("/api/session")
                self.assertEqual(session_status.status_code, 200)
                self.assertTrue(session_status.json()["auth_required"])
                self.assertFalse(session_status.json()["authenticated"])

                session_token = "server-side-tier1-session"
                csrf_token = "session-csrf-token"
                production_orch.store.save_auth_session(
                    session_token,
                    {
                        "user": {"sub": "analyst-1", "name": "Analyst", "role": "tier1"},
                        "csrf_token": csrf_token,
                    },
                    time.time() + 3600,
                )
                client.cookies.set(
                    "__Host-defenseguard_session",
                    session_token,
                    domain="soc.example.test",
                    path="/",
                )
                session_response = client.get("/api/session")
                self.assertEqual(session_response.status_code, 200)
                self.assertEqual(session_response.json()["user"]["role"], "tier1")

                denied_csrf = client.post(
                    "/api/rules/999/revoke",
                    headers={"Origin": cfg.public_base_url, "X-CSRF-Token": "wrong"},
                )
                self.assertEqual(denied_csrf.status_code, 403)
                denied_role = client.post(
                    "/api/rules/999/revoke",
                    headers={"Origin": cfg.public_base_url, "X-CSRF-Token": csrf_token},
                )
                self.assertEqual(denied_role.status_code, 403)
                denied_escalation = client.post(
                    "/api/alerts/nonexistent/approve",
                    json={"role": "tier3", "ttl_minutes": 30},
                    headers={"Origin": cfg.public_base_url, "X-CSRF-Token": csrf_token},
                )
                self.assertEqual(denied_escalation.status_code, 403)
                system_logs, _ = production_orch.store.list_logs(category="system")
                self.assertTrue(any(log["event_type"] == "role_action_rejected" for log in system_logs))

                remote_client = TestClient(
                    production_app,
                    base_url=cfg.public_base_url,
                    follow_redirects=False,
                    client=("203.0.113.10", 54323),
                )
                remote_client.cookies.set(
                    "__Host-defenseguard_session",
                    session_token,
                    domain="soc.example.test",
                    path="/",
                )
                remote_health = remote_client.get(
                    "/api/health",
                    headers={"X-Forwarded-Proto": "https"},
                ).json()
                remote_tls = next(
                    check for check in remote_health["production_readiness"]["checks"]
                    if check["name"] == "TLS termination"
                )
                self.assertEqual(remote_tls["status"], "NOT_VERIFIED")

                health = client.get("/api/health", headers={"X-Forwarded-Proto": "https"}).json()
                check_statuses = {
                    check["name"]: check["status"]
                    for check in health["production_readiness"]["checks"]
                }
                self.assertEqual(check_statuses["TLS termination"], "PASS")
                self.assertEqual(check_statuses["Entra role authorization"], "PASS")
                self.assertEqual(check_statuses["Database backup"], "BLOCKED")
                self.assertEqual(check_statuses["Disaster recovery restore test"], "BLOCKED")
                self.assertEqual(check_statuses["Model validation and calibration"], "BLOCKED")
                self.assertEqual(check_statuses["Single-node availability risk"], "BLOCKED")
                self.assertEqual(check_statuses["Durable stream broker"], "BLOCKED")
                self.assertEqual(health["production_readiness"]["status"], "NOT_PRODUCTION_READY")

                production_orch.store.delete_auth_session(session_token)
                production_orch.store.save_decision({
                    "decision_id": "role-approval-test",
                    "src_ip": "185.220.101.44",
                    "dst_port": 80,
                    "proto": "TCP",
                    "final_verdict": "DUAL_CONFIRMED_ATTACK",
                    "canonical_attack_class": "web-attack",
                })
                tier2_token = "server-side-tier2-session"
                tier2_csrf = "tier2-csrf-token"
                production_orch.store.save_auth_session(
                    tier2_token,
                    {
                        "user": {"sub": "analyst-2", "name": "Responder", "role": "tier2"},
                        "csrf_token": tier2_csrf,
                    },
                    time.time() + 3600,
                )
                client.cookies.set(
                    "__Host-defenseguard_session",
                    tier2_token,
                    domain="soc.example.test",
                    path="/",
                )
                approved = client.post(
                    "/api/alerts/role-approval-test/approve",
                    json={"role": "tier3", "ttl_minutes": 30},
                    headers={"Origin": cfg.public_base_url, "X-CSRF-Token": tier2_csrf},
                )
                self.assertEqual(approved.status_code, 200)
                rule = approved.json()["rule"]
                self.assertEqual(rule["approved_by_role"], "tier2")

                production_orch.store.delete_auth_session(tier2_token)
                tier3_token = "server-side-tier3-session"
                tier3_csrf = "tier3-csrf-token"
                production_orch.store.save_auth_session(
                    tier3_token,
                    {
                        "user": {"sub": "analyst-3", "name": "Administrator", "role": "tier3"},
                        "csrf_token": tier3_csrf,
                    },
                    time.time() + 3600,
                )
                client.cookies.set(
                    "__Host-defenseguard_session",
                    tier3_token,
                    domain="soc.example.test",
                    path="/",
                )
                revoked = client.post(
                    f"/api/rules/{rule['id']}/revoke",
                    headers={"Origin": cfg.public_base_url, "X-CSRF-Token": tier3_csrf},
                )
                self.assertEqual(revoked.status_code, 200)

                ingest_client = TestClient(
                    production_app,
                    base_url=cfg.public_base_url,
                    follow_redirects=False,
                    client=("127.0.0.1", 54322),
                )
                denied_ingest = ingest_client.post(
                    "/api/ingest/eve",
                    json={"lines": []},
                    headers={"Authorization": "Bearer invalid-token"},
                )
                self.assertEqual(denied_ingest.status_code, 401)
                system_logs, _ = production_orch.store.list_logs(category="system")
                self.assertTrue(any(log["event_type"] == "service_ingest_rejected" for log in system_logs))

                ingest_response = ingest_client.post(
                    "/api/ingest/eve",
                    json={"lines": []},
                    headers={"Authorization": f"Bearer {cfg.ingest_token}"},
                )
                self.assertEqual(ingest_response.status_code, 200)

                logout = client.post(
                    "/auth/logout",
                    headers={"Origin": cfg.public_base_url, "X-CSRF-Token": tier3_csrf},
                )
                self.assertEqual(logout.status_code, 200)
                self.assertIn("Secure", logout.headers["set-cookie"])
                self.assertEqual(production_orch.store.count_authenticated_sessions(), 0)
            finally:
                production_orch.store.close()

    def test_database_backup_and_model_release_evidence_are_verified(self):
        backup_dir = Path(self.tmpdir.name) / "backups"
        self.orch.store.save_system_log("INFO", "test", "backup", "backup test marker")
        self.dash_cfg.backup_dir = backup_dir
        backup_path = create_scheduled_backup(self.dash_cfg)
        self.assertTrue(backup_path.is_file())
        self.assertEqual(self.orch._backup_check()["status"], "PASS")
        bad_backup_dir = Path(self.tmpdir.name) / "invalid-backup"
        bad_backup_dir.mkdir()
        (bad_backup_dir / "siem-invalid.sql").write_text("not a database", encoding="utf-8")
        self.dash_cfg.backup_dir = bad_backup_dir
        self.assertEqual(self.orch._backup_check()["status"], "FAIL")
        self.dash_cfg.backup_dir = backup_dir
        self.assertEqual(self.orch._backup_check()["status"], "PASS")
        self.assertEqual(self.orch._restore_test_check()["status"], "BLOCKED")
        restore_test_at = datetime.now(timezone.utc).isoformat()
        self.dash_cfg.last_restore_test_at = restore_test_at
        self.assertEqual(self.orch._restore_test_check()["status"], "PASS")
        self.dash_cfg.last_restore_test_at = "2000-01-01T00:00:00+00:00"
        self.assertEqual(self.orch._restore_test_check()["status"], "BLOCKED")

        now = datetime.now(timezone.utc).isoformat()
        report_path = Path(self.tmpdir.name) / "model-validation.json"
        report = {
            "schema_version": 1,
            "release_id": "test-release",
            "evaluated_at": now,
            "model_artifacts": self.orch._model_artifact_hashes,
            "dataset": {"dataset_id": "independent-test", "independent_test_set": True},
            "metrics": {
                "binary": {"false_positive_rate": 0.01},
                "multiclass": {
                    "macro_f1": 0.9,
                    "per_class_recall": {name: 0.8 for name in ATTACK_ML_CLASS_NAMES},
                },
                "calibration": {"expected_calibration_error": 0.02},
            },
            "approval": {"status": "approved", "reviewer": "SOC reviewer", "approved_at": now},
        }
        report_path.write_text(json.dumps(report), encoding="utf-8")
        self.dash_cfg.model_validation_report = report_path
        self.assertEqual(self.orch._model_validation_check()["status"], "PASS")

        report["model_artifacts"] = {"unrecognized": "hash-mismatch"}
        report_path.write_text(json.dumps(report), encoding="utf-8")
        self.assertEqual(self.orch._model_validation_check()["status"], "BLOCKED")

    def test_api_mutations_are_disabled_without_auth_by_default(self):
        self.assertFalse(DashboardConfig(db_name=self.scratch_db).allow_unauthenticated_local_actions)
        self.orch.dashboard_config.allow_unauthenticated_local_actions = False
        response = self.client.post("/api/ingest/eve", json={"lines": []})
        self.assertEqual(response.status_code, 503)
        self.orch.dashboard_config.allow_unauthenticated_local_actions = True

    def test_local_manager_first_run_setup_login_and_request_protection(self):
        self.dash_cfg.local_manager_auth_enabled = True
        setup_origin = {"Origin": "http://testserver"}

        setup_status = self.client.get("/api/session").json()
        self.assertTrue(setup_status["setup_required"])
        self.assertEqual(self.client.get("/api/health").status_code, 401)
        credentials = {
            "username": "soc.manager",
            "password": "a-strong-local-manager-password",
            "password_confirmation": "a-strong-local-manager-password",
        }
        self.assertEqual(
            self.client.post("/auth/local-setup", json=credentials).status_code,
            403,
        )
        mismatch = dict(credentials, password_confirmation="different-strong-password")
        self.assertEqual(
            self.client.post("/auth/local-setup", json=mismatch, headers=setup_origin).status_code,
            400,
        )

        setup = self.client.post(
            "/auth/local-setup",
            json=credentials,
            headers=setup_origin,
        )
        self.assertEqual(setup.status_code, 200)
        account = self.orch.store.get_local_manager_account()
        self.assertIsNotNone(account)
        self.assertNotIn(credentials["password"], account["password_hash"])
        self.assertEqual(self.client.get("/api/health").status_code, 200)
        self.assertEqual(
            self.client.post("/auth/local-setup", json=credentials, headers=setup_origin).status_code,
            409,
        )
        self.assertEqual(
            self.client.post("/auth/logout", headers=setup_origin).status_code,
            403,
        )
        csrf = setup.json()["csrf_token"]
        logout = self.client.post(
            "/auth/logout",
            headers=dict(setup_origin, **{"X-CSRF-Token": csrf}),
        )
        self.assertEqual(logout.status_code, 200)
        self.assertEqual(logout.json()["logout_url"], "")
        self.assertEqual(self.client.get("/api/health").status_code, 401)

        bad_login = self.client.post(
            "/auth/local-login",
            json={"username": credentials["username"], "password": "incorrect-password"},
            headers=setup_origin,
        )
        self.assertEqual(bad_login.status_code, 401)
        login = self.client.post(
            "/auth/local-login",
            json={"username": credentials["username"], "password": credentials["password"]},
            headers=setup_origin,
        )
        self.assertEqual(login.status_code, 200)
        self.assertEqual(self.client.get("/api/session").json()["user"]["role"], "tier3")
        with patch.object(
            self.orch.suricata,
            "list_interfaces",
            return_value=[{"name": "Ethernet", "ipv4": "192.0.2.10"}],
        ):
            interfaces = self.client.get("/api/suricata/interfaces")
        self.assertEqual(interfaces.status_code, 200)
        self.assertEqual(interfaces.json()["items"][0]["name"], "Ethernet")
        with patch.object(
            self.orch.suricata,
            "list_interfaces",
            side_effect=subprocess.TimeoutExpired("powershell", 15),
        ):
            interface_error = self.client.get("/api/suricata/interfaces")
        self.assertEqual(interface_error.status_code, 503)
        self.assertIn("Could not load active capture interfaces", interface_error.json()["detail"])

        junior = {
            "username": "junior.one",
            "role": "tier1",
            "password": "a-strong-junior-password",
            "password_confirmation": "a-strong-junior-password",
        }
        expert = {
            "username": "expert.one",
            "role": "tier2",
            "password": "a-strong-expert-password",
            "password_confirmation": "a-strong-expert-password",
        }
        manager_headers = dict(setup_origin, **{"X-CSRF-Token": login.json()["csrf_token"]})
        self.assertEqual(self.client.post("/api/local-users", json=junior).status_code, 403)
        self.assertEqual(
            self.client.post("/api/local-users", json=junior, headers=manager_headers).status_code,
            200,
        )
        self.assertEqual(
            self.client.post("/api/local-users", json=expert, headers=manager_headers).status_code,
            200,
        )
        accounts = self.client.get("/api/local-users").json()["items"]
        self.assertEqual([item["role"] for item in accounts], ["tier1", "tier2"])
        self.assertNotIn("password_hash", accounts[0])

        decision = {
            "decision_id": "managed-case-test",
            "flow_id": 99001,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "src_ip": "198.51.100.27",
            "dst_ip": "10.0.0.8",
            "src_port": 43210,
            "dst_port": 443,
            "proto": "TCP",
            "final_verdict": "KNOWN_ATTACK",
            "severity": "high",
            "risk_score": 88,
            "canonical_attack_class": "web-attack",
            "recommended_action": "REVIEW",
            "decision_reason": "Matched suspicious web traffic indicators.",
            "raw_flow": {"payload": "restricted packet data"},
            "evidence": {"ml": {"predicted_class": "web-attack"}, "suricata": {"sid": 1, "signature": "test signature"}},
        }
        self.orch.store.save_decision(decision)
        self.orch.store.save_decision({
            "decision_id": "tier1-hidden-benign",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "src_ip": "192.0.2.15",
            "dst_ip": "10.0.0.9",
            "final_verdict": "BENIGN",
            "severity": "INFO",
            "risk_score": 0,
            "canonical_attack_class": "benign",
        })
        self.orch.store.save_xai_bundle({
            "decision_id": decision["decision_id"],
            "flow_id": decision["flow_id"],
            "roles": {
                "tier3": {
                    "final_verdict": "KNOWN_ATTACK",
                    "severity": "high",
                    "risk_score": 88,
                    "mitre_attack": {"technique_id": "T1190", "technique": "Exploit Public-Facing Application"},
                    "top_10_feature_attributions": [
                        {"description": "Unusual HTTP request size", "binary_shap": 0.4, "class_shap": 0.3}
                    ],
                    "counterfactual_insight": "A normal request profile would reduce the model score.",
                },
                "tier1": {"top_3_shap_drivers": [], "triage_summary": ["Check web-server logs."]},
                "tier2": {"top_10_feature_attributions": []},
            },
        })
        self.dash_cfg.google_ai_studio_api_key = "test-only-key"
        with patch(
            "soc_dashboard.app.explain_with_gemini",
            new_callable=AsyncMock,
            return_value="Advisory: review the web-server logs.",
        ) as explain:
            explanation = self.client.post(
                f"/api/alerts/{decision['decision_id']}/plain-english",
                headers=manager_headers,
            )
        self.assertEqual(explanation.status_code, 200)
        self.assertIn("Advisory", explanation.json()["explanation"])
        explain_call = explain.await_args
        self.assertIsNotNone(explain_call)
        assert explain_call is not None
        sent_input = explain_call.args[2]
        self.assertNotIn(decision["src_ip"], json.dumps(sent_input))
        self.assertNotIn(decision["dst_ip"], json.dumps(sent_input))

        manager_logout = self.client.post(
            "/auth/logout",
            headers=dict(setup_origin, **{"X-CSRF-Token": login.json()["csrf_token"]}),
        )
        self.assertEqual(manager_logout.status_code, 200)
        junior_login = self.client.post(
            "/auth/local-login",
            json={"username": junior["username"], "password": junior["password"]},
            headers=setup_origin,
        )
        self.assertEqual(junior_login.status_code, 200)
        self.assertEqual(junior_login.json()["user"]["role"], "tier1")
        self.assertEqual(self.client.get("/api/local-users").status_code, 403)
        self.assertEqual(self.client.get("/api/kpis").status_code, 403)
        self.assertEqual(self.client.get("/api/analytics").status_code, 403)
        self.assertEqual(self.client.get("/api/logs").status_code, 403)
        self.assertEqual(self.client.get("/api/rules").status_code, 403)
        self.assertEqual(self.client.get("/api/alerts/export.csv").status_code, 403)
        junior_alerts = self.client.get("/api/alerts?threats_only=false").json()["items"]
        self.assertTrue(junior_alerts)
        self.assertTrue(all(item["final_verdict"] != "BENIGN" for item in junior_alerts))
        junior_detail = self.client.get(f"/api/alerts/{decision['decision_id']}").json()
        self.assertNotIn("raw_flow", junior_detail["decision"])
        self.assertNotIn("restricted packet data", json.dumps(junior_detail))
        junior_headers = dict(setup_origin, **{"X-CSRF-Token": junior_login.json()["csrf_token"]})
        case_url = f"/api/alerts/{decision['decision_id']}/case"
        self.assertEqual(
            self.client.post(case_url, json={"status": "resolved", "note": "Not permitted"}, headers=junior_headers).status_code,
            403,
        )
        escalated = self.client.post(
            case_url,
            json={"status": "escalated", "note": "Please review the web traffic."},
            headers=junior_headers,
        )
        self.assertEqual(escalated.status_code, 200)
        self.assertEqual(escalated.json()["case"]["status"], "escalated")

        self.assertEqual(
            self.client.post(
                "/auth/logout",
                headers=dict(setup_origin, **{"X-CSRF-Token": junior_login.json()["csrf_token"]}),
            ).status_code,
            200,
        )
        expert_login = self.client.post(
            "/auth/local-login",
            json={"username": expert["username"], "password": expert["password"]},
            headers=setup_origin,
        )
        self.assertEqual(expert_login.status_code, 200)
        self.assertEqual(expert_login.json()["user"]["role"], "tier2")
        self.assertEqual(self.client.get("/api/analytics").status_code, 200)
        self.assertEqual(self.client.get("/api/logs").status_code, 200)
        self.assertEqual(self.client.get("/api/rules").status_code, 200)
        expert_headers = dict(setup_origin, **{"X-CSRF-Token": expert_login.json()["csrf_token"]})
        resolved = self.client.post(
            case_url,
            json={"status": "resolved", "note": "Reviewed the evidence and resolved."},
            headers=expert_headers,
        )
        self.assertEqual(resolved.status_code, 200)
        case = self.client.get("/api/cases").json()["items"][0]
        self.assertEqual(case["status"], "resolved")
        self.assertEqual(case["updated_role"], "tier2")

    def test_enforcer_allowlist_and_approve_revoke(self):
        enforcer = SafeIPSEnforcer(self.dash_cfg, self.orch.store, self.sur_engine)

        # Allowlisted IPs must be rejected
        with self.assertRaises(ValueError):
            enforcer.approve_and_enforce({"decision_id": "d1", "src_ip": "127.0.0.1", "final_verdict": "ML_EVASION_ATTACK"})
        with self.assertRaises(ValueError):
            enforcer.approve_and_enforce({"decision_id": "d2", "src_ip": "8.8.8.8", "final_verdict": "ML_EVASION_ATTACK"})

        # Valid attacker IP succeeds and revokes cleanly
        rule = enforcer.approve_and_enforce(
            {
                "decision_id": "d3",
                "src_ip": "185.220.101.44",
                "dst_port": 80,
                "proto": "TCP",
                "final_verdict": "DUAL_CONFIRMED_ATTACK",
                "canonical_attack_class": "web-attack",
            },
            approved_by_role="tier2",
            ttl_minutes=15,
        )
        self.assertEqual(rule["status"], "ACTIVE")
        self.assertGreaterEqual(rule["sid"], 9001000)
        self.assertIn(f"sid:{rule['sid']};", self.rules_path.read_text(encoding="utf-8"))

        revoked = enforcer.revoke_rule(rule["id"])
        self.assertEqual(revoked["status"], "REVOKED")
        self.assertNotIn(f"sid:{rule['sid']};", self.rules_path.read_text(encoding="utf-8"))

    def test_rest_api_6_layer_simulate_roles_approve_and_feedback(self):
        # 1. Index HTML
        r_home = self.client.get("/")
        self.assertEqual(r_home.status_code, 200)
        self.assertIn("Defense Guard", r_home.text)
        self.assertIn('id="screen-telemetry"', r_home.text)
        three_module = (
            Path(__file__).parent.parent / "soc_dashboard" / "static" / "vendor" / "three.module.js"
        )
        self.assertTrue(three_module.is_file())

        # 2. 6-Layer Health
        r_health = self.client.get("/api/health")
        self.assertEqual(r_health.status_code, 200)
        health = r_health.json()
        layers = health["layers"]
        with patch.object(
            self.orch.store,
            "summary_kpis",
            side_effect=AssertionError("Fast health checks must not run a duplicate KPI aggregation."),
        ):
            fast_health = self.client.get("/api/health?include_kpis=false")
        self.assertEqual(fast_health.status_code, 200)
        self.assertIsNone(fast_health.json()["layers"]["layer6_siem_dashboard"]["kpis"])
        with (
            patch.object(self.orch.store, "count_authenticated_sessions", side_effect=AssertionError("Fast health must skip session counts.")),
            patch.object(self.orch.store, "database_integrity", side_effect=AssertionError("Fast health must skip database probes.")),
            patch.object(self.orch, "_backup_check", side_effect=AssertionError("Fast health must skip backup checks.")),
            patch.object(self.orch, "_restore_test_check", side_effect=AssertionError("Fast health must skip restore checks.")),
            patch.object(self.orch, "_model_validation_check", side_effect=AssertionError("Fast health must skip model checks.")),
            patch.object(self.orch.store, "save_system_log", return_value=1),
        ):
            fast_status = self.client.get(
                "/api/health?include_kpis=false&include_readiness=false",
            )
        self.assertEqual(fast_status.status_code, 200)
        self.assertIsNone(fast_status.json()["production_readiness"])
        self.assertIsNone(fast_status.json()["security"]["active_authenticated_sessions"])
        self.assertEqual(health["production_readiness"]["status"], "NOT_PRODUCTION_READY")
        self.assertEqual(health["security"]["authentication"], "not_configured")
        self.assertTrue(health["security"]["local_mutations_enabled"])
        for key in (
            "layer1_suricata",
            "layer2_ingestion",
            "layer3_ml_inference",
            "layer4_decision_fusion",
            "layer5_async_xai",
            "layer6_siem_dashboard",
        ):
            self.assertIn(key, layers)

        # 3. Verify simulation endpoint removed & ingest live eve.json lines across all 6 layers
        self.assertEqual(self.client.post("/api/simulate").status_code, 404)
        live_lines = [
            json.dumps({
                "event_type": "alert",
                "flow_id": 7701,
                "timestamp": "2026-12-08T08:10:00Z",
                "src_ip": "185.220.101.44",
                "dest_ip": "10.0.0.15",
                "src_port": 44123,
                "dest_port": 80,
                "proto": "TCP",
                "alert": {"signature_id": 2024901, "signature": "ET WEB_SERVER SQLi", "category": "Web Application Attack", "severity": 1, "action": "allowed"},
            }),
            json.dumps({
                "event_type": "flow",
                "flow_id": 7701,
                "timestamp": "2026-12-08T08:10:01Z",
                "src_ip": "185.220.101.44",
                "dest_ip": "10.0.0.15",
                "src_port": 44123,
                "dest_port": 80,
                "proto": "TCP",
                "flow": {"age": 0.08, "pkts_toserver": 5, "pkts_toclient": 2, "bytes_toserver": 850, "bytes_toclient": 320},
                "tcp": {"syn": True, "ack": True, "psh": True},
            }),
            json.dumps({
                "event_type": "flow",
                "flow_id": 7702,
                "timestamp": "2026-12-08T08:10:02Z",
                "src_ip": "192.168.1.17",
                "dest_ip": "1.1.1.1",
                "src_port": 55432,
                "dest_port": 443,
                "proto": "TCP",
                "flow": {"age": 1.25, "pkts_toserver": 12, "pkts_toclient": 18, "bytes_toserver": 1500, "bytes_toclient": 18000},
                "tcp": {"syn": True, "ack": True, "psh": True, "fin": True},
            }),
        ]
        r_ing = self.client.post("/api/ingest/eve", json={"lines": live_lines})
        self.assertEqual(r_ing.status_code, 200)
        ing_data = r_ing.json()
        self.assertEqual(ing_data["decisions_count"], 2)
        self.assertGreaterEqual(ing_data["xai_count"], 1)

        network_page = self.client.get(
            "/api/logs",
            params={"limit": 2, "category": "network"},
        ).json()
        self.assertEqual(network_page["total"], 3)
        self.assertEqual(network_page["count"], 2)
        self.assertEqual(network_page["retention_days"], 30)
        self.assertTrue(all(item["category"] == "network" for item in network_page["items"]))
        next_network_page = self.client.get(
            "/api/logs",
            params={"limit": 2, "offset": 2, "category": "network"},
        ).json()
        self.assertEqual(next_network_page["count"], 1)
        log_detail = self.client.get(
            "/api/logs/detail",
            params={"log_id": network_page["items"][0]["log_id"]},
        )
        self.assertEqual(log_detail.status_code, 200)
        self.assertIn("event_type", log_detail.json()["details"])
        self.assertGreater(
            self.client.get("/api/logs", params={"category": "system"}).json()["total"],
            0,
        )
        self.assertEqual(self.client.get("/api/logs", params={"category": "invalid"}).status_code, 400)

        # 4. List Alerts & Inspect Role-Aware Views (Tier-1, Tier-2, Tier-3)
        r_alerts = self.client.get("/api/alerts")
        self.assertEqual(r_alerts.status_code, 200)
        items = r_alerts.json()["items"]
        self.assertEqual(len(items), 2)

        first_alert_page = self.client.get("/api/alerts", params={"limit": 1, "offset": 0}).json()
        second_alert_page = self.client.get("/api/alerts", params={"limit": 1, "offset": 1}).json()
        self.assertEqual(first_alert_page["total"], 2)
        self.assertEqual(first_alert_page["count"], 1)
        self.assertEqual(second_alert_page["count"], 1)
        self.assertNotEqual(
            first_alert_page["items"][0]["decision_id"],
            second_alert_page["items"][0]["decision_id"],
        )

        r_threats = self.client.get("/api/alerts?threats_only=true")
        threat_items = r_threats.json()["items"]
        self.assertTrue(threat_items)
        self.assertTrue(all(x["final_verdict"] != "BENIGN" for x in threat_items))

        kpis = self.client.get("/api/kpis").json()
        self.assertEqual(kpis["decisions_last_24h"], 2)
        self.assertEqual(kpis["threat_decisions_last_24h"], 1)

        non_benign = next(x for x in items if x["final_verdict"] != "BENIGN")
        did = non_benign["decision_id"]

        r_t1 = self.client.get(f"/api/alerts/{did}?role=tier1").json()
        r_t2 = self.client.get(f"/api/alerts/{did}?role=tier2").json()
        r_t3 = self.client.get(f"/api/alerts/{did}?role=tier3").json()
        self.assertIn("headline", r_t1["role_view"])
        self.assertIn("enforcement_templates", r_t2["role_view"])
        self.assertIn("latency_breakdown_ms", r_t3["role_view"])

        # 5. Approve & Enforce IPS Rule + Revoke
        r_app = self.client.post(f"/api/alerts/{did}/approve", json={"role": "tier2", "ttl_minutes": 30})
        self.assertEqual(r_app.status_code, 200)
        rule_id = r_app.json()["rule"]["id"]

        r_rules = self.client.get("/api/rules?active_only=true").json()
        self.assertEqual(r_rules["count"], 1)

        r_rev = self.client.post(f"/api/rules/{rule_id}/revoke")
        self.assertEqual(r_rev.status_code, 200)
        self.assertEqual(r_rev.json()["rule"]["status"], "REVOKED")

        # 6. Analyst Feedback + Export + Analytics
        r_fb = self.client.post(
            f"/api/alerts/{did}/feedback",
            json={"label": "CONFIRMED_ATTACK", "role": "tier1", "notes": "Verified SQLi payload"},
        )
        self.assertEqual(r_fb.status_code, 200)
        self.assertEqual(r_fb.json()["feedback"]["label"], "CONFIRMED_ATTACK")

        r_fb_list = self.client.get("/api/feedback")
        self.assertEqual(r_fb_list.status_code, 200)
        self.assertEqual(r_fb_list.json()["count"], 1)

        r_fb_exp = self.client.get("/api/feedback/export")
        self.assertEqual(r_fb_exp.status_code, 200)
        self.assertEqual(r_fb_exp.json()["count"], 1)

        r_ana = self.client.get("/api/analytics")
        self.assertEqual(r_ana.status_code, 200)
        ana = r_ana.json()
        self.assertIn("severity_breakdown", ana)
        self.assertIn("top_source_ips", ana)
        self.assertIn("top_target_ports", ana)
        self.assertIn("mitre_breakdown", ana)
        self.assertIn("protocol_breakdown", ana)
        self.assertIn("network_edges", ana)
        self.assertIn("threat_origins", ana)
        self.assertIn("risk_histogram", ana)
        self.assertIn("posture_score", ana)
        self.assertIn("recent_incidents", ana)
        self.assertGreater(len(ana["timeline"]), 0)
        self.assertEqual(
            sum(bucket["alerts"] + bucket["benign"] for bucket in ana["timeline"]),
            2,
        )
        self.assertGreater(len(ana["protocol_breakdown"]), 0)
        self.assertGreater(len(ana["network_edges"]), 0)
        self.assertTrue(0 <= ana["posture_score"] <= 100)

        r_proto = self.client.get("/api/alerts?proto=TCP")
        self.assertEqual(r_proto.status_code, 200)
        self.assertEqual(r_proto.json()["count"], 2)

        r_csv = self.client.get("/api/alerts/export.csv?threats_only=true")
        self.assertEqual(r_csv.status_code, 200)
        self.assertIn("text/csv", r_csv.headers["content-type"])
        self.assertIn("decision_id,timestamp,severity", r_csv.text)
        self.assertIn("185.220.101.44", r_csv.text)

        # 7. Splunk-style SPL Search & Time Window
        r_spl = self.client.get("/api/spl/search", params={"q": "index=nidps verdict!=BENIGN proto=TCP", "window": 3600})
        self.assertEqual(r_spl.status_code, 200)
        spl_data = r_spl.json()
        self.assertEqual(spl_data["mode"], "events")
        self.assertEqual(spl_data["total_matched"], 1)
        self.assertTrue(len(spl_data["fields"]) >= 5)

        r_spl_stats = self.client.get(
            "/api/spl/search",
            params={"q": "index=nidps verdict!=BENIGN | stats count max(risk_score) by src_ip"},
        )
        self.assertEqual(r_spl_stats.status_code, 200)
        stats_data = r_spl_stats.json()
        self.assertEqual(stats_data["mode"], "stats")
        self.assertEqual(stats_data["stats_rows"][0]["src_ip"], "185.220.101.44")
        self.assertEqual(stats_data["stats_rows"][0]["count"], 1)

        r_spl_top = self.client.get("/api/spl/search", params={"q": "index=nidps verdict!=BENIGN | top dst_port"})
        self.assertEqual(r_spl_top.status_code, 200)
        self.assertEqual(r_spl_top.json()["mode"], "stats")

        r_spl_safe = self.client.get("/api/spl/search", params={"q": "unknown_col=1; DROP TABLE decisions;"})
        self.assertEqual(r_spl_safe.status_code, 200)
        self.assertEqual(r_spl_safe.json()["total_matched"], 0)

        self.assertEqual(self.client.get("/api/kpis?window=3600").status_code, 200)
        self.assertEqual(self.client.get("/api/analytics?window=3600").status_code, 200)

    def test_live_eve_tailer_reads_new_lines(self):
        eve_file = Path(self.tmpdir.name) / "live_eve.json"
        eve_file.write_text("", encoding="utf-8")
        self.orch.suricata.config.eve_path = eve_file
        self.orch.seek_eve_to_end()

        self.assertEqual(self.orch.read_new_eve_lines(), [])
        with eve_file.open("a", encoding="utf-8") as fh:
            fh.write('{"event_type":"flow","flow_id":1}\n')
        new_lines = self.orch.read_new_eve_lines()
        self.assertEqual(len(new_lines), 1)
        self.assertEqual(self.orch.read_new_eve_lines(), [])

    def test_live_tailer_drains_resumed_stage_queues_without_new_eve_lines(self):
        with (
            patch.object(self.orch, "read_new_eve_lines", return_value=[]),
            patch.object(
                self.orch,
                "_process_eve_lines_locked",
                return_value={"decisions": [], "xai_bundles": []},
            ) as process_lines,
        ):
            result = self.orch.process_new_eve_lines()

        self.assertEqual(result, {"decisions": [], "xai_bundles": []})
        process_lines.assert_called_once_with([])

    def test_pipeline_layer_controls_pause_and_resume_only_requested_layer(self):
        processing_layers = (
            "layer2_ingestion",
            "layer3_ml_inference",
            "layer4_decision_fusion",
            "layer5_async_xai",
        )
        with (
            patch.object(self.orch.suricata, "is_running", return_value=True),
            patch.object(self.orch, "stop_live_suricata") as stop_sensor,
            patch.object(self.orch, "start_live_suricata") as start_sensor,
        ):
            for layer_id in processing_layers:
                stopped = self.orch.control_pipeline_layer(layer_id, False)
                self.assertFalse(stopped["enabled"])
                self.assertEqual(stopped["affected_layers"], [layer_id])
                for other_layer in processing_layers:
                    self.assertEqual(
                        self.orch.is_layer_enabled(other_layer),
                        other_layer != layer_id,
                    )

                started = self.orch.control_pipeline_layer(layer_id, True, "Wi-Fi")
                self.assertTrue(started["enabled"])
                self.assertEqual(started["affected_layers"], [layer_id])
                self.assertTrue(all(self.orch.is_layer_enabled(name) for name in processing_layers))

            stop_sensor.assert_not_called()
            start_sensor.assert_not_called()

    def test_pipeline_control_api_rejects_dashboard_self_stop(self):
        response = self.client.post(
            "/api/pipeline/layers/layer6_siem_dashboard/stop",
        )
        self.assertEqual(response.status_code, 404)

    def test_pipeline_control_api_starts_requested_layer_for_manager(self):
        expected = {
            "layer_id": "layer3_ml_inference",
            "enabled": True,
            "affected_layers": ["layer3_ml_inference"],
            "message": "Started.",
        }
        with patch.object(
            self.orch,
            "control_pipeline_layer",
            return_value=expected,
        ) as control_layer:
            response = self.client.post(
                "/api/pipeline/layers/layer3_ml_inference/start",
                json={"interface": "Wi-Fi"},
            )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), expected)
        control_layer.assert_called_once_with(
            "layer3_ml_inference",
            True,
            "Wi-Fi",
        )

    def test_dashboard_readiness_tracks_lifespan(self):
        self.assertFalse(self.app.state.dashboard_ready)
        with self.client:
            self.assertTrue(self.app.state.dashboard_ready)
            self.assertTrue(self.app.state.dashboard_startup_complete)
        self.assertFalse(self.app.state.dashboard_ready)

    def test_websocket_live_stream(self):
        with self.client.websocket_connect("/ws/alerts") as ws:
            hello = ws.receive_json()
            self.assertEqual(hello["event"], "connected")
            line = json.dumps({
                "event_type": "flow",
                "flow_id": 7709,
                "timestamp": "2026-12-08T08:11:00Z",
                "src_ip": "192.168.1.17",
                "dest_ip": "1.1.1.1",
                "src_port": 55433,
                "dest_port": 443,
                "proto": "TCP",
                "flow": {"age": 1.0, "pkts_toserver": 10, "pkts_toclient": 12, "bytes_toserver": 1200, "bytes_toclient": 12000},
                "tcp": {"syn": True, "ack": True, "fin": True},
            })
            self.client.post("/api/ingest/eve", json={"lines": [line]})
            update = ws.receive_json()
            self.assertEqual(update["event"], "batch_processed")
            self.assertEqual(update["data"]["decisions_count"], 1)

    def test_log_retention_prunes_decisions_and_raw_system_events(self):
        with _scratch_pg_database() as dbname:
            store = SIEMStore(dbname=dbname, log_retention_days=1)
            try:
                store.save_decision({
                    "decision_id": "expired-decision",
                    "flow_id": 1,
                    "severity": "INFO",
                    "final_verdict": "BENIGN",
                    "canonical_attack_class": "benign",
                })
                store.save_xai_bundle({"decision_id": "expired-decision", "flow_id": 1, "roles": {}})
                store.save_network_event_logs([json.dumps({"event_type": "flow", "flow_id": 1})])
                store.save_system_log("INFO", "test", "started", "test service event")
                expired_at = time.time() - (2 * 24 * 60 * 60)
                with store._lock:
                    store._conn.execute("UPDATE decisions SET created_at = %s", (expired_at,))
                    store._conn.execute("UPDATE xai_bundles SET created_at = %s", (expired_at,))
                    store._conn.execute("UPDATE event_logs SET created_at = %s", (expired_at,))
                    store._conn.commit()
                store.prune_expired_logs(force=True)
                _, total = store.list_logs()
                self.assertEqual(total, 0)
                self.assertIsNone(store.get_decision_detail("expired-decision"))
            finally:
                store.close()


class TestGeminiXai(unittest.TestCase):
    def test_minimized_payload_and_non_stored_google_request(self):
        decision = {
            "final_verdict": "KNOWN_ATTACK",
            "severity": "high",
            "canonical_attack_class": "web-attack",
            "risk_score": 81,
            "src_ip": "198.51.100.27",
            "dst_ip": "10.0.0.8",
            "raw_flow": {"secret": "must not leave the server"},
            "evidence": {
                "ml": {"predicted_class": "web-attack", "attack_probability": 0.91},
                "suricata": {"sid": 42, "signature": "Example alert"},
            },
        }
        payload = build_explanation_input(
            "tier1",
            decision,
            {
                "top_3_shap_drivers": [
                    {"category": "HTTP", "shap_impact": 0.3, "direction": "increases", "plain_english": "Request fields looked unusual."}
                ],
                "triage_summary": ["Check web-server logs."],
            },
        )
        serialized = json.dumps(payload)
        self.assertIn("Request fields looked unusual.", serialized)
        self.assertNotIn(decision["src_ip"], serialized)
        self.assertNotIn(decision["dst_ip"], serialized)
        self.assertNotIn("must not leave the server", serialized)

        calls = {}

        class FakeResponse:
            def raise_for_status(self):
                return None

            def json(self):
                return {"output_text": "Advisory explanation"}

        class FakeAsyncClient:
            def __init__(self, timeout):
                calls["timeout"] = timeout

            async def __aenter__(self):
                return self

            async def __aexit__(self, exc_type, exc, traceback):
                _ = (exc_type, exc, traceback)
                return False

            async def post(self, url, headers, json):
                calls.update({"url": url, "headers": headers, "body": json})
                return FakeResponse()

        with patch("soc_dashboard.gemini_xai.httpx.AsyncClient", FakeAsyncClient):
            output = asyncio.run(explain_with_gemini("test-key", "gemini-flash-latest", payload))

        self.assertEqual(output, "Advisory explanation")
        self.assertEqual(calls["headers"]["x-goog-api-key"], "test-key")
        self.assertIs(calls["body"]["store"], False)
        self.assertEqual(calls["body"]["model"], "gemini-flash-latest")


if __name__ == "__main__":
    unittest.main()
