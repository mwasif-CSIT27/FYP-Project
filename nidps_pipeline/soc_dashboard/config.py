"""Layer 6 Enterprise SIEM Dashboard & Safe IPS Enforcer Configuration."""
from __future__ import annotations

import ipaddress
import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Optional, Tuple
from urllib.parse import urlsplit
from uuid import UUID

_PIPELINE_DIR = str(Path(__file__).resolve().parent.parent)
if _PIPELINE_DIR not in sys.path:
    sys.path.insert(0, _PIPELINE_DIR)


def _looks_like_file_target(value: str) -> bool:
    """True when a value is a filesystem path or file-based DSN, not a PG host/name."""
    v = value.strip()
    return (
        v.lower().startswith("file:")
        or "\\\\" in v
        or re.match(r"^[A-Za-z]:[\\/]", v) is not None
        or v.lower().endswith((".db", ".sqlite", ".sqlite3"))
    )


@dataclass
class DashboardConfig:
    """Configuration for the Layer 6 SIEM FastAPI server, PostgreSQL store, and Safe IPS Enforcer."""

    environment: str = os.environ.get("NIDPS_ENVIRONMENT", "development").strip().lower()
    host: str = os.environ.get("NIDPS_DASHBOARD_HOST", "127.0.0.1")
    port: int = int(os.environ.get("NIDPS_DASHBOARD_PORT", "8000"))
    local_manager_auth_enabled: Optional[bool] = None
    public_base_url: str = os.environ.get("NIDPS_PUBLIC_BASE_URL", "").strip().rstrip("/")
    entra_tenant_id: str = os.environ.get("NIDPS_ENTRA_TENANT_ID", "").strip()
    entra_client_id: str = os.environ.get("NIDPS_ENTRA_CLIENT_ID", "").strip()
    entra_client_secret: str = os.environ.get("NIDPS_ENTRA_CLIENT_SECRET", "")
    ingest_token: str = os.environ.get("NIDPS_INGEST_TOKEN", "")
    google_ai_studio_api_key: str = os.environ.get("GOOGLE_AI_STUDIO_API_KEY", "").strip()
    gemini_model: str = os.environ.get("NIDPS_GEMINI_MODEL", "gemini-flash-latest").strip()
    session_ttl_seconds: int = int(os.environ.get("NIDPS_SESSION_TTL_SECONDS", "28800"))
    allow_unauthenticated_local_actions: bool = (
        os.environ.get("NIDPS_ALLOW_UNAUTHENTICATED_LOCAL_ACTIONS", "").strip().lower()
        in {"1", "true", "yes"}
    )
    log_retention_days: int = int(os.environ.get("NIDPS_LOG_RETENTION_DAYS", "30"))
    backup_retention_days: int = int(os.environ.get("NIDPS_BACKUP_RETENTION_DAYS", "30"))
    # PostgreSQL target. Explicit kwargs win; otherwise the NIDPS_DB_*
    # environment is consulted, falling back to the local development server.
    db_host: Optional[str] = None
    db_port: Optional[str] = None
    db_name: Optional[str] = None
    db_user: Optional[str] = None
    db_password: Optional[str] = None
    backup_dir: Optional[Path] = (
        Path(os.environ["NIDPS_BACKUP_DIR"]) if os.environ.get("NIDPS_BACKUP_DIR") else None
    )
    model_validation_report: Optional[Path] = (
        Path(os.environ["NIDPS_MODEL_VALIDATION_REPORT"])
        if os.environ.get("NIDPS_MODEL_VALIDATION_REPORT")
        else None
    )
    last_restore_test_at: str = os.environ.get("NIDPS_LAST_RESTORE_TEST_AT", "").strip()
    single_node_risk_accepted: bool = (
        os.environ.get("NIDPS_SINGLE_NODE_RISK_ACCEPTED", "").strip().lower()
        in {"1", "true", "yes"}
    )
    default_rule_ttl_minutes: int = int(os.environ.get("NIDPS_DEFAULT_TTL_MINUTES", "30"))
    allowlist_ips: Tuple[str, ...] = tuple(os.environ.get("NIDPS_ALLOWLIST_IPS", "127.0.0.1,::1,8.8.8.8,1.1.1.1,192.168.1.1,10.0.0.1").split(","))
    validate_suricata_on_approve: bool = os.environ.get("NIDPS_VALIDATE_SURICATA", "False").lower() in {"1", "true", "yes"}
    last_tls_proxy_verified_at: float = 0.0
    last_oidc_login_at: float = 0.0

    def __post_init__(self) -> None:
        self.environment = self.environment.strip().lower()
        if self.environment not in {"development", "production"}:
            raise ValueError("environment must be 'development' or 'production'.")
        if self.local_manager_auth_enabled is None:
            self.local_manager_auth_enabled = self.environment != "production"
        if self.environment == "production" and self.local_manager_auth_enabled:
            raise ValueError("Local SOC Manager credentials are disabled in production; use Entra OIDC.")
        pg_explicit = any(
            value is not None
            for value in (self.db_host, self.db_port, self.db_name, self.db_user, self.db_password)
        )
        if self.db_host is None:
            self.db_host = os.environ.get("NIDPS_DB_HOST", "127.0.0.1")
        if self.db_port is None:
            self.db_port = os.environ.get("NIDPS_DB_PORT", "5432")
        if self.db_name is None:
            self.db_name = os.environ.get("NIDPS_DB_NAME", "ML based NIDPS")
        if self.db_user is None:
            self.db_user = os.environ.get("NIDPS_DB_USER", "postgres")
        if self.db_password is None:
            self.db_password = os.environ.get("NIDPS_DB_PASSWORD") or None
        self.db_host = str(self.db_host).strip()
        self.db_port = (self.db_port or "").strip()
        self.db_name = str(self.db_name).strip()
        self.db_user = str(self.db_user).strip()
        for name, value in (
            ("NIDPS_DB_HOST", self.db_host),
            ("NIDPS_DB_NAME", self.db_name),
            ("NIDPS_DB_USER", self.db_user),
        ):
            if _looks_like_file_target(value):
                raise ValueError(
                    "The database target must be a PostgreSQL host/database name, "
                    "not a file path or file-based DSN."
                )
        if not self.db_host or not self.db_name or not self.db_user:
            raise ValueError(
                "PostgreSQL target requires NIDPS_DB_HOST, NIDPS_DB_NAME, and NIDPS_DB_USER."
            )
        try:
            db_port = int(self.db_port)
        except ValueError:
            raise ValueError("NIDPS_DB_PORT must be an integer port.")
        if not 1 <= db_port <= 65535:
            raise ValueError("NIDPS_DB_PORT must be between 1 and 65535.")
        self.db_port = str(db_port)
        if self.backup_dir is not None:
            self.backup_dir = Path(self.backup_dir)
        if self.model_validation_report is not None:
            self.model_validation_report = Path(self.model_validation_report)
        if not (1 <= self.port <= 65535):
            raise ValueError("port must be between 1 and 65535.")
        if self.default_rule_ttl_minutes <= 0:
            raise ValueError("default_rule_ttl_minutes must be positive.")
        if not 1 <= self.log_retention_days <= 3650:
            raise ValueError("log_retention_days must be between 1 and 3650.")
        if not 1 <= self.backup_retention_days <= 3650:
            raise ValueError("backup_retention_days must be between 1 and 3650.")
        if not 900 <= self.session_ttl_seconds <= 86400:
            raise ValueError("session_ttl_seconds must be between 900 and 86400.")
        try:
            is_loopback = ipaddress.ip_address(self.host).is_loopback
        except ValueError:
            is_loopback = self.host.strip().lower() == "localhost"
        containerized_bind = (
            self.environment == "development"
            and self.host == "0.0.0.0"
            and os.environ.get("NIDPS_CONTAINERIZED", "").strip().lower() in {"1", "true", "yes"}
        )
        if not is_loopback and not containerized_bind:
            raise ValueError(
                "Remote dashboard binding is disabled; the process must stay loopback-bound "
                "behind the authenticated HTTPS reverse proxy. Use 127.0.0.1 or ::1, or "
                "explicitly enable NIDPS_CONTAINERIZED for an isolated container bind."
            )
        if self.environment == "production":
            missing = [
                name
                for name, value in (
                    ("NIDPS_PUBLIC_BASE_URL", self.public_base_url),
                    ("NIDPS_ENTRA_TENANT_ID", self.entra_tenant_id),
                    ("NIDPS_ENTRA_CLIENT_ID", self.entra_client_id),
                    ("NIDPS_ENTRA_CLIENT_SECRET", self.entra_client_secret),
                    ("NIDPS_INGEST_TOKEN", self.ingest_token),
                )
                if not value
            ]
            if missing:
                raise ValueError(
                    "Production mode requires configured Entra OIDC settings: "
                    + ", ".join(missing)
                )
            try:
                self.entra_tenant_id = str(UUID(self.entra_tenant_id))
            except ValueError as exc:
                raise ValueError("NIDPS_ENTRA_TENANT_ID must be a tenant GUID.") from exc
            public_url = urlsplit(self.public_base_url)
            if (
                public_url.scheme != "https"
                or not public_url.hostname
                or public_url.username
                or public_url.password
                or public_url.path not in {"", "/"}
                or public_url.query
                or public_url.fragment
            ):
                raise ValueError("NIDPS_PUBLIC_BASE_URL must be an HTTPS origin without a path or credentials.")
            if self.allow_unauthenticated_local_actions:
                raise ValueError(
                    "NIDPS_ALLOW_UNAUTHENTICATED_LOCAL_ACTIONS is forbidden in production."
                )
            if len(self.ingest_token) < 32:
                raise ValueError("NIDPS_INGEST_TOKEN must contain at least 32 characters.")
            pg_env = any(
                os.environ.get(name)
                for name in (
                    "NIDPS_DB_HOST",
                    "NIDPS_DB_PORT",
                    "NIDPS_DB_NAME",
                    "NIDPS_DB_USER",
                    "NIDPS_DB_PASSWORD",
                )
            )
            if not pg_explicit and not pg_env:
                raise ValueError(
                    "Production mode requires an explicitly configured PostgreSQL target "
                    "(NIDPS_DB_HOST / NIDPS_DB_NAME / NIDPS_DB_USER) instead of the "
                    "in-repo development defaults."
                )
            for name, configured_path in (
                ("NIDPS_BACKUP_DIR", self.backup_dir),
                ("NIDPS_MODEL_VALIDATION_REPORT", self.model_validation_report),
            ):
                if configured_path is None:
                    continue
                repository_root = Path(__file__).resolve().parents[2]
                try:
                    configured_path.resolve().relative_to(repository_root)
                except ValueError:
                    continue
                raise ValueError(f"Production {name} must be outside the source repository.")

    @property
    def db_target(self) -> str:
        """Human-readable PostgreSQL target descriptor for health reporting."""
        return f"{self.db_user}@{self.db_host}:{self.db_port}/{self.db_name}"

    # Backwards-compatible accessor for legacy call sites; the store is now a
    # PostgreSQL service, so this resolves to the target descriptor, not a file.
    @property
    def db_path(self) -> str:
        return self.db_target

    @property
    def production_mode(self) -> bool:
        return self.environment == "production"

    @property
    def oidc_configured(self) -> bool:
        return bool(
            self.entra_tenant_id
            and self.entra_client_id
            and self.entra_client_secret
            and self.public_base_url
        )

    @property
    def public_hostname(self) -> Optional[str]:
        return urlsplit(self.public_base_url).hostname if self.public_base_url else None
