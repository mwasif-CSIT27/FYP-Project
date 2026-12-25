"""
Layer 6: FastAPI Enterprise SIEM Backend, Live `eve.json` Tailer & WebSocket Stream.
"""
from __future__ import annotations

import argparse
import asyncio
from contextlib import asynccontextmanager
import csv
import io
import json
import secrets
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Set
from urllib.parse import urlencode
from uuid import UUID

from authlib.integrations.base_client.errors import OAuthError
from authlib.integrations.starlette_client import OAuth
from fastapi import FastAPI, HTTPException, Query, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.responses import Response

_PIPELINE_DIR = str(Path(__file__).resolve().parent.parent)
if _PIPELINE_DIR not in sys.path:
    sys.path.insert(0, _PIPELINE_DIR)

from ingestion import IngestionConfig
from .config import DashboardConfig
from .auth import (
    DashboardSessionMiddleware,
    create_password_hash,
    verify_password_hash,
)
from .gemini_xai import GeminiExplanationError, build_explanation_input, explain_with_gemini
from .orchestrator import PipelineLayerPausedError, PipelineOrchestrator

STATIC_DIR = Path(__file__).resolve().parent / "static"


class ApproveRuleRequest(BaseModel):
    role: str = Field(default="tier2")
    ttl_minutes: int = Field(default=30, ge=1, le=1440)


class FeedbackRequest(BaseModel):
    label: str = Field(pattern="^(CONFIRMED_ATTACK|FALSE_POSITIVE)$")
    role: str = Field(default="tier1")
    notes: str = Field(default="")


class IngestEveRequest(BaseModel):
    lines: List[str]


class LiveCaptureRequest(BaseModel):
    interface: str = Field(default="auto")


class LocalManagerSetupRequest(BaseModel):
    username: str = Field(min_length=3, max_length=64, pattern=r"^[A-Za-z0-9._@-]+$")
    password: str = Field(min_length=12, max_length=256)
    password_confirmation: str = Field(min_length=12, max_length=256)


class LocalManagerLoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class LocalUserCreateRequest(BaseModel):
    username: str = Field(min_length=3, max_length=64, pattern=r"^[A-Za-z0-9._@-]+$")
    password: str = Field(min_length=12, max_length=256)
    password_confirmation: str = Field(min_length=12, max_length=256)
    role: str = Field(pattern=r"^(tier1|tier2)$")


class IncidentCaseRequest(BaseModel):
    status: str = Field(pattern=r"^(new|escalated|closed|resolved)$")
    note: str = Field(min_length=1, max_length=500)


_ROLE_RANK = {"tier1": 1, "tier2": 2, "tier3": 3}
_TIER1_DECISION_FIELDS = (
    "decision_id", "flow_id", "timestamp", "src_ip", "dst_ip", "src_port", "dst_port",
    "proto", "final_verdict", "severity", "risk_score", "canonical_attack_class",
    "recommended_action", "occurrence_count",
)
_DUMMY_PASSWORD_HASH = create_password_hash("unused-local-account-password")
_ENTRA_APP_ROLES = {
    "DefenseGuard.Tier1": "tier1",
    "DefenseGuard.Tier2": "tier2",
    "DefenseGuard.Tier3": "tier3",
}


def _require_minimum_role(
    request: Request,
    config: DashboardConfig,
    minimum_role: str,
) -> str:
    if not config.production_mode and not config.local_manager_auth_enabled:
        return "tier3"
    user = request.session.get("user")
    role = user.get("role") if isinstance(user, dict) else None
    if role not in _ROLE_RANK or _ROLE_RANK[role] < _ROLE_RANK[minimum_role]:
        request.app.state.orchestrator.store.save_system_log(
            "WARNING",
            "authorization",
            "role_action_rejected",
            "Dashboard action rejected because the assigned role was insufficient.",
            {"minimum_role": minimum_role, "assigned_role": role, "path": request.url.path},
        )
        raise HTTPException(status_code=403, detail="Your assigned role cannot perform this action.")
    return role


def _session_role(request: Request, config: DashboardConfig, fallback: str) -> str:
    if not config.production_mode and not config.local_manager_auth_enabled:
        return fallback
    user = request.session.get("user")
    role = user.get("role") if isinstance(user, dict) else None
    if role not in _ROLE_RANK:
        raise HTTPException(status_code=401, detail="A valid SOC analyst session is required.")
    return role


def _tier1_decision_view(decision: Dict[str, Any]) -> Dict[str, Any]:
    result = {key: decision[key] for key in _TIER1_DECISION_FIELDS if key in decision}
    evidence = decision.get("evidence")
    evidence = evidence if isinstance(evidence, dict) else {}
    ml = evidence.get("ml")
    ml = ml if isinstance(ml, dict) else {}
    suricata = evidence.get("suricata")
    suricata = suricata if isinstance(suricata, dict) else {}
    result["evidence"] = {
        "ml": {
            key: ml[key]
            for key in ("predicted_class", "verdict", "classification_source", "attack_probability", "anomaly_score")
            if key in ml
        },
        "suricata": {
            key: suricata[key]
            for key in ("action", "sid", "signature")
            if key in suricata
        },
    }
    return result


class _WSManager:
    def __init__(self) -> None:
        self._connections: Set[WebSocket] = set()

    async def connect(self, ws: WebSocket) -> None:
        await ws.accept()
        self._connections.add(ws)

    def disconnect(self, ws: WebSocket) -> None:
        self._connections.discard(ws)

    async def broadcast(self, event_type: str, data: Any) -> None:
        if not self._connections:
            return
        payload = json.dumps({"event": event_type, "data": data}, default=str)
        dead: List[WebSocket] = []
        for ws in list(self._connections):
            try:
                await ws.send_text(payload)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self._connections.discard(ws)


def create_app(
    orchestrator: Optional[PipelineOrchestrator] = None,
    enable_live_tail: bool = True,
) -> FastAPI:
    """Create and configure the Layer 6 Enterprise SIEM FastAPI application."""
    orch = orchestrator or PipelineOrchestrator()
    cfg = orch.dashboard_config
    ws_manager = _WSManager()
    oauth = OAuth()
    if cfg.oidc_configured:
        oauth.register(
            name="entra",
            client_id=cfg.entra_client_id,
            client_secret=cfg.entra_client_secret,
            server_metadata_url=(
                f"https://login.microsoftonline.com/{cfg.entra_tenant_id}"
                "/v2.0/.well-known/openid-configuration"
            ),
            client_kwargs={
                "scope": "openid profile email",
                "code_challenge_method": "S256",
            },
        )

    @asynccontextmanager
    async def lifespan(app_instance: FastAPI):
        stop_flag = asyncio.Event()
        tail_task: Optional[asyncio.Task[None]] = None
        last_tailer_error: Optional[str] = None

        orch.store.save_system_log(
            "INFO",
            "dashboard",
            "service_started",
            "Defense Guard dashboard service started.",
            {"log_retention_days": orch.dashboard_config.log_retention_days},
        )
        app_instance.state.dashboard_ready = True
        app_instance.state.dashboard_startup_complete = True
        app_instance.state.last_runtime_error = None

        async def _live_eve_tailer() -> None:
            nonlocal last_tailer_error
            while not stop_flag.is_set():
                try:
                    res = orch.process_new_eve_lines()
                    if res:
                        if res["decisions"]:
                            await ws_manager.broadcast("batch_processed", {
                                "decisions_count": len(res["decisions"]),
                                "xai_count": len(res["xai_bundles"]),
                            })
                    last_tailer_error = None
                    app_instance.state.last_runtime_error = None
                except Exception as exc:
                    error_message = f"{type(exc).__name__}: {exc}"
                    if error_message != last_tailer_error:
                        orch.store.save_system_log(
                            "ERROR",
                            "eve_tailer",
                            "processing_failed",
                            error_message,
                        )
                        last_tailer_error = error_message
                    app_instance.state.last_runtime_error = error_message
                try:
                    await asyncio.wait_for(
                        stop_flag.wait(),
                        timeout=max(0.001, orch.ingestion_config.poll_interval_s),
                    )
                except asyncio.TimeoutError:
                    continue

        if enable_live_tail:
            tail_task = asyncio.create_task(_live_eve_tailer())

        try:
            yield
        finally:
            stop_flag.set()
            app_instance.state.dashboard_ready = False
            if tail_task is not None:
                await tail_task
            orch.store.save_system_log(
                "INFO",
                "dashboard",
                "service_stopped",
                "Defense Guard dashboard service stopped.",
            )

    app = FastAPI(
        title="Defense Guard | Hybrid Suricata + ML-NIDPS",
        version="2.0.0",
        description="Defense Guard SOC dashboard for Suricata, ML decision fusion, and role-aware XAI.",
        lifespan=lifespan,
    )
    app.state.dashboard_ready = False
    app.state.dashboard_startup_complete = False
    app.state.last_runtime_error = None
    app.state.local_login_failures = {}
    app.state.local_login_lock = asyncio.Lock()
    allowed_hosts = ["127.0.0.1", "localhost"]
    if cfg.production_mode and cfg.public_hostname:
        allowed_hosts.append(cfg.public_hostname)
    else:
        allowed_hosts.extend(["testserver", "testserver.local"])
    app.add_middleware(
        DashboardSessionMiddleware,
        config=cfg,
        store=orch.store,
    )
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=allowed_hosts)
    app.state.orchestrator = orch
    app.state.ws_manager = ws_manager

    if STATIC_DIR.is_dir():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.get("/healthz", include_in_schema=False)
    async def healthz() -> Dict[str, str]:
        return {"status": "ok"}

    @app.get("/auth/login", include_in_schema=False)
    async def auth_login(request: Request) -> Response:
        if not cfg.production_mode or not cfg.oidc_configured:
            raise HTTPException(status_code=404, detail="Entra OIDC is not configured.")
        if request.session.get("user"):
            return RedirectResponse("/", status_code=303)
        request.session.clear()
        request.session["login_started_at"] = time.time()
        callback_uri = f"{cfg.public_base_url}/auth/callback"
        return await oauth.entra.authorize_redirect(request, callback_uri)

    @app.get("/auth/callback", include_in_schema=False)
    async def auth_callback(request: Request) -> Response:
        if not cfg.production_mode or not cfg.oidc_configured:
            raise HTTPException(status_code=404, detail="Entra OIDC is not configured.")
        login_started_at = request.session.get("login_started_at")
        if (
            not isinstance(login_started_at, (int, float))
            or time.time() - float(login_started_at) > 600
        ):
            request.session.clear()
            raise HTTPException(status_code=400, detail="Sign-in request expired; start again.")
        try:
            token = await oauth.entra.authorize_access_token(request)
        except OAuthError as exc:
            request.session.clear()
            orch.store.save_system_log(
                "WARNING",
                "authorization",
                "oidc_callback_rejected",
                "Entra OIDC callback was rejected.",
                {"error_type": type(exc).__name__},
            )
            raise HTTPException(
                status_code=401,
                detail="Identity provider sign-in failed or expired.",
            ) from exc

        claims = token.get("userinfo")
        if not isinstance(claims, Mapping):
            request.session.clear()
            raise HTTPException(status_code=401, detail="Identity token has no verified user claims.")
        try:
            claim_tenant_id = str(UUID(str(claims.get("tid", ""))))
        except ValueError:
            claim_tenant_id = ""
        if claim_tenant_id != cfg.entra_tenant_id:
            request.session.clear()
            orch.store.save_system_log(
                "WARNING",
                "authorization",
                "oidc_tenant_rejected",
                "Sign-in token was issued by an unconfigured Entra tenant.",
            )
            raise HTTPException(status_code=403, detail="This organization is not allowed.")

        claimed_roles = claims.get("roles", [])
        if isinstance(claimed_roles, str):
            claimed_roles = [claimed_roles]
        if not isinstance(claimed_roles, list):
            claimed_roles = []
        user_roles = [
            _ENTRA_APP_ROLES[role]
            for role in claimed_roles
            if isinstance(role, str) and role in _ENTRA_APP_ROLES
        ]
        if not user_roles:
            request.session.clear()
            orch.store.save_system_log(
                "WARNING",
                "authorization",
                "oidc_role_missing",
                "Entra user has no assigned Defense Guard app role.",
            )
            raise HTTPException(status_code=403, detail="An approved Defense Guard role is required.")

        role = max(user_roles, key=lambda value: _ROLE_RANK[value])
        subject = claims.get("sub")
        if not isinstance(subject, str) or not subject:
            request.session.clear()
            raise HTTPException(status_code=401, detail="Identity token is missing a subject.")
        display_name = (
            claims.get("preferred_username")
            or claims.get("email")
            or claims.get("name")
            or subject
        )
        request.session.clear()
        request.session["user"] = {
            "sub": subject,
            "name": str(display_name)[:200],
            "role": role,
        }
        request.session["csrf_token"] = secrets.token_urlsafe(32)
        request.scope["rotate_auth_session"] = True
        cfg.last_oidc_login_at = time.time()
        orch.store.save_system_log(
            "INFO",
            "authorization",
            "oidc_login_succeeded",
            "Entra sign-in completed with an assigned Defense Guard role.",
            {"role": role},
        )
        return RedirectResponse("/", status_code=303)

    @app.post("/auth/logout", include_in_schema=False)
    async def auth_logout(request: Request) -> Dict[str, str]:
        request.session.clear()
        orch.store.save_system_log(
            "INFO",
            "authorization",
            "session_signed_out",
            "Defense Guard browser session signed out.",
        )
        end_session = ""
        if cfg.production_mode:
            end_session = (
                f"https://login.microsoftonline.com/{cfg.entra_tenant_id}/oauth2/v2.0/logout?"
                + urlencode({
                    "post_logout_redirect_uri": f"{cfg.public_base_url}/auth/signed-out",
                    "client_id": cfg.entra_client_id,
                })
            )
        return {"status": "signed_out", "logout_url": end_session}

    @app.get("/auth/signed-out", include_in_schema=False)
    async def auth_signed_out() -> Response:
        return RedirectResponse("/", status_code=303)

    @app.get("/api/session")
    async def api_session(request: Request) -> Dict[str, Any]:
        user = request.session.get("user")
        manager_account = (
            orch.store.get_local_manager_account()
            if cfg.local_manager_auth_enabled
            else None
        )
        return {
            "authenticated": isinstance(user, dict),
            "auth_required": cfg.production_mode or bool(cfg.local_manager_auth_enabled),
            "setup_required": bool(cfg.local_manager_auth_enabled) and manager_account is None,
            "login_mode": (
                "entra" if cfg.production_mode else
                "local_manager" if cfg.local_manager_auth_enabled else
                "none"
            ),
            "user": user if isinstance(user, dict) else None,
            "csrf_token": request.session.get("csrf_token") if isinstance(user, dict) else None,
        }

    @app.post("/auth/local-setup")
    async def local_manager_setup(
        body: LocalManagerSetupRequest,
        request: Request,
    ) -> Dict[str, Any]:
        if not cfg.local_manager_auth_enabled:
            raise HTTPException(status_code=404, detail="Local Manager setup is disabled.")
        if body.password != body.password_confirmation:
            raise HTTPException(status_code=400, detail="The passwords do not match.")
        if len(body.password.strip()) < 12:
            raise HTTPException(status_code=400, detail="Use a password with at least 12 non-space characters.")
        if orch.store.get_local_manager_account() is not None:
            raise HTTPException(status_code=409, detail="SOC Manager setup has already been completed.")

        username = body.username.strip()
        password_hash = create_password_hash(body.password)
        if not orch.store.create_local_manager_account(username, password_hash):
            raise HTTPException(status_code=409, detail="SOC Manager setup has already been completed.")

        request.session.clear()
        request.session["user"] = {
            "sub": "local-manager",
            "name": username,
            "role": "tier3",
            "provider": "local",
        }
        request.session["csrf_token"] = secrets.token_urlsafe(32)
        request.scope["rotate_auth_session"] = True
        orch.store.save_system_log(
            "INFO",
            "authorization",
            "local_manager_setup_completed",
            "First-run local SOC Manager setup completed.",
        )
        return {
            "authenticated": True,
            "user": request.session["user"],
            "csrf_token": request.session["csrf_token"],
        }

    @app.post("/auth/local-login")
    async def local_manager_login(
        body: LocalManagerLoginRequest,
        request: Request,
    ) -> Dict[str, Any]:
        if not cfg.local_manager_auth_enabled:
            raise HTTPException(status_code=404, detail="Local Manager sign-in is disabled.")
        manager_account = orch.store.get_local_manager_account()
        if manager_account is None:
            raise HTTPException(status_code=409, detail="Complete SOC Manager setup first.")

        client = request.client.host if request.client else "unknown"
        failures = app.state.local_login_failures
        async with app.state.local_login_lock:
            now = time.time()
            recent_failures = [stamp for stamp in failures.get(client, []) if now - stamp < 900]
            if len(recent_failures) >= 5:
                raise HTTPException(status_code=429, detail="Too many sign-in attempts. Try again later.")
            recent_failures.append(now)
            failures[client] = recent_failures

        username = body.username.strip()
        is_manager = secrets.compare_digest(
            username.casefold().encode("utf-8"),
            manager_account["username"].casefold().encode("utf-8"),
        )
        account = manager_account if is_manager else orch.store.get_local_user_account(username)
        password_hash = account["password_hash"] if account is not None else _DUMMY_PASSWORD_HASH
        password_matches = await asyncio.to_thread(
            verify_password_hash, body.password, password_hash
        )
        if account is None or not password_matches:
            orch.store.save_system_log(
                "WARNING",
                "authorization",
                "local_login_rejected",
                "Local SOC Manager sign-in failed.",
            )
            raise HTTPException(status_code=401, detail="Incorrect username or password.")

        async with app.state.local_login_lock:
            failures.pop(client, None)
        request.session.clear()
        request.session["user"] = {
            "sub": "local-manager" if is_manager else f"local-analyst:{account['username']}",
            "name": account["username"],
            "role": "tier3" if is_manager else account["role"],
            "provider": "local",
        }
        request.session["csrf_token"] = secrets.token_urlsafe(32)
        request.scope["rotate_auth_session"] = True
        orch.store.save_system_log(
            "INFO",
            "authorization",
            "local_login_succeeded",
            "Local SOC Manager sign-in completed."
            if is_manager else "Local SOC analyst sign-in completed.",
            None if is_manager else {"role": account["role"]},
        )
        return {
            "authenticated": True,
            "user": request.session["user"],
            "csrf_token": request.session["csrf_token"],
        }

    @app.get("/api/local-users")
    def api_list_local_users(request: Request) -> Dict[str, Any]:
        if not cfg.local_manager_auth_enabled:
            raise HTTPException(status_code=404, detail="Local account management is disabled.")
        _require_minimum_role(request, cfg, "tier3")
        items = orch.store.list_local_user_accounts()
        return {"items": items, "count": len(items)}

    @app.post("/api/local-users")
    async def api_create_local_user(
        body: LocalUserCreateRequest,
        request: Request,
    ) -> Dict[str, Any]:
        if not cfg.local_manager_auth_enabled:
            raise HTTPException(status_code=404, detail="Local account management is disabled.")
        _require_minimum_role(request, cfg, "tier3")
        if body.password != body.password_confirmation:
            raise HTTPException(status_code=400, detail="The passwords do not match.")
        if len(body.password.strip()) < 12:
            raise HTTPException(status_code=400, detail="Use a password with at least 12 non-space characters.")
        username = body.username.strip()
        created = orch.store.create_local_user_account(
            username,
            create_password_hash(body.password),
            body.role,
        )
        if not created:
            raise HTTPException(status_code=409, detail="That username is already in use.")
        orch.store.save_system_log(
            "INFO",
            "authorization",
            "local_analyst_account_created",
            "SOC Manager created a local analyst account.",
            {"username": username, "role": body.role},
        )
        return {"status": "created", "user": {"username": username, "role": body.role}}

    @app.get("/api/cases")
    def api_list_cases(limit: int = Query(default=500, ge=1, le=2000)) -> Dict[str, Any]:
        items = orch.store.list_cases(limit=limit)
        return {"items": items, "count": len(items)}

    @app.post("/api/alerts/{decision_id}/case")
    async def api_update_case(
        request: Request,
        decision_id: str,
        body: IncidentCaseRequest,
    ) -> Dict[str, Any]:
        role = _session_role(request, cfg, "tier3")
        allowed_statuses = {
            "tier1": {"escalated", "closed"},
            "tier2": {"closed", "resolved", "new"},
            "tier3": {"new", "escalated", "closed", "resolved"},
        }
        if body.status not in allowed_statuses[role]:
            raise HTTPException(status_code=403, detail="Your assigned role cannot set that case status.")
        detail = orch.store.get_decision_detail(decision_id, role=role)
        if detail is None:
            raise HTTPException(status_code=404, detail="Decision not found.")
        principal = request.session.get("user")
        updated_by = str(principal.get("name", "Local analyst")) if isinstance(principal, dict) else "Local analyst"
        case = orch.store.save_case(
            decision_id=decision_id,
            flow_id=detail["decision"].get("flow_id"),
            status=body.status,
            note=body.note,
            updated_by=updated_by,
            updated_role=role,
        )
        return {"status": "updated", "case": case}

    @app.get("/", include_in_schema=False)
    async def index() -> FileResponse:
        return FileResponse(str(STATIC_DIR / "index.html"), headers={"Cache-Control": "no-store"})

    @app.get("/api/health")
    def api_health(
        include_kpis: bool = Query(default=True),
        include_readiness: bool = Query(default=True),
    ) -> Dict[str, Any]:
        return orch.system_health(
            include_kpis=include_kpis,
            include_readiness=include_readiness,
        )

    @app.get("/api/kpis")
    def api_kpis(
        request: Request,
        window: Optional[int] = Query(default=None, ge=60, le=2592000),
    ) -> Dict[str, Any]:
        _require_minimum_role(request, cfg, "tier2")
        return orch.store.summary_kpis(since_seconds=window)

    @app.get("/api/analytics")
    def api_analytics(
        request: Request,
        window: Optional[int] = Query(default=None, ge=60, le=2592000),
    ) -> Dict[str, Any]:
        _require_minimum_role(request, cfg, "tier2")
        return orch.store.analytics_summary(since_seconds=window)

    @app.get("/api/spl/search")
    async def api_spl_search(
        request: Request,
        q: str = Query(default="", max_length=500),
        window: Optional[int] = Query(default=None, ge=60, le=2592000),
        limit: int = Query(default=150, ge=1, le=500),
    ) -> Dict[str, Any]:
        _require_minimum_role(request, cfg, "tier2")
        return orch.store.run_spl_query(q, since_seconds=window, limit=limit)

    @app.get("/api/alerts")
    def api_list_alerts(
        request: Request,
        limit: int = Query(default=100, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
        since_seconds: Optional[int] = Query(default=None, ge=60, le=2592000),
        severity: Optional[str] = Query(default=None),
        verdict: Optional[str] = Query(default=None),
        proto: Optional[str] = Query(default=None),
        search: Optional[str] = Query(default=None),
        threats_only: bool = Query(default=False),
    ) -> Dict[str, Any]:
        role = _session_role(request, cfg, "tier3")
        threats_only = threats_only or role == "tier1"
        items = orch.store.list_decisions(
            limit=limit,
            offset=offset,
            since_seconds=since_seconds,
            severity=severity,
            verdict=verdict,
            proto=proto,
            search=search,
            threats_only=threats_only,
        )
        total = orch.store.count_decisions(
            since_seconds=since_seconds,
            severity=severity,
            verdict=verdict,
            proto=proto,
            search=search,
            threats_only=threats_only,
        )
        return {"items": items, "count": len(items), "total": total, "limit": limit, "offset": offset}

    @app.get("/api/alerts/export.csv")
    async def api_export_alerts_csv(
        request: Request,
        limit: int = Query(default=500, ge=1, le=2000),
        severity: Optional[str] = Query(default=None),
        verdict: Optional[str] = Query(default=None),
        proto: Optional[str] = Query(default=None),
        search: Optional[str] = Query(default=None),
        threats_only: bool = Query(default=False),
    ) -> Response:
        _require_minimum_role(request, cfg, "tier2")
        items = orch.store.list_decisions(
            limit=limit,
            severity=severity,
            verdict=verdict,
            proto=proto,
            search=search,
            threats_only=threats_only,
        )
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow([
            "decision_id",
            "timestamp",
            "severity",
            "final_verdict",
            "canonical_attack_class",
            "src_ip",
            "src_port",
            "dst_ip",
            "dst_port",
            "proto",
            "risk_score",
            "occurrence_count",
            "recommended_action",
        ])
        for item in items:
            writer.writerow([
                item.get("decision_id", ""),
                item.get("timestamp", ""),
                item.get("severity", ""),
                item.get("final_verdict", ""),
                item.get("canonical_attack_class", ""),
                item.get("src_ip", ""),
                item.get("src_port", ""),
                item.get("dst_ip", ""),
                item.get("dst_port", ""),
                item.get("proto", ""),
                item.get("risk_score", 0.0),
                item.get("occurrence_count", 1),
                item.get("recommended_action", ""),
            ])
        return Response(
            content=buf.getvalue(),
            media_type="text/csv",
            headers={"Content-Disposition": 'attachment; filename="defense_guard_alerts.csv"'},
        )

    @app.get("/api/alerts/{decision_id}")
    async def api_alert_detail(
        request: Request,
        decision_id: str,
        role: str = Query(default="tier1"),
    ) -> Dict[str, Any]:
        requested_role = _session_role(request, cfg, role)
        detail = orch.store.get_decision_detail(decision_id, role=requested_role)
        if detail is None:
            raise HTTPException(status_code=404, detail="Decision not found.")
        if requested_role == "tier1":
            detail["decision"] = _tier1_decision_view(detail["decision"])
        return detail

    @app.post("/api/alerts/{decision_id}/plain-english")
    async def api_plain_english_explanation(
        request: Request,
        decision_id: str,
    ) -> Dict[str, Any]:
        role = _session_role(request, cfg, "tier1")
        if not cfg.google_ai_studio_api_key:
            raise HTTPException(
                status_code=503,
                detail="Google AI Studio is not configured on the dashboard server.",
            )
        detail = orch.store.get_decision_detail(decision_id, role=role)
        if detail is None:
            raise HTTPException(status_code=404, detail="Decision not found.")
        role_view = detail.get("role_view")
        if not isinstance(role_view, dict):
            raise HTTPException(status_code=409, detail="No stored role-aware XAI evidence is available for this decision.")
        explanation_input = build_explanation_input(
            role,
            detail.get("decision") or {},
            role_view,
        )
        try:
            explanation = await explain_with_gemini(
                cfg.google_ai_studio_api_key,
                cfg.gemini_model,
                explanation_input,
            )
        except GeminiExplanationError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc
        return {
            "role": role,
            "model": cfg.gemini_model,
            "explanation": explanation,
            "privacy": "Only minimized XAI evidence was sent; raw flow and network addresses were excluded.",
        }

    @app.get("/api/logs")
    async def api_list_logs(
        request: Request,
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        category: Optional[str] = Query(default=None),
        level: Optional[str] = Query(default=None),
        search: Optional[str] = Query(default=None, max_length=200),
    ) -> Dict[str, Any]:
        _require_minimum_role(request, cfg, "tier2")
        try:
            items, total = orch.store.list_logs(
                limit=limit,
                offset=offset,
                category=category,
                level=level,
                search=search,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {
            "items": items,
            "count": len(items),
            "total": total,
            "limit": limit,
            "offset": offset,
            "retention_days": orch.dashboard_config.log_retention_days,
        }

    @app.get("/api/logs/detail")
    async def api_log_detail(
        request: Request,
        log_id: str = Query(min_length=3, max_length=256),
    ) -> Dict[str, Any]:
        _require_minimum_role(request, cfg, "tier2")
        detail = orch.store.get_log_detail(log_id)
        if detail is None:
            raise HTTPException(status_code=404, detail="Log record not found.")
        return detail

    @app.post("/api/alerts/{decision_id}/approve")
    async def api_approve_rule(
        request: Request,
        decision_id: str,
        body: ApproveRuleRequest,
    ) -> Dict[str, Any]:
        authorized_role = _require_minimum_role(request, cfg, "tier2")
        detail = orch.store.get_decision_detail(decision_id, role="tier3")
        if detail is None:
            raise HTTPException(status_code=404, detail="Decision not found.")
        xai_bundle = {"roles": detail.get("all_roles") or {}}
        try:
            rule = orch.enforcer.approve_and_enforce(
                decision=detail["decision"],
                xai_bundle=xai_bundle,
                approved_by_role=(
                    authorized_role
                    if cfg.production_mode or cfg.local_manager_auth_enabled
                    else body.role
                ),
                ttl_minutes=body.ttl_minutes,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        await ws_manager.broadcast("rule_enforced", {"status": "updated"})
        return {"status": "enforced", "rule": rule}

    @app.post("/api/alerts/{decision_id}/feedback")
    async def api_feedback(
        request: Request,
        decision_id: str,
        body: FeedbackRequest,
    ) -> Dict[str, Any]:
        analyst_role = _session_role(request, cfg, body.role)
        detail = orch.store.get_decision_detail(decision_id, role="tier1")
        if detail is None:
            raise HTTPException(status_code=404, detail="Decision not found.")
        fb = orch.store.save_feedback(
            decision_id=decision_id,
            flow_id=detail["decision"].get("flow_id"),
            label=body.label,
            analyst_role=analyst_role,
            notes=body.notes,
        )
        return {"status": "recorded", "feedback": fb}

    @app.get("/api/feedback")
    async def api_list_feedback(
        request: Request,
        limit: int = Query(default=100, ge=1, le=500),
    ) -> Dict[str, Any]:
        _require_minimum_role(request, cfg, "tier3")
        items = orch.store.list_feedback(limit=limit)
        return {"items": items, "count": len(items)}

    @app.get("/api/feedback/export")
    async def api_export_feedback(
        request: Request,
        limit: int = Query(default=500, ge=1, le=2000),
    ) -> JSONResponse:
        _require_minimum_role(request, cfg, "tier3")
        rows = orch.store.export_verified_feedback(limit=limit)
        return JSONResponse(
            content={"count": len(rows), "items": rows},
            headers={"Content-Disposition": 'attachment; filename="verified_nidps_feedback.json"'},
        )

    @app.get("/api/rules")
    def api_list_rules(
        request: Request,
        active_only: bool = Query(default=False),
    ) -> Dict[str, Any]:
        _require_minimum_role(request, cfg, "tier2")
        rules = orch.store.list_enforced_rules(active_only=active_only)
        return {
            "items": rules,
            "count": len(rules),
            "allowlist_ips": list(orch.dashboard_config.allowlist_ips),
        }

    @app.get("/api/suricata/interfaces")
    async def api_suricata_interfaces(request: Request) -> Dict[str, Any]:
        _require_minimum_role(request, cfg, "tier3")
        try:
            interfaces = await asyncio.to_thread(orch.suricata.list_interfaces)
        except (OSError, RuntimeError, subprocess.TimeoutExpired) as exc:
            await asyncio.to_thread(
                orch.store.save_system_log,
                "ERROR",
                "sensor",
                "interface_enumeration_failed",
                "Active capture interfaces could not be enumerated.",
                {"error_type": type(exc).__name__},
            )
            raise HTTPException(
                status_code=503,
                detail="Could not load active capture interfaces. Check the sensor host and try again.",
            ) from exc
        return {"items": interfaces}

    @app.post("/api/rules/{rule_id}/revoke")
    async def api_revoke_rule(request: Request, rule_id: int) -> Dict[str, Any]:
        _require_minimum_role(request, cfg, "tier3")
        revoked = orch.enforcer.revoke_rule(rule_id)
        if revoked is None:
            raise HTTPException(status_code=404, detail="Rule not found.")
        await ws_manager.broadcast("rule_revoked", {"status": "updated"})
        return {"status": "revoked", "rule": revoked}

    @app.post("/api/suricata/start")
    async def api_suricata_start(request: Request, body: LiveCaptureRequest) -> Dict[str, Any]:
        _require_minimum_role(request, cfg, "tier3")
        res = await asyncio.to_thread(orch.start_live_suricata, body.interface)
        await ws_manager.broadcast("sensor_status", {"running_live": res.get("running_live")})
        return res

    @app.post("/api/suricata/stop")
    async def api_suricata_stop(request: Request) -> Dict[str, Any]:
        _require_minimum_role(request, cfg, "tier3")
        res = await asyncio.to_thread(orch.stop_live_suricata)
        await ws_manager.broadcast("sensor_status", {"running_live": res.get("running_live")})
        return res

    @app.post("/api/pipeline/layers/{layer_id}/start")
    async def api_start_pipeline_layer(
        request: Request,
        layer_id: str,
        body: LiveCaptureRequest,
    ) -> Dict[str, Any]:
        _require_minimum_role(request, cfg, "tier3")
        try:
            result = await asyncio.to_thread(
                orch.control_pipeline_layer,
                layer_id,
                True,
                body.interface,
            )
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        if not result["enabled"]:
            raise HTTPException(status_code=503, detail=result["message"])
        await ws_manager.broadcast("pipeline_layer_status", result)
        return result

    @app.post("/api/pipeline/layers/{layer_id}/stop")
    async def api_stop_pipeline_layer(
        request: Request,
        layer_id: str,
    ) -> Dict[str, Any]:
        _require_minimum_role(request, cfg, "tier3")
        try:
            result = await asyncio.to_thread(
                orch.control_pipeline_layer,
                layer_id,
                False,
            )
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        await ws_manager.broadcast("pipeline_layer_status", result)
        return result

    @app.post("/api/ingest/eve")
    async def api_ingest_eve(request: Request, body: IngestEveRequest) -> Dict[str, Any]:
        if cfg.production_mode and not (
            cfg.ingest_token and request.scope.get("service_ingest_authorized")
        ):
            raise HTTPException(status_code=404, detail="Service ingestion endpoint is disabled.")
        try:
            res = await asyncio.to_thread(orch.process_eve_lines, body.lines)
        except PipelineLayerPausedError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc
        await ws_manager.broadcast("batch_processed", {
            "decisions_count": len(res["decisions"]),
            "xai_count": len(res["xai_bundles"]),
        })
        return {
            "status": "ok",
            "ingested_lines": res["ingested_lines"],
            "decisions_count": len(res["decisions"]),
            "xai_count": len(res["xai_bundles"]),
        }

    @app.websocket("/ws/alerts")
    async def ws_alerts(websocket: WebSocket) -> None:
        await ws_manager.connect(websocket)
        try:
            await websocket.send_text(json.dumps({
                "event": "connected",
                "data": {},
            }))
            while True:
                try:
                    await asyncio.wait_for(websocket.receive_text(), timeout=30.0)
                except asyncio.TimeoutError:
                    await websocket.send_text(json.dumps({"event": "heartbeat", "data": {}}))
        except WebSocketDisconnect:
            ws_manager.disconnect(websocket)
        except Exception:
            ws_manager.disconnect(websocket)

    return app


def _cli_main() -> int:
    import uvicorn

    cfg = DashboardConfig()
    parser = argparse.ArgumentParser(description="Layer 6 Enterprise SIEM Dashboard Server")
    parser.add_argument("--host", default=cfg.host, help="Loopback bind host; remote access requires configured authentication")
    parser.add_argument("--port", type=int, default=cfg.port, help="Bind port (default 8000)")
    args = parser.parse_args()

    cfg = DashboardConfig(host=args.host, port=args.port)
    ingestion_config = IngestionConfig()
    if cfg.production_mode and ingestion_config.backend != "redis":
        raise ValueError("Production mode requires NIDPS_STREAM_BACKEND=redis.")
    app = create_app(
        orchestrator=PipelineOrchestrator(
            dashboard_config=cfg,
            ingestion_config=ingestion_config,
        )
    )
    uvicorn.run(app, host=args.host, port=args.port, log_level="info")
    return 0


if __name__ == "__main__":
    sys.exit(_cli_main())
