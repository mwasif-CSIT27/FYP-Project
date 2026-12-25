"""Server-side browser sessions and production request security."""
from __future__ import annotations

import base64
from http.cookies import CookieError, SimpleCookie
import hashlib
import hmac
import secrets
import time
from typing import Any, Dict, Optional

from starlette.concurrency import run_in_threadpool
from starlette.datastructures import Headers
from starlette.requests import Request
from starlette.responses import JSONResponse, RedirectResponse, Response
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from .config import DashboardConfig
from .store import SIEMStore

_PASSWORD_HASH_ITERATIONS = 600_000


def create_password_hash(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, _PASSWORD_HASH_ITERATIONS
    )
    return "pbkdf2_sha256${}${}${}".format(
        _PASSWORD_HASH_ITERATIONS,
        base64.urlsafe_b64encode(salt).decode("ascii"),
        base64.urlsafe_b64encode(digest).decode("ascii"),
    )


def verify_password_hash(password: str, encoded_hash: str) -> bool:
    try:
        algorithm, iteration_text, salt_text, digest_text = encoded_hash.split("$", 3)
        iterations = int(iteration_text)
        salt = base64.urlsafe_b64decode(salt_text)
        expected_digest = base64.urlsafe_b64decode(digest_text)
    except (ValueError, TypeError):
        return False
    if algorithm != "pbkdf2_sha256" or not 100_000 <= iterations <= 2_000_000:
        return False
    actual_digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, iterations
    )
    return hmac.compare_digest(actual_digest, expected_digest)


class SessionState(dict):
    """Dictionary compatible with Authlib's request.session contract."""

    def __init__(self, value: Optional[Dict[str, Any]] = None) -> None:
        super().__init__(value or {})
        self.dirty = False

    def __setitem__(self, key: str, value: Any) -> None:
        self.dirty = True
        super().__setitem__(key, value)

    def __delitem__(self, key: str) -> None:
        self.dirty = True
        super().__delitem__(key)

    def clear(self) -> None:
        if self:
            self.dirty = True
        super().clear()

    def pop(self, key: str, default: Any = None) -> Any:
        if key in self:
            self.dirty = True
        return super().pop(key, default)

    def popitem(self) -> tuple[str, Any]:
        self.dirty = True
        return super().popitem()

    def setdefault(self, key: str, default: Any = None) -> Any:
        if key not in self:
            self.dirty = True
        return super().setdefault(key, default)

    def update(self, *args: Any, **kwargs: Any) -> None:
        if args or kwargs:
            self.dirty = True
        super().update(*args, **kwargs)


class DashboardSessionMiddleware:
    """Load opaque, revocable session IDs from the local SIEM database."""

    def __init__(
        self,
        app: ASGIApp,
        config: DashboardConfig,
        store: SIEMStore,
    ) -> None:
        self.app = app
        self.config = config
        self.store = store
        self.cookie_name = (
            "__Host-defenseguard_session" if config.production_mode else "dg_dev_session"
        )

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] not in {"http", "websocket"}:
            await self.app(scope, receive, send)
            return

        headers = Headers(scope=scope)
        session_token = self._read_session_token(headers.get("cookie", ""))
        session_data = (
            await run_in_threadpool(self.store.load_auth_session, session_token)
            if session_token
            else None
        )
        session = SessionState(session_data)
        scope["session"] = session
        scope["auth_session_token"] = session_token

        if scope["type"] == "websocket":
            if not self._allow_websocket(scope, headers, session):
                await send({
                    "type": "websocket.close",
                    "code": 4401 if not session.get("user") else 4403,
                })
                return
            await self.app(scope, receive, send)
            return

        request = Request(scope, receive=receive)
        self._record_tls_proxy_evidence(scope, headers)
        rejected = self._authorize_http(request, headers, session)
        if rejected is not None:
            await rejected(scope, receive, self._wrap_send(scope, session, send))
            return
        await self.app(scope, receive, self._wrap_send(scope, session, send))

    def _read_session_token(self, cookie_header: str) -> Optional[str]:
        if not cookie_header:
            return None
        cookies = SimpleCookie()
        try:
            cookies.load(cookie_header)
        except CookieError:
            return None
        morsel = cookies.get(self.cookie_name)
        return morsel.value if morsel else None

    def _authorize_http(
        self,
        request: Request,
        headers: Headers,
        session: SessionState,
    ) -> Optional[Response]:
        path = request.url.path
        method = request.method.upper()
        if self.config.local_manager_auth_enabled:
            if path == "/api/ingest/eve" and self.config.ingest_token:
                supplied = headers.get("authorization", "")
                expected = f"Bearer {self.config.ingest_token}"
                if hmac.compare_digest(supplied, expected):
                    request.scope["service_ingest_authorized"] = True
                    return None
                return JSONResponse(
                    status_code=401,
                    content={"detail": "Valid service credentials required."},
                )
            public_paths = {
                "/healthz",
                "/api/session",
                "/auth/local-setup",
                "/auth/local-login",
            }
            if path in public_paths or path.startswith("/static/") or path == "/":
                if method in {"POST", "PUT", "PATCH", "DELETE"} and not self._valid_origin(
                    headers.get("origin"), request
                ):
                    return JSONResponse(
                        status_code=403,
                        content={"detail": "Request origin is not allowed."},
                    )
                return None

            if self.store.get_local_manager_account() is None:
                return JSONResponse(
                    status_code=401,
                    content={"detail": "Complete SOC Manager setup before using the dashboard."},
                )

            user = session.get("user")
            if not isinstance(user, dict):
                if path.startswith("/api/"):
                    return JSONResponse(
                        status_code=401,
                        content={"detail": "SOC Manager sign-in required."},
                    )
                return RedirectResponse("/", status_code=303)

            if method in {"POST", "PUT", "PATCH", "DELETE"}:
                if not self._valid_origin(headers.get("origin"), request):
                    return JSONResponse(
                        status_code=403,
                        content={"detail": "Request origin is not allowed."},
                    )
                expected_csrf = session.get("csrf_token")
                supplied_csrf = headers.get("x-csrf-token")
                if (
                    not isinstance(expected_csrf, str)
                    or not isinstance(supplied_csrf, str)
                    or not hmac.compare_digest(expected_csrf, supplied_csrf)
                ):
                    return JSONResponse(
                        status_code=403,
                        content={"detail": "CSRF token is missing or invalid."},
                    )
            return None

        if not self.config.production_mode:
            if (
                path.startswith("/api/")
                and method in {"POST", "PUT", "PATCH", "DELETE"}
                and not self.config.allow_unauthenticated_local_actions
            ):
                self.store.save_system_log(
                    "WARNING",
                    "authorization",
                    "mutation_blocked",
                    "Dashboard mutation rejected because local development actions are disabled.",
                    {"method": method, "path": path},
                )
                return JSONResponse(
                    status_code=503,
                    content={"detail": "Mutating dashboard actions are disabled in local preview mode."},
                )
            return None

        if path in {
            "/healthz",
            "/api/session",
            "/auth/login",
            "/auth/callback",
            "/auth/signed-out",
        } or path.startswith("/static/"):
            return None

        if path == "/api/ingest/eve" and self.config.ingest_token:
            supplied = headers.get("authorization", "")
            expected = f"Bearer {self.config.ingest_token}"
            if hmac.compare_digest(supplied, expected):
                request.scope["service_ingest_authorized"] = True
                return None
            self.store.save_system_log(
                "WARNING",
                "authorization",
                "service_ingest_rejected",
                "Service ingestion request rejected because credentials were invalid.",
                {"path": path},
            )
            return JSONResponse(status_code=401, content={"detail": "Valid service credentials required."})

        user = session.get("user")
        if not isinstance(user, dict):
            if path == "/":
                return RedirectResponse(
                    f"{self.config.public_base_url}/auth/login",
                    status_code=303,
                )
            if path.startswith("/api/"):
                if method in {"POST", "PUT", "PATCH", "DELETE"}:
                    self.store.save_system_log(
                        "WARNING",
                        "authorization",
                        "unauthenticated_mutation_rejected",
                        "Dashboard mutation rejected because no authenticated session was present.",
                        {"method": method, "path": path},
                    )
                return JSONResponse(status_code=401, content={"detail": "Authentication required."})
            return RedirectResponse(
                f"{self.config.public_base_url}/auth/login",
                status_code=303,
            )

        if method in {"POST", "PUT", "PATCH", "DELETE"}:
            if not self._valid_origin(headers.get("origin"), request):
                self.store.save_system_log(
                    "WARNING",
                    "authorization",
                    "cross_origin_request_rejected",
                    "Dashboard mutation rejected because its Origin was not trusted.",
                    {"method": method, "path": path},
                )
                return JSONResponse(status_code=403, content={"detail": "Request origin is not allowed."})
            expected_csrf = session.get("csrf_token")
            supplied_csrf = headers.get("x-csrf-token")
            if (
                not isinstance(expected_csrf, str)
                or not isinstance(supplied_csrf, str)
                or not hmac.compare_digest(expected_csrf, supplied_csrf)
            ):
                self.store.save_system_log(
                    "WARNING",
                    "authorization",
                    "csrf_token_rejected",
                    "Dashboard mutation rejected because its CSRF token was missing or invalid.",
                    {"method": method, "path": path},
                )
                return JSONResponse(status_code=403, content={"detail": "CSRF token is missing or invalid."})
        return None

    def _valid_origin(self, origin: Optional[str], request: Optional[Request] = None) -> bool:
        if not origin:
            return False
        expected_origin = self.config.public_base_url
        if not self.config.production_mode and request is not None:
            expected_origin = f"{request.url.scheme}://{request.headers.get('host', '')}"
        return origin.rstrip("/") == expected_origin

    def _allow_websocket(
        self,
        scope: Scope,
        headers: Headers,
        session: SessionState,
    ) -> bool:
        if self.config.local_manager_auth_enabled:
            if self.store.get_local_manager_account() is None:
                return False
            if not isinstance(session.get("user"), dict):
                return False
            origin = headers.get("origin")
            host = headers.get("host", "")
            scheme = "https" if scope.get("scheme") == "wss" else "http"
            return bool(origin and origin.rstrip("/") == f"{scheme}://{host}")
        if not self.config.production_mode:
            return True
        if not isinstance(session.get("user"), dict):
            return False
        origin = headers.get("origin")
        if not origin or origin.rstrip("/") != self.config.public_base_url:
            return False
        return True

    def _record_tls_proxy_evidence(self, scope: Scope, headers: Headers) -> None:
        if not self.config.production_mode:
            return
        client = scope.get("client")
        peer_host = client[0] if isinstance(client, (list, tuple)) and client else ""
        if peer_host not in {"127.0.0.1", "::1"}:
            return
        host = headers.get("host", "").split(":", 1)[0].lower()
        if (
            headers.get("x-forwarded-proto", "").lower() == "https"
            and host == (self.config.public_hostname or "").lower()
        ):
            self.config.last_tls_proxy_verified_at = time.time()

    def _wrap_send(self, scope: Scope, session: SessionState, send: Send) -> Send:
        async def send_with_session(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = list(message.get("headers", []))
                headers.extend(self._persist_session(scope, session))
                headers.extend([
                    (b"x-content-type-options", b"nosniff"),
                    (b"x-frame-options", b"DENY"),
                    (b"referrer-policy", b"strict-origin-when-cross-origin"),
                    (b"content-security-policy", (
                        b"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
                        b"img-src 'self' data:; connect-src 'self' ws: wss:; "
                        b"base-uri 'self'; frame-ancestors 'none'; object-src 'none'"
                    )),
                ])
                path = scope.get("path", "")
                if path.startswith("/api/") or path.startswith("/auth/"):
                    headers.append((b"cache-control", b"no-store"))
                if self.config.production_mode:
                    headers.append((
                        b"strict-transport-security",
                        b"max-age=31536000; includeSubDomains",
                    ))
                message = {**message, "headers": headers}
            await send(message)

        return send_with_session

    def _persist_session(self, scope: Scope, session: SessionState) -> list[tuple[bytes, bytes]]:
        token = scope.get("auth_session_token")
        rotate = bool(scope.pop("rotate_auth_session", False))
        if not session.dirty and not rotate:
            return []

        if rotate and token:
            self.store.delete_auth_session(token)
            token = None
        if not session:
            if token:
                self.store.delete_auth_session(token)
            return [(
                b"set-cookie",
                self._cookie_header("", max_age=0),
            )]

        if token is None:
            token = secrets.token_urlsafe(32)
        expires_at = time.time() + self.config.session_ttl_seconds
        self.store.save_auth_session(token, dict(session), expires_at)
        scope["auth_session_token"] = token
        return [(
            b"set-cookie",
            self._cookie_header(token, max_age=self.config.session_ttl_seconds),
        )]

    def _cookie_header(self, value: str, max_age: int) -> bytes:
        parts = [
            f"{self.cookie_name}={value}",
            "Path=/",
            f"Max-Age={max_age}",
            "HttpOnly",
            "SameSite=Lax",
        ]
        if self.config.production_mode:
            parts.append("Secure")
        return "; ".join(parts).encode("ascii")
