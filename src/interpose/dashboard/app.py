"""The local configuration dashboard.

Modeled on the .NET Aspire dashboard: ``interpose up`` prints and opens a URL
carrying a one-time login token. The token is exchanged for an HttpOnly,
SameSite=Strict session cookie and then stops working, so a copy of the URL left
in shell history or browser history cannot be replayed.

The dashboard is the control plane, which makes it the most valuable thing on the
machine for an agent to reach. Therefore:

* no route returns a secret value; values are write-only;
* the ``Host`` must be loopback (DNS rebinding) and any ``Origin`` must be the
  dashboard's own (CSRF);
* every mutation also requires a per-session CSRF token in a custom header;
* responses forbid framing and inline script, and are never cached.

When the broker runs as an OS service it serves every project at once. Each login
link is then bound to the folder ``interpose up`` was started in, and that folder
decides which project the session manages. Login links are minted through the
``/control/`` routes, which take a bearer token and refuse anything a browser
sends.
"""

from __future__ import annotations

import hmac
import logging
import secrets
import time
from dataclasses import dataclass
from datetime import datetime
from importlib import resources
from pathlib import Path
from typing import Any, Literal

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from pydantic import BaseModel, Field, ValidationError

from ..container import RuntimeContainer
from ..core.local_guard import is_loopback_authority
from ..core.policies import PolicyDocument, PolicyError, widens
from ..core.presence import PresenceError, PresenceVerifier, change_digest
from ..core.references import SecretReference, SecretReferenceError, normalize_secret_reference
from ..core.scopes import GLOBAL_SCOPE, ScopeContext, ScopeError, project_scope
from ..onboarding.providers import brokerable_providers
from ..onboarding.providers import provider as provider_by_id
from ..projects import canonical_root
from ..secrets.base import SecretValueError

_log = logging.getLogger(__name__)
SESSION_COOKIE = "interpose_session"
CSRF_HEADER = "x-interpose-csrf"
_STATIC_FILES = {
    "/app.js": "application/javascript; charset=utf-8",
    "/app.css": "text/css; charset=utf-8",
    "/favicon.svg": "image/svg+xml",
}
_SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
        "img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
    ),
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}

_LOGIN_REQUIRED_PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Interpose · Medusa Cloud</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<link rel="stylesheet" href="/app.css"></head>
<body class="gate"><main class="gate-card">
<h1><svg viewBox="0 0 512 512" aria-hidden="true" class="brand-mark">
<circle cx="256" cy="256" r="256" fill="#42E7C3"/>
<path d="M146 416C185 265 255 150 360 75L280 225H355L205 350Z" fill="#fff"/></svg>
<span translate="no">Interpose</span></h1>
<p>{message}</p>
<p>Open the link printed by <code>interpose up</code> in your terminal.
Each link works once; restart <code>interpose up</code> for a new one.</p>
<p class="gate-foot"><span translate="no">Interpose</span> is open source by
<span translate="no">Medusa Cloud</span>.</p>
</main></body></html>"""


LOGIN_LINK_TTL_SECONDS = 300


@dataclass
class DashboardSession:
    csrf: str
    working_directory: Path | None


class DashboardAuth:
    """Single-use login links, each bound to a working folder, and the sessions
    they turn into.

    ``login_token`` is the link printed by a self-hosted ``interpose up``; it uses
    the dashboard's own working folder. A service-hosted dashboard skips it and
    issues links on request through the control routes.
    """

    def __init__(self, *, default_token: bool = True) -> None:
        self._pending: dict[str, tuple[Path | None, float]] = {}
        self.sessions: dict[str, DashboardSession] = {}
        self.login_token = self.issue(None, ttl=None) if default_token else ""

    def issue(self, working_directory: Path | None, *, ttl: float | None = LOGIN_LINK_TTL_SECONDS) -> str:
        now = time.monotonic()
        self._pending = {t: v for t, v in self._pending.items() if v[1] > now}
        token = secrets.token_urlsafe(32)
        self._pending[token] = (working_directory, now + ttl if ttl is not None else float("inf"))
        return token

    def redeem(self, presented: str) -> str | None:
        match = next(
            (token for token in self._pending if hmac.compare_digest(presented.encode(), token.encode())),
            None,
        )
        if match is None:
            return None
        working_directory, expires = self._pending.pop(match)
        if expires <= time.monotonic():
            return None
        session_id = secrets.token_urlsafe(32)
        self.sessions[session_id] = DashboardSession(
            csrf=secrets.token_urlsafe(32), working_directory=working_directory
        )
        return session_id

    def session(self, session_id: str | None) -> DashboardSession | None:
        if not session_id:
            return None
        return self.sessions.get(session_id)

    def csrf_for(self, session_id: str | None) -> str | None:
        found = self.session(session_id)
        return found.csrf if found else None


@dataclass(frozen=True)
class DashboardContext:
    """Facts about the process hosting the dashboard.

    ``working_directory`` is the folder of a self-hosted ``interpose up``; a
    service-hosted dashboard has none and takes the folder from each login link.
    ``follow_project`` lets registering that folder switch the broker's own
    scope, which only makes sense when broker and dashboard serve one folder.
    """

    working_directory: Path | None
    proxy_url: str
    follow_project: bool = True


class SecretWrite(BaseModel):
    scope: Literal["global", "project"]
    reference: str = Field(min_length=1, max_length=512)
    value: str = Field(min_length=1, max_length=65536)


class InjectWrite(BaseModel):
    kind: Literal["header", "query", "form"]
    name: str = Field(min_length=1, max_length=128)


class PolicyWrite(BaseModel):
    scope: Literal["global", "project"]
    secret: str = Field(min_length=1, max_length=512)
    hosts: list[str] = Field(min_length=1)
    methods: list[str] = Field(default_factory=list)
    paths: list[str] = Field(default_factory=list)
    inject: list[InjectWrite] = Field(default_factory=list)
    allow_insecure_http: bool = False
    allow_exec: bool = False
    # A WebAuthn assertion answering the challenge this change was given; see
    # interpose.core.presence. Not part of the policy itself.
    approval: dict[str, str] | None = None


class ProjectRegistration(BaseModel):
    name: str | None = Field(default=None, max_length=80)


class LoginRequest(BaseModel):
    cwd: str = Field(min_length=1, max_length=4096)


class ImportedSecret(BaseModel):
    reference: str = Field(min_length=1, max_length=512)
    value: str = Field(min_length=1, max_length=65536)
    provider: str | None = Field(default=None, max_length=64)


class ImportRequest(BaseModel):
    cwd: str = Field(min_length=1, max_length=4096)
    items: list[ImportedSecret] = Field(min_length=1, max_length=500)


def _absolute_folder(value: str) -> Path:
    folder = Path(value)
    if not folder.is_absolute():
        raise HTTPException(status_code=422, detail="cwd must be an absolute path")
    return folder


def _iso(value: datetime) -> str:
    return value.isoformat()


def create_dashboard_app(
    runtime: RuntimeContainer,
    context: DashboardContext,
    auth: DashboardAuth | None = None,
    *,
    control_token: str | None = None,
    presence: PresenceVerifier | None = None,
) -> FastAPI:
    auth = auth or DashboardAuth()
    # Policies proposed by `interpose import`, waiting for the operator. Built only
    # from the provider catalog, never from what the caller sends, so a caller
    # holding the control token cannot propose an arbitrary host.
    suggestions: dict[str, dict[str, Any]] = {}
    app = FastAPI(title="Interpose Dashboard", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.auth = auth

    def folder_of(request: Request) -> Path | None:
        found = auth.session(request.cookies.get(SESSION_COOKIE))
        if found is not None and found.working_directory is not None:
            return found.working_directory
        return context.working_directory

    def scope_for(request: Request) -> ScopeContext:
        folder = folder_of(request)
        project = runtime.project_registry.find_for_path(folder) if folder is not None else None
        return ScopeContext(project_id=project.id if project else None)

    def scope_name(request: Request, choice: str) -> str:
        if choice == "global":
            return GLOBAL_SCOPE
        project_id = scope_for(request).project_id
        if project_id is None:
            raise HTTPException(status_code=409, detail="this folder is not a registered project")
        return project_scope(project_id)

    def presence_status() -> str:
        if presence is None:
            return "off"
        return "enrolled" if presence.enrolled() else "missing"

    def require_presence(
        request: Request, scope: str, document: PolicyDocument, approval: dict[str, str] | None
    ) -> str | Response:
        """Gate a policy write that could widen where the secret goes.

        Returns how the write was authorized, or the response to send instead:
        428 with a WebAuthn challenge bound to this exact change, or 403 when
        the presented approval does not verify.
        """
        if presence is None:
            return "not-required"
        existing = runtime.policy_repository.get_by_secret(document.normalized_secret(), scopes=(scope,))
        previous = PolicyDocument.model_validate_json(existing.definition) if existing else None
        if not widens(document, previous):
            return "not-required (narrowing)"
        if not presence.enrolled():
            return "not-enrolled"
        host = request.headers.get("host", "")
        if host.split(":")[0] != "localhost":
            return JSONResponse(
                {"detail": f"open the dashboard at http://localhost:{request.url.port} to approve with Windows Hello"},
                status_code=409,
            )
        session_id = request.cookies.get(SESSION_COOKIE, "")
        digest = change_digest(scope, document.model_dump_json())
        try:
            if approval is None:
                challenge = presence.begin(session_id, digest)
                return JSONResponse(
                    {"detail": "this change widens where the secret can go; approve it", "approval": challenge},
                    status_code=428,
                )
            presence.finish(session_id, digest, approval, origin=f"http://{host}")
        except PresenceError as exc:
            # The reason stays in the service log; the browser only learns that it failed.
            _log.info("Windows Hello approval refused: %s", exc)
            return JSONResponse({"detail": "approval refused; try again"}, status_code=403)
        return "verified"

    def audit_admin(action: str, reference: str, scope: str, **details: Any) -> None:
        runtime.audit_logger.record(
            session="dashboard",
            agent="operator",
            secret_reference=reference,
            destination=scope,
            action=action,
            policy_result="not-applicable",
            status="success",
            duration_ms=0,
            details=details,
        )

    @app.middleware("http")
    async def guard(request: Request, call_next):
        host = request.headers.get("host", "")
        if not is_loopback_authority(host):
            return JSONResponse({"detail": "Host must be the loopback dashboard"}, status_code=403)
        origin = request.headers.get("origin")
        if origin is not None and origin != f"http://{host}":
            return JSONResponse({"detail": "cross-origin requests are not accepted"}, status_code=403)
        if request.headers.get("sec-fetch-site", "").lower() in {"cross-site", "same-site"}:
            return JSONResponse({"detail": "cross-site requests are not accepted"}, status_code=403)

        path = request.url.path
        if path.startswith("/control/"):
            return _control_gate(request, control_token) or await call_next(request)

        session_id = request.cookies.get(SESSION_COOKIE)
        csrf = auth.csrf_for(session_id)
        public = path in {"/login", "/app.css", "/favicon.svg"}
        if not public and csrf is None:
            if path.startswith("/api/") or path == "/app.js":
                response: Response = JSONResponse({"detail": "login required"}, status_code=401)
            else:
                response = HTMLResponse(
                    _LOGIN_REQUIRED_PAGE.format(message="This dashboard needs a login link."),
                    status_code=401,
                )
        elif request.method not in {"GET", "HEAD"} and not public and not hmac.compare_digest(
            request.headers.get(CSRF_HEADER, "").encode(), (csrf or "").encode()
        ):
            response = JSONResponse({"detail": "missing or invalid CSRF token"}, status_code=403)
        else:
            response = await call_next(request)
        for key, value in _SECURITY_HEADERS.items():
            response.headers.setdefault(key, value)
        return response

    @app.get("/login")
    def login(t: str = "") -> Response:
        session_id = auth.redeem(t)
        if session_id is None:
            return HTMLResponse(
                _LOGIN_REQUIRED_PAGE.format(message="This login link is invalid or was already used."),
                status_code=401,
            )
        # Redirect so the token leaves the address bar immediately.
        response = RedirectResponse("/", status_code=303)
        response.set_cookie(SESSION_COOKIE, session_id, httponly=True, samesite="strict", path="/")
        return response

    @app.get("/", response_class=HTMLResponse)
    def index() -> HTMLResponse:
        return HTMLResponse(resources.files(__package__).joinpath("static/index.html").read_text("utf-8"))

    for asset_path, media_type in _STATIC_FILES.items():
        def serve(asset_path: str = asset_path, media_type: str = media_type) -> Response:
            content = resources.files(__package__).joinpath(f"static{asset_path}").read_text("utf-8")
            return Response(content, media_type=media_type)

        app.add_api_route(asset_path, serve, methods=["GET"])

    @app.get("/api/session")
    def session(request: Request) -> dict[str, str]:
        return {"csrf": auth.csrf_for(request.cookies.get(SESSION_COOKIE)) or ""}

    @app.get("/api/state")
    def state(request: Request) -> dict[str, Any]:
        scope_context = scope_for(request)
        project = runtime.project_registry.get(scope_context.project_id) if scope_context.project_id else None
        chain = scope_context.chain()
        active_project_scope = scope_context.project_scope
        visible_scopes = set(chain)

        secrets_meta = [m for m in runtime.secret_store.list_metadata() if m.scope in visible_scopes]
        policies = [p for p in runtime.policy_repository.list() if p.scope in visible_scopes]
        by_reference: dict[str, dict[str, Any]] = {}

        secret_rows = []
        for meta in secrets_meta:
            secret_rows.append(
                {
                    "id": meta.id,
                    "scope": "project" if meta.scope == active_project_scope else "global",
                    "reference": meta.reference,
                    "fingerprint": meta.fingerprint.removeprefix("hmac-sha256:")[:12],
                    "updated_at": _iso(meta.updated_at),
                }
            )
            by_reference.setdefault(meta.reference, {})["secret_" + secret_rows[-1]["scope"]] = True

        policy_rows = []
        for record in policies:
            document = PolicyDocument.model_validate_json(record.definition)
            scope = "project" if record.scope == active_project_scope else "global"
            policy_rows.append(
                {
                    "id": record.id,
                    "scope": scope,
                    "secret": record.secret_reference,
                    "hosts": document.allow.hosts if document.allow else [],
                    "deny_hosts": document.deny.hosts if document.deny else [],
                    "methods": document.normalized_methods(),
                    "schemes": list(document.normalized_schemes()),
                    "paths": document.paths or [],
                    "inject": [
                        {"kind": slot.kind, "name": slot.name} for slot in document.injection_slots()
                    ],
                    "inject_is_default": document.inject is None,
                    "allow_exec": document.allow_exec,
                    "updated_at": _iso(record.updated_at),
                }
            )
            by_reference.setdefault(record.secret_reference, {})["policy_" + scope] = True

        effective = []
        for reference in sorted(by_reference):
            entry = by_reference[reference]
            secret_from = "project" if entry.get("secret_project") else "global" if entry.get("secret_global") else None
            policy_from = "project" if entry.get("policy_project") else "global" if entry.get("policy_global") else None
            effective.append(
                {
                    "reference": reference,
                    "secret_from": secret_from,
                    "policy_from": policy_from,
                    "ready": bool(secret_from and policy_from),
                }
            )

        return {
            "project": (
                {"id": project.id, "name": project.name, "root": project.root} if project else None
            ),
            "working_directory": str(folder_of(request) or ""),
            # The folder sits inside a registered project without being its root:
            # the dashboard offers to register the folder as a project of its own.
            "project_inherited": bool(
                project and folder_of(request) is not None
                and canonical_root(project.root) != canonical_root(folder_of(request))
            ),
            "proxy_url": context.proxy_url,
            "presence": presence_status(),
            "suggestions": [
                {**suggestion, "scope": "project" if suggestion["scope"] == active_project_scope else "global"}
                for suggestion in suggestions.values()
                if suggestion["scope"] in visible_scopes
                and runtime.policy_repository.get_by_secret(suggestion["secret"], scopes=(suggestion["scope"],)) is None
            ],
            "secrets": secret_rows,
            "policies": policy_rows,
            "effective": effective,
        }

    @app.post("/api/project")
    def register_project(request: Request, payload: ProjectRegistration) -> dict[str, Any]:
        folder = folder_of(request)
        if folder is None:
            raise HTTPException(status_code=409, detail="this session has no working folder")
        try:
            project = runtime.project_registry.register(folder, payload.name)
        except ScopeError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        if context.follow_project and folder == context.working_directory:
            runtime.scope_context.project_id = project.id
        audit_admin("ADMIN_PROJECT_REGISTER", "none", project_scope(project.id), root=project.root)
        return {"id": project.id, "name": project.name, "root": project.root}

    @app.delete("/api/project")
    def unregister_project(request: Request) -> dict[str, Any]:
        """Remove the active project and everything stored in its scope.

        Secrets and policies go with it: left behind, they would be inherited by
        any later project that happens to get the same id.
        """
        project_id = scope_for(request).project_id
        project = runtime.project_registry.get(project_id) if project_id else None
        if project is None:
            raise HTTPException(status_code=404, detail="no registered project for this folder")
        scope = project_scope(project.id)
        secrets_removed = runtime.secret_store.backend.purge_scope(scope)
        policies_removed = runtime.policy_repository.purge_scope(scope)
        runtime.project_registry.unregister(project.id)
        if runtime.scope_context.project_id == project.id:
            runtime.scope_context.project_id = None
        audit_admin("ADMIN_PROJECT_UNREGISTER", "none", scope, root=project.root,
                    secrets=secrets_removed, policies=policies_removed)
        return {"id": project.id, "secrets": secrets_removed, "policies": policies_removed}

    @app.post("/api/secrets", status_code=201)
    def write_secret(request: Request, payload: SecretWrite) -> dict[str, Any]:
        scope = scope_name(request, payload.scope)
        try:
            reference = normalize_secret_reference(payload.reference)
        except SecretReferenceError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        try:
            meta = runtime.secret_store.store(reference, payload.value, scope=scope)
        except SecretValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        audit_admin("ADMIN_SECRET_SET", meta.reference, scope)
        # Deliberately no value, and no full fingerprint, in the response.
        return {
            "reference": meta.reference,
            "scope": payload.scope,
            "trimmed": payload.value != payload.value.strip(),
        }

    @app.delete("/api/secrets")
    def delete_secret(request: Request, scope: Literal["global", "project"], reference: str) -> dict[str, bool]:
        resolved_scope = scope_name(request, scope)
        try:
            canonical = SecretReference.parse(reference).canonical
        except SecretReferenceError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        deleted = runtime.secret_store.delete(canonical, scope=resolved_scope)
        if not deleted:
            raise HTTPException(status_code=404, detail="secret not found")
        audit_admin("ADMIN_SECRET_DELETE", canonical, resolved_scope)
        return {"deleted": True}

    @app.post("/api/policies", status_code=201)
    def write_policy(request: Request, payload: PolicyWrite) -> dict[str, Any]:
        scope = scope_name(request, payload.scope)
        definition: dict[str, Any] = {
            "secret": payload.secret,
            "allow": {"hosts": [host.strip().lower() for host in payload.hosts if host.strip()]},
        }
        if payload.methods:
            definition["methods"] = [method.strip().upper() for method in payload.methods if method.strip()]
        if payload.paths:
            definition["paths"] = [path.strip() for path in payload.paths if path.strip()]
        if payload.inject:
            definition["inject"] = [{slot.kind: slot.name.strip()} for slot in payload.inject]
        if payload.allow_insecure_http:
            definition["schemes"] = ["https", "http"]
        if payload.allow_exec:
            definition["allow_exec"] = True
        try:
            document = PolicyDocument.model_validate(definition)
            normalize_secret_reference(document.secret)
        except (ValidationError, PolicyError, SecretReferenceError, ScopeError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        approved = require_presence(request, scope, document, payload.approval)
        if isinstance(approved, Response):
            return approved
        record = runtime.policy_repository.store(document, scope=scope)
        audit_admin(
            "ADMIN_POLICY_SET", record.secret_reference, scope,
            hosts=definition["allow"]["hosts"], user_presence=approved,
        )
        return {"id": record.id}

    @app.delete("/api/policies/{policy_id}")
    def delete_policy(request: Request, policy_id: int) -> dict[str, bool]:
        record = runtime.policy_repository.get(policy_id)
        if record is None or record.scope not in scope_for(request).chain():
            raise HTTPException(status_code=404, detail="policy not found")
        runtime.policy_repository.delete(policy_id)
        audit_admin("ADMIN_POLICY_DELETE", record.secret_reference, record.scope)
        return {"deleted": True}

    @app.get("/api/providers")
    def providers() -> list[dict[str, Any]]:
        return [
            {
                "id": item.id,
                "name": item.name,
                "hosts": list(item.hosts),
                "inject": [{"kind": kind, "name": name} for kind, name in item.inject],
                "env_names": list(item.env_names),
            }
            for item in brokerable_providers()
        ]

    @app.delete("/api/suggestions/{suggestion_id}")
    def dismiss_suggestion(suggestion_id: str) -> dict[str, bool]:
        return {"dismissed": suggestions.pop(suggestion_id, None) is not None}

    @app.get("/api/audit")
    def audit(limit: int = 200) -> list[dict[str, Any]]:
        entries = runtime.audit_logger.list(limit=max(1, min(limit, 1000)))  # newest first
        return [
            {
                "id": entry.id,
                "timestamp": _iso(entry.timestamp),
                "agent": entry.agent,
                "session": entry.session,
                "reference": entry.secret_reference,
                "destination": entry.destination,
                "action": entry.action,
                "result": entry.policy_result,
                "status": entry.status,
                "reason": entry.details.get("reason"),
                "location": entry.details.get("location"),
            }
            for entry in entries
        ]

    if control_token is not None:
        def project_for(cwd: str) -> str | None:
            project = runtime.project_registry.find_for_path(_absolute_folder(cwd))
            return project.id if project else None

        @app.post("/control/login")
        def control_login(payload: LoginRequest) -> dict[str, str]:
            token = auth.issue(_absolute_folder(payload.cwd))
            return {"path": f"/login?t={token}"}

        @app.get("/control/project")
        def control_project(cwd: str) -> dict[str, str | None]:
            return {"id": project_for(cwd)}

        @app.get("/control/secret-exists")
        def control_secret_exists(reference: str, cwd: str) -> dict[str, bool]:
            project_id = project_for(cwd)
            try:
                canonical = normalize_secret_reference(reference)
            except SecretReferenceError as exc:
                raise HTTPException(status_code=422, detail=str(exc)) from exc
            exists = runtime.secret_store.backend.exists(canonical, scopes=ScopeContext(project_id).chain())
            return {"exists": exists}

        @app.get("/control/health")
        def control_health() -> dict[str, Any]:
            return {"ok": True, "presence": presence_status()}

        @app.post("/control/import")
        def control_import(payload: ImportRequest) -> dict[str, Any]:
            """Store values found by `interpose import` and suggest their policies.

            Writing a value needs no approval anywhere (values are write-only and
            replacing one reveals nothing). Policies are only *suggested*: the
            operator applies them in the dashboard, under the usual approval.
            """
            project_id = project_for(payload.cwd)
            scope = project_scope(project_id) if project_id else GLOBAL_SCOPE
            stored, suggested = 0, 0
            for item in payload.items:
                try:
                    reference = normalize_secret_reference(item.reference)
                    runtime.secret_store.store(reference, item.value, scope=scope)
                except (SecretReferenceError, SecretValueError) as exc:
                    raise HTTPException(status_code=422, detail=f"{item.reference}: {exc}") from exc
                stored += 1
                audit_admin("ADMIN_SECRET_IMPORT", reference, scope)
                known = provider_by_id(item.provider) if item.provider else None
                if known is None or not known.brokerable:
                    continue
                if runtime.policy_repository.get_by_secret(reference, scopes=(scope,)) is not None:
                    continue
                suggestion_id = secrets.token_urlsafe(8)
                suggestions[suggestion_id] = {
                    "id": suggestion_id,
                    "scope": scope,
                    "secret": reference,
                    "provider": known.name,
                    "hosts": list(known.hosts),
                    "inject": [{"kind": kind, "name": name} for kind, name in known.inject],
                }
                suggested += 1
            return {"stored": stored, "suggested": suggested, "scope": scope}

    return app


def _control_gate(request: Request, control_token: str | None) -> Response | None:
    """Admit only programmatic callers holding the control token.

    Browsers attach ``Origin`` or ``Sec-Fetch-*`` to the requests a page can make,
    so refusing both keeps a malicious page off these routes even though it
    shares the loopback interface.
    """
    if control_token is None:
        return JSONResponse({"detail": "not found"}, status_code=404)
    if "origin" in request.headers or any(name.startswith("sec-fetch-") for name in request.headers):
        return JSONResponse({"detail": "control routes are not for browsers"}, status_code=403)
    presented = request.headers.get("authorization", "")
    if not hmac.compare_digest(presented.encode(), f"Bearer {control_token}".encode()):
        return JSONResponse({"detail": "invalid control token"}, status_code=401)
    return None
