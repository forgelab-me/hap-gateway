"""HTTP API.

Authentication (see ``auth.py``): ``Authorization: Bearer <bootstrap token | hapgw_ API key>`` for programs,
or the HttpOnly session cookie set by ``POST /v1/auth/login`` for the UI. Every route checks a scope;
``/healthz``, ``/v1/auth/status``, ``/v1/auth/login`` and ``/v1/auth/setup`` are the only open ones.
"""
from __future__ import annotations

import asyncio
import hmac
import json
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, FastAPI, Query, Request, Response
from fastapi.responses import JSONResponse, RedirectResponse, StreamingResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import __version__
from .auth import (
    BOOTSTRAP,
    KEY_PREFIX,
    ROLE_SCOPES,
    SCOPE_DESCRIPTIONS,
    SESSION_IDLE_SECONDS,
    AuthStore,
    Principal,
    RateLimiter,
    now,
)
from .errors import BadRequest, Conflict, Forbidden, GatewayError, InvalidCredentials, NotFound
from .gateway import Gateway

KEEPALIVE_SECONDS = 15.0
SESSION_COOKIE = "hapgw_session"
CSRF_HEADER, CSRF_VALUE = "x-requested-with", "hap-gateway"
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
UI_DIR = Path(__file__).parent / "ui"
UI_CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
    "img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)


class Unauthorized(Exception):
    """No valid credential: rendered as a 401 with a WWW-Authenticate header."""


# ------------------------------------------------------------------------------------ requests


class PairRequest(BaseModel):
    device_id: str = Field(description="Accessory id as shown by GET /v1/discovery (XX:XX:XX:XX:XX:XX).")
    setup_code: str = Field(description="8-digit setup code of the accessory (dashes optional).")
    alias: str = Field(description="Local name for this pairing: [a-z0-9][a-z0-9_-]{0,31}.")


class WriteRequest(BaseModel):
    value: Any = Field(description="New value, in the characteristic's own format and unit.")


class LoginRequest(BaseModel):
    username: str
    password: str


class SetupRequest(LoginRequest):
    token: str = Field(description="The bootstrap token (HAPGW_TOKEN or <data>/api-token): proves you own the host.")


class PasswordRequest(BaseModel):
    current_password: str
    new_password: str


class NewUser(LoginRequest):
    role: str = "operator"


class UserPatch(BaseModel):
    role: str | None = None
    password: str | None = None
    disabled: bool | None = None


class NewKey(BaseModel):
    name: str
    scopes: list[str]
    pairings: list[str] | None = Field(None, description="Only these pairings (aliases). Omit for all.")
    expires_in_days: int | None = Field(None, ge=1, le=3650, description="Omit for a key that never expires.")


def _times(view: dict[str, Any]) -> dict[str, Any]:
    """Epoch seconds -> ISO 8601 for every ``*_at`` field."""
    return {
        k: (datetime.fromtimestamp(v, timezone.utc).isoformat(timespec="seconds") if k.endswith("_at") and v else v)
        for k, v in view.items()
    }


# ---------------------------------------------------------------------------------------- app


def create_app(gateway: Gateway, token: str, manage_lifecycle: bool = False, auth: AuthStore | None = None) -> FastAPI:
    """``token`` is the bootstrap token. ``auth`` defaults to an in-memory store (tests, demos)."""
    if not token:
        raise ValueError("a non-empty bootstrap token is required")
    auth = auth or AuthStore(":memory:")
    login_limiter = RateLimiter(5, 300)  # failures per username
    ip_limiter = RateLimiter(30, 300)  # failures per client address

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        if manage_lifecycle:
            await gateway.start()
        try:
            yield
        finally:
            if manage_lifecycle:
                await gateway.stop()

    app = FastAPI(
        title="hap-gateway",
        version=__version__,
        description="Headless HomeKit (HAP over IP) controller: pair accessories, read, write, stream changes.",
        lifespan=lifespan,
    )
    bearer = HTTPBearer(auto_error=False, description="Bootstrap token or a `hapgw_...` API key.")

    # -- credentials -> principal

    def resolve(request: Request, creds: HTTPAuthorizationCredentials | None) -> Principal:
        if creds is not None:  # an explicit Authorization header always wins over a cookie
            supplied = creds.credentials
            if hmac.compare_digest(supplied.encode(), token.encode()):
                return BOOTSTRAP
            principal = auth.resolve_key(supplied) if supplied.startswith(KEY_PREFIX) else None
            if principal:
                return principal
            raise Unauthorized()
        cookie = request.cookies.get(SESSION_COOKIE)
        principal = auth.resolve_session(cookie) if cookie else None
        if principal is None:
            raise Unauthorized()
        # Cookie auth is ambient, so unsafe requests must prove they come from our own page: a custom
        # header cannot be sent cross-site without a CORS preflight, which we never grant.
        if request.method not in SAFE_METHODS and request.headers.get(CSRF_HEADER) != CSRF_VALUE:
            raise Forbidden(f"cookie-authenticated requests that change state need the header {CSRF_HEADER}: {CSRF_VALUE}")
        return principal

    async def principal_dep(request: Request, creds: HTTPAuthorizationCredentials | None = Depends(bearer)) -> Principal:
        return resolve(request, creds)

    def need(scope: str):
        async def dep(p: Principal = Depends(principal_dep)) -> Principal:
            if not p.can(scope):
                raise Forbidden(f"this credential lacks the '{scope}' scope")
            return p

        return dep

    def allow(p: Principal, alias: str) -> None:
        if not p.allows(alias):  # 404 rather than 403: a restricted key must not learn other aliases exist
            raise NotFound(f"no pairing named {alias!r}")

    def client_ip(request: Request) -> str:
        return request.client.host if request.client else "unknown"

    def start_session(request: Request, response: Response, user_id: int) -> None:
        response.set_cookie(
            SESSION_COOKIE, auth.create_session(user_id), max_age=SESSION_IDLE_SECONDS, httponly=True,
            samesite="strict", secure=request.url.scheme == "https", path="/",
        )

    # -- errors, health, UI

    @app.exception_handler(GatewayError)
    async def _gateway_error(_request: Request, exc: GatewayError) -> JSONResponse:
        return JSONResponse({"error": {"code": exc.code, "message": exc.message}}, status_code=exc.status)

    @app.exception_handler(Unauthorized)
    async def _unauthorized(_request: Request, _exc: Unauthorized) -> JSONResponse:
        return JSONResponse(
            {"error": {"code": "unauthorized", "message": "missing or invalid credentials"}},
            status_code=401,
            headers={"WWW-Authenticate": "Bearer"},
        )

    @app.get("/healthz", tags=["meta"])
    async def healthz() -> dict[str, str]:
        return {"status": "ok"}

    # Admin UI: static files only (no data, nothing secret). The page signs in through /v1/auth. A strict CSP
    # means a hostile device name cannot run script even if the page had an injection bug.
    @app.middleware("http")
    async def ui_security_headers(request: Request, call_next):
        response = await call_next(request)
        if request.url.path.startswith("/ui"):
            response.headers["Content-Security-Policy"] = UI_CSP
            response.headers["X-Content-Type-Options"] = "nosniff"
            response.headers["Referrer-Policy"] = "no-referrer"
            response.headers["Cache-Control"] = "no-cache"
        return response

    @app.get("/", include_in_schema=False)
    async def root() -> RedirectResponse:
        return RedirectResponse("/ui/")

    app.mount("/ui", StaticFiles(directory=UI_DIR, html=True), name="ui")

    # ------------------------------------------------------------------------------- /v1/auth

    sign_in = APIRouter(prefix="/v1/auth", tags=["auth"])

    @sign_in.get("/status")
    async def auth_status() -> dict[str, Any]:
        """Open: tells the UI whether to show the first-run setup or the sign-in form."""
        return {"setup_required": not auth.has_users(), "version": __version__}

    @sign_in.post("/setup", status_code=201)
    async def setup(body: SetupRequest, request: Request, response: Response) -> dict[str, Any]:
        """Create the first administrator. Only while no account exists, and only with the bootstrap token."""
        ip = f"ip:{client_ip(request)}"
        ip_limiter.check(ip)
        if auth.has_users():
            raise Conflict("setup was already done: sign in, or ask an administrator for an account")
        if not hmac.compare_digest(body.token.encode(), token.encode()):
            ip_limiter.hit(ip)
            raise InvalidCredentials("the bootstrap token is wrong")
        user = auth.create_user(body.username, body.password, "admin")
        auth.record_login(user["id"])
        start_session(request, response, user["id"])
        return _times(auth.get_user(user["id"]))

    @sign_in.post("/login")
    async def login(body: LoginRequest, request: Request, response: Response) -> dict[str, Any]:
        ip, who = f"ip:{client_ip(request)}", f"user:{body.username.strip().lower()}"
        ip_limiter.check(ip)
        login_limiter.check(who)
        try:
            user = auth.verify_login(body.username, body.password)
        except InvalidCredentials:
            ip_limiter.hit(ip)
            login_limiter.hit(who)
            raise
        login_limiter.reset(who)
        start_session(request, response, user["id"])
        return _times(user)

    @sign_in.post("/logout", status_code=204)
    async def logout(request: Request, response: Response) -> None:
        cookie = request.cookies.get(SESSION_COOKIE)
        if cookie:
            auth.delete_session(cookie)
        response.delete_cookie(SESSION_COOKIE, path="/")

    @sign_in.get("/me")
    async def me(p: Principal = Depends(principal_dep)) -> dict[str, Any]:
        """Who the presented credential is, and what it can do."""
        return p.view()

    @sign_in.post("/password", status_code=204)
    async def change_password(body: PasswordRequest, request: Request, p: Principal = Depends(principal_dep)) -> None:
        if p.kind != "user" or p.user_id is None:
            raise Forbidden("only a signed-in user account has a password")
        if not auth.check_password(p.user_id, body.current_password):
            raise InvalidCredentials("the current password is wrong")
        auth.update_user(p.user_id, password=body.new_password, keep_session=request.cookies.get(SESSION_COOKIE))

    @sign_in.get("/scopes")
    async def scopes(_p: Principal = Depends(principal_dep)) -> dict[str, Any]:
        return {
            "scopes": [{"name": n, "description": d} for n, d in SCOPE_DESCRIPTIONS.items()],
            "roles": {r: sorted(s) for r, s in ROLE_SCOPES.items()},
        }

    app.include_router(sign_in)

    # ----------------------------------------------------------------------- /v1/users, /v1/keys

    admin = APIRouter(prefix="/v1", tags=["administration"])

    @admin.get("/users")
    async def list_users(_p: Principal = Depends(need("admin"))) -> list[dict[str, Any]]:
        return [_times(u) for u in auth.list_users()]

    @admin.post("/users", status_code=201)
    async def create_user(body: NewUser, _p: Principal = Depends(need("admin"))) -> dict[str, Any]:
        return _times(auth.create_user(body.username, body.password, body.role))

    @admin.patch("/users/{user_id}")
    async def patch_user(user_id: int, body: UserPatch, p: Principal = Depends(need("admin"))) -> dict[str, Any]:
        if p.user_id == user_id and body.disabled:
            raise BadRequest("you cannot disable your own account")
        return _times(auth.update_user(user_id, role=body.role, password=body.password, disabled=body.disabled))

    @admin.delete("/users/{user_id}", status_code=204)
    async def delete_user(user_id: int, p: Principal = Depends(need("admin"))) -> None:
        if p.user_id == user_id:
            raise BadRequest("you cannot delete your own account")
        auth.delete_user(user_id)

    @admin.get("/keys")
    async def list_keys(_p: Principal = Depends(need("admin"))) -> list[dict[str, Any]]:
        return [_times(k) for k in auth.list_keys()]

    @admin.post("/keys", status_code=201)
    async def create_key(body: NewKey, p: Principal = Depends(need("admin"))) -> dict[str, Any]:
        """Create an API key. The secret is in the response **once** and cannot be retrieved later."""
        expires = now() + body.expires_in_days * 86400 if body.expires_in_days else None
        view, secret = auth.create_key(body.name, body.scopes, body.pairings, expires, p.name)
        return {**_times(view), "key": secret}

    @admin.delete("/keys/{key_id}", status_code=204)
    async def revoke_key(key_id: str, _p: Principal = Depends(need("admin"))) -> None:
        auth.revoke_key(key_id)

    app.include_router(admin)

    # ------------------------------------------------------------------- gateway: /v1/...

    v1 = APIRouter(prefix="/v1")

    def char_view(alias: str, aid: int, ch: dict[str, Any]) -> dict[str, Any]:
        return {"pairing": alias, "aid": aid, **ch}

    @v1.get("/discovery", tags=["discovery"])
    async def discovery(p: Principal = Depends(need("pairings:read"))) -> list[dict[str, Any]]:
        """HomeKit accessories currently announced on the LAN, including ones paired elsewhere."""
        return [{**d, "pairing": d["pairing"] if d["pairing"] and p.allows(d["pairing"]) else None} for d in gateway.discovered()]

    @v1.get("/pairings", tags=["pairings"])
    async def list_pairings(p: Principal = Depends(need("pairings:read"))) -> list[dict[str, Any]]:
        return [s for s in gateway.pairings() if p.allows(s["alias"])]

    @v1.post("/pairings", status_code=201, tags=["pairings"])
    async def create_pairing(body: PairRequest, p: Principal = Depends(need("pairings:manage"))) -> dict[str, Any]:
        """Pair with an accessory that is not paired to another controller. Can take up to ~40 s."""
        if p.pairings is not None:
            raise Forbidden("a credential restricted to some pairings cannot create new ones")
        return await gateway.pair(body.device_id, body.setup_code, body.alias)

    @v1.get("/pairings/{alias}", tags=["pairings"])
    async def get_pairing(alias: str, p: Principal = Depends(need("pairings:read"))) -> dict[str, Any]:
        allow(p, alias)
        return gateway.session(alias).summary()

    @v1.delete("/pairings/{alias}", status_code=204, tags=["pairings"])
    async def delete_pairing(alias: str, force: bool = False, p: Principal = Depends(need("pairings:manage"))) -> None:
        """Remove the pairing on the accessory and forget it. ``force`` forgets it locally even if the
        accessory cannot be reached (it then stays paired to keys nobody holds: reset it by hand)."""
        allow(p, alias)
        await gateway.unpair(alias, force=force)

    @v1.get("/accessories", tags=["accessories"])
    async def accessories(
        pairing: str | None = Query(None, description="Only this pairing."),
        p: Principal = Depends(need("accessories:read")),
    ) -> list[dict[str, Any]]:
        """Accessory trees (services and characteristics) with the last known values."""
        if pairing:
            allow(p, pairing)
        return [a for a in gateway.accessories(pairing) if p.allows(a["pairing"])]

    @v1.get("/pairings/{alias}/accessories/{aid}/characteristics/{iid}", tags=["accessories"])
    async def read_characteristic(
        alias: str, aid: int, iid: int, live: bool = False, p: Principal = Depends(need("accessories:read"))
    ) -> dict[str, Any]:
        """Last known value, or ``live=true`` to ask the accessory right now."""
        allow(p, alias)
        ch = await gateway.read(alias, aid, iid) if live else gateway.get_characteristic(alias, aid, iid)
        return char_view(alias, aid, ch)

    @v1.put("/pairings/{alias}/accessories/{aid}/characteristics/{iid}", tags=["accessories"])
    async def write_characteristic(
        alias: str, aid: int, iid: int, body: WriteRequest, p: Principal = Depends(need("accessories:write"))
    ) -> dict[str, Any]:
        allow(p, alias)
        ch = await gateway.write(alias, aid, iid, body.value)
        return char_view(alias, aid, ch)

    @v1.get("/events", tags=["events"], response_class=StreamingResponse)
    async def events(
        request: Request, pairing: str | None = Query(None), p: Principal = Depends(need("accessories:read"))
    ) -> StreamingResponse:
        """Server-sent events: one ``characteristic`` event per value change, ``: ping`` keepalives."""
        if pairing:
            allow(p, pairing)
            gateway.session(pairing)  # 404 early for an unknown pairing

        async def stream():
            queue = gateway.subscribe()
            try:
                yield f"event: hello\ndata: {json.dumps({'version': __version__})}\n\n"
                while True:
                    try:
                        event = await asyncio.wait_for(queue.get(), KEEPALIVE_SECONDS)
                    except asyncio.TimeoutError:
                        if await request.is_disconnected():
                            return
                        yield ": ping\n\n"
                        continue
                    if (pairing and event["pairing"] != pairing) or not p.allows(event["pairing"]):
                        continue
                    yield f"event: characteristic\ndata: {json.dumps(event)}\n\n"
            finally:
                gateway.unsubscribe(queue)

        return StreamingResponse(
            stream(), media_type="text/event-stream", headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"}
        )

    app.include_router(v1)
    return app
