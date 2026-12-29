"""AD web-panel: HTTP API va statik interfeys."""
import ipaddress
import secrets
import time
from pathlib import Path
from typing import Annotated

import ldap
from fastapi import Depends, FastAPI, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field
from starlette.exceptions import HTTPException

from . import api, core, setup, totp
from .apps import SCOPES, App
from .core import apps, audit, audited, client_ip, ldap_problem, log, sessions, verify_login
from .directory import is_within
from .errors import ENGLISH, PanelError
from .sessions import Session

COOKIE = "__Host-adpanel"
STATIC = Path(__file__).parent / "static"
VERSION = "1.5.0"
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; "
       "form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
# Swagger UI sahifaga inline style qo'yadi, shuning uchun faqat /docs da yumshatilgan
DOCS_CSP = CSP.replace("style-src 'self'", "style-src 'self' 'unsafe-inline'").replace("img-src 'self'", "img-src 'self' data:")

app = FastAPI(
    title="AD middleware API", version=VERSION, docs_url=None, redoc_url=None, openapi_url="/api/v1/openapi.json",
    description="Manage Active Directory users from your own system. Send the application's API key as "
                "`Authorization: Bearer adp_...`. Call it from your backend only, never from a browser or mobile app.")
app.include_router(api.router)
app.include_router(setup.router)


@app.middleware("http")
async def headers(request: Request, call_next):
    path = request.url.path
    if core.settings is None and path.startswith("/api/") and not path.startswith(("/api/setup/", "/api/v1/openapi.json")):
        response = failure(request, PanelError("Panel hali sozlanmagan yoki qulflangan.", 503, "not_ready"))
    else:
        response = await call_next(request)
    response.headers.update({
        "Content-Security-Policy": DOCS_CSP if path == "/docs" else CSP,
        "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
        "Strict-Transport-Security": "max-age=31536000", "Cache-Control": "no-store",
    })
    return response


def failure(request: Request, exc: PanelError, fields: list[str] | None = None) -> JSONResponse:
    """Panelga o'zbekcha matn, /api/v1 ga barqaror kod va inglizcha matn."""
    if not request.url.path.startswith("/api/v1/"):
        return JSONResponse({"error": exc.message}, exc.status)
    body = {"code": exc.code, "message": ENGLISH[exc.code]} | ({"fields": fields} if fields else {})
    headers = {401: {"WWW-Authenticate": "Bearer"}, 429: {"Retry-After": "900" if exc.code == "too_many_attempts" else "60"}}
    return JSONResponse({"error": body}, exc.status, headers.get(exc.status))


@app.exception_handler(PanelError)
def on_panel_error(request: Request, exc: PanelError):
    return failure(request, exc)


@app.exception_handler(RequestValidationError)
def on_invalid(request: Request, exc: RequestValidationError):
    # Faqat maydon nomlari qaytadi: qiymatlar ichida parol bo'lishi mumkin
    fields = sorted({".".join(str(p) for p in e["loc"][1:]) or str(e["loc"][0]) for e in exc.errors()})
    status = 400 if request.url.path.startswith("/api/v1/") else 422
    return failure(request, PanelError("So'rov maydonlari noto'g'ri to'ldirilgan.", status), fields)


@app.exception_handler(HTTPException)
def on_http_error(request: Request, exc: HTTPException):
    code = "not_found" if exc.status_code == 404 else "invalid_request"
    return failure(request, PanelError(str(exc.detail), exc.status_code, code))


@app.exception_handler(ldap.LDAPError)
def on_ldap_error(request: Request, exc: ldap.LDAPError):
    log.error("LDAP xatosi: %r", exc)
    return failure(request, ldap_problem(exc))


@app.exception_handler(Exception)
def on_crash(request: Request, _: Exception):
    return failure(request, PanelError("Ichki xato. Server logini ko'ring.", 500, "internal_error"))


ROLE_CHECK_SECONDS = 60


def signed_in(request: Request) -> Session:
    """Sessiya. Rol har daqiqada AD dan qayta o'qiladi: guruhdan chiqarilgan odam panelda qolib ketmasin."""
    token = request.cookies.get(COOKIE)
    session = sessions.get(token)
    if session is None:
        raise PanelError("Sessiya tugagan, qayta kiring.", 401, "unauthorized")
    if time.monotonic() - session.role_checked > ROLE_CHECK_SECONDS:
        with core.directory.connect() as ad:
            role = ad.role(session.dn)
        if role is None:
            sessions.drop(token)
            raise PanelError("Panelga ruxsatingiz olib tashlangan.", 401)
        session.role, session.role_checked = role, time.monotonic()
        session.needs_totp = totp_required(role) and session.guid not in core.totp.enabled()
    return session


def current(session: Session = Depends(signed_in)) -> Session:
    if session.needs_totp:
        raise PanelError("Avval TOTP ni yoqing.", 403)
    return session


def check_csrf(request: Request, session: Session) -> Session:
    if not secrets.compare_digest(request.headers.get("x-csrf-token", "").encode(), session.csrf.encode()):
        raise PanelError("CSRF tekshiruvidan o'tmadi, sahifani yangilang.", 403)
    return session


def self_writer(request: Request, session: Session = Depends(signed_in)) -> Session:
    """O'z sessiyasi va TOTP sini o'zgartirish: hamma rolga mumkin."""
    return check_csrf(request, session)


def superadmin(session: Session = Depends(current)) -> Session:
    if session.role != "superadmin":
        raise PanelError("Bu amal faqat superadmin uchun.", 403)
    return session


def writer(request: Request, session: Session = Depends(superadmin)) -> Session:
    return check_csrf(request, session)


def totp_required(role: str) -> bool:
    return core.settings.totp == "all" or (core.settings.totp == "admins" and role == "superadmin")


class Body(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class LoginBody(BaseModel):
    username: str = Field(min_length=1, max_length=256)
    password: str = Field(max_length=256)
    code: str = Field("", max_length=20)


class DnBody(Body):
    dn: str = Field(min_length=3, max_length=2048)


TEXT = r"^[^\x00-\x1f\x7f]*$"


class NewUser(BaseModel):
    model_config = ConfigDict(extra="forbid")
    ou: str = Field(min_length=3, max_length=2048)
    first_name: str = Field(max_length=64, pattern=TEXT)
    last_name: str = Field("", max_length=64, pattern=TEXT)
    login: str = Field(max_length=20)
    password: str = Field(max_length=127)
    must_change: bool = True
    mail: str = Field("", max_length=256, pattern=TEXT)
    title: str = Field("", max_length=128, pattern=TEXT)
    department: str = Field("", max_length=64, pattern=TEXT)
    description: str = Field("", max_length=1024, pattern=TEXT)


def me_payload(session: Session) -> dict:
    return {"username": session.username, "display_name": session.display_name, "csrf": session.csrf,
            "base_dn": core.settings.base_dn, "managed_ous": core.settings.managed_ous,
            "domain": core.settings.realm.lower(), "upn_suffix": core.settings.upn_suffix,
            "read_only": core.settings.read_only, "role": session.role,
            "needs_totp": session.needs_totp, "totp_enabled": session.guid in core.totp.enabled(),
            "totp_required": totp_required(session.role)}


def check_code(guid: str, code: str) -> None:
    if not core.limiter.reserve("totp", guid, 5):
        raise PanelError("Kod ko'p marta xato kiritildi. 15 daqiqadan keyin qayta urining.", 429, "too_many_attempts")
    if not core.totp.verify(guid, code):
        raise PanelError("TOTP kodi noto'g'ri yoki ishlatib bo'lingan. Yangi kodni kiriting.", 401)
    core.limiter.forget("totp", guid)


@app.post("/api/login", include_in_schema=False)
def login(body: LoginBody, request: Request, response: Response):
    ip, typed = client_ip(request), body.username.strip()
    try:
        with core.directory.connect() as ad:
            entry = verify_login(ad, typed, body.password, f"ip:{ip}", 30)
            if entry is None:
                raise PanelError("Login yoki parol noto'g'ri.", 401)
            role = ad.role(entry.dn)
            if role is None:
                raise PanelError("Sizda panelga kirish ruxsati yo'q. Superadmin sizga Sozlamalar da ruxsat berishi kerak.", 403)
        enabled = entry.guid in core.totp.enabled()
        if enabled and not body.code.strip():
            return {"code_required": True}
        if enabled:
            check_code(entry.guid, body.code)
    except PanelError as exc:
        audit.write(typed, "login", "", "rad etildi", ip, exc.message)
        raise
    sam = entry.get("sAMAccountName")
    token, session = sessions.create(username=sam, display_name=entry.get("displayName") or sam, dn=entry.dn,
                                     guid=entry.guid, role=role, needs_totp=totp_required(role) and not enabled)
    audit.write(sam, "login", "", "ok", ip)
    response.set_cookie(COOKIE, token, secure=True, httponly=True, samesite="strict", path="/")
    return me_payload(session)


@app.post("/api/logout", include_in_schema=False)
def logout(request: Request, response: Response, session: Session = Depends(self_writer)):
    sessions.drop(request.cookies.get(COOKIE))
    audit.write(session.username, "logout", "", "ok", client_ip(request))
    response.delete_cookie(COOKIE, secure=True, httponly=True, samesite="strict", path="/")
    return {"ok": True}


@app.get("/api/me", include_in_schema=False)
def me(session: Session = Depends(signed_in)):
    return me_payload(session)


# --- TOTP: har kim o'zinikini boshqaradi ---

class CodeBody(Body):
    code: str = Field(min_length=6, max_length=20)


@app.post("/api/totp/start", include_in_schema=False)
def totp_start(session: Session = Depends(self_writer)):
    if session.guid in core.totp.enabled():
        raise PanelError("TOTP allaqachon yoqilgan.", 409, "conflict")
    session.new_secret = secrets.token_bytes(20)
    return totp.enrollment(session.new_secret, session.username, core.settings.realm.lower())


@app.post("/api/totp/enable", include_in_schema=False)
def totp_enable(body: CodeBody, request: Request, session: Session = Depends(self_writer)):
    if not session.new_secret or session.guid in core.totp.enabled():
        raise PanelError("TOTP ni yoqishni qaytadan boshlang.", 409, "conflict")
    if not core.totp.enable(session.guid, session.username, session.new_secret, body.code):
        raise PanelError("Kod mos kelmadi. Telefon vaqti to'g'ri ekanini tekshiring.")
    session.new_secret, session.needs_totp = b"", False
    audit.write(session.username, "TOTP yoqish", session.dn, "ok", client_ip(request))
    return me_payload(session)


@app.post("/api/totp/disable", include_in_schema=False)
def totp_disable(body: CodeBody, request: Request, session: Session = Depends(self_writer)):
    if totp_required(session.role):
        raise PanelError("Sozlamalarda TOTP majburiy qilingan, uni o'chirib bo'lmaydi.", 403)
    try:
        check_code(session.guid, body.code)
    except PanelError as exc:  # 401 brauzerda sessiya tugadi degani
        raise PanelError(exc.message, 429 if exc.status == 429 else 400, exc.code) from None
    core.totp.remove(session.guid)
    audit.write(session.username, "TOTP o'chirish", session.dn, "ok", client_ip(request))
    return me_payload(session)


@app.get("/api/tree", include_in_schema=False)
def tree(system: bool = False, _: Session = Depends(current)):
    with core.directory.connect() as ad:
        return ad.tree(system)


@app.get("/api/objects", include_in_schema=False)
def objects(dn: str, _: Session = Depends(current)):
    with core.directory.connect() as ad:
        return ad.objects(dn)


@app.get("/api/search", include_in_schema=False)
def search(q: str, _: Session = Depends(current)):
    q = q.strip()
    if not 2 <= len(q) <= 100:
        raise PanelError("Qidiruv uchun kamida 2 belgi yozing.")
    with core.directory.connect() as ad:
        return ad.find(q)


@app.get("/api/object", include_in_schema=False)
def details(dn: str, session: Session = Depends(current)):
    with core.directory.connect() as ad:
        return ad.details(dn, session.dn)


@app.get("/api/password-policy", include_in_schema=False)
def policy(_: Session = Depends(current)):
    with core.directory.connect() as ad:
        return ad.password_policy()


@app.get("/api/audit", include_in_schema=False)
def audit_tail(_: Session = Depends(current)):
    return audit.tail(200)


def change(request: Request, session: Session, action: str, target: str, work):
    """Ruxsatni AD dan qayta tekshiradi, keyin amalni jurnal bilan bajaradi."""
    def checked(ad):
        if ad.role(session.dn) != "superadmin":
            sessions.drop(request.cookies.get(COOKIE))
            raise PanelError("Panelga ruxsatingiz olib tashlangan.", 401)
        return work(ad)
    return audited(session.username, action, target, client_ip(request), checked)


@app.post("/api/users", include_in_schema=False)
def create_user(body: NewUser, request: Request, session: Session = Depends(writer)):
    clean = {k: v.strip() for k, v in body.model_dump(exclude={"password", "must_change"}).items()}
    extra = {k: clean[k] for k in ("mail", "title", "department", "description")}
    return change(request, session, "user yaratish", f"{clean['login']} ({clean['ou']})", lambda ad: ad.create_user(
        clean["ou"], clean["first_name"], clean["last_name"], clean["login"], body.password, body.must_change, extra).summary())


@app.post("/api/users/disable", include_in_schema=False)
def disable_user(body: DnBody, request: Request, session: Session = Depends(writer)):
    return change(request, session, "disable", body.dn, lambda ad: ad.set_disabled(body.dn, True, session.dn).summary())


@app.post("/api/users/enable", include_in_schema=False)
def enable_user(body: DnBody, request: Request, session: Session = Depends(writer)):
    return change(request, session, "enable", body.dn, lambda ad: ad.set_disabled(body.dn, False, session.dn).summary())


# --- Panelga kira oladiganlar ---

@app.get("/api/panel-users", include_in_schema=False)
def panel_users(_: Session = Depends(superadmin)):
    with core.directory.connect() as ad:
        users = ad.panel_users()
        access = [{"name": e.get("name"), "dn": e.dn, "kind": e.kind, "role": role}
                  for role in ("superadmin", "viewer") for e in ad.access(role)]
    enabled = core.totp.enabled()
    return {"access": access,
            "items": [{k: v for k, v in u.items() if k != "guid"} | {"totp": u["guid"] in enabled} for u in users]}


@app.post("/api/panel-users/totp-reset", include_in_schema=False)
def totp_reset(body: DnBody, request: Request, session: Session = Depends(writer)):
    if body.dn.lower() == session.dn.lower():
        raise PanelError("O'zingiznikini TOTP oynasida o'chiring.", 403)

    def work(ad):
        guid = ad.read(body.dn, ["objectGUID"]).guid
        core.totp.remove(guid)
        sessions.drop_user(guid)
    change(request, session, "TOTP ni tiklash", body.dn, work)
    return {"ok": True}


# --- API ilovalari (superadminlar boshqaradi) ---

class NewApp(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    name: str = Field(min_length=2, max_length=60, pattern=TEXT)
    scopes: list[str] = Field(min_length=1, max_length=len(SCOPES))
    ous: list[Annotated[str, Field(max_length=2048)]] = Field(min_length=1, max_length=50)
    networks: list[Annotated[str, Field(max_length=50)]] = Field([], max_length=50)
    expires_days: int | None = Field(None, ge=1, le=3650)


def app_view(a: App) -> dict:
    return {"id": a.id, "name": a.name, "scopes": a.scopes, "ous": a.ous, "networks": a.networks, "active": a.active,
            "revoked": bool(a.revoked_at), "created_at": a.created_at, "created_by": a.created_by,
            "expires_at": a.expires_at, "last_used_at": a.last_used_at}


@app.get("/api/apps", include_in_schema=False)
def list_apps(_: Session = Depends(superadmin)):
    return {"scopes": SCOPES, "items": [app_view(a) for a in apps.list()]}


@app.post("/api/apps", include_in_schema=False)
def create_app(body: NewApp, request: Request, session: Session = Depends(writer)):
    if unknown := set(body.scopes) - set(SCOPES):
        raise PanelError(f"Noma'lum huquq: {', '.join(sorted(unknown))}")
    networks = []
    for text in body.networks:
        try:
            networks.append(str(ipaddress.ip_network(text, strict=False)))
        except ValueError:
            raise PanelError(f"IP yoki tarmoq noto'g'ri: {text}") from None
    for ou in body.ous:
        if not any(is_within(ou, m) for m in core.settings.managed_ous):
            raise PanelError(f"Bu OU ni panel boshqarmaydi: {ou}", 403, "ou_not_allowed")

    def work(ad):
        for ou in body.ous:
            if ad.read(ou, ["objectClass"]).kind not in ("ou", "container"):
                raise PanelError(f"Bu OU emas: {ou}")
        return apps.create(body.name, sorted(set(body.scopes)), body.ous, networks, body.expires_days, session.username)
    created, key = change(request, session, "ilova yaratish", f"{body.name}: {', '.join(sorted(set(body.scopes)))}", work)
    return {"app": app_view(created), "key": key}


@app.post("/api/apps/{app_id}/rotate", include_in_schema=False)
def rotate_app(app_id: str, request: Request, session: Session = Depends(writer)):
    name = apps.get(app_id).name
    return {"key": change(request, session, "ilova kalitini almashtirish", name, lambda _: apps.rotate(app_id))}


@app.post("/api/apps/{app_id}/revoke", include_in_schema=False)
def revoke_app(app_id: str, request: Request, session: Session = Depends(writer)):
    name = apps.get(app_id).name
    change(request, session, "ilovani o'chirish", name, lambda _: apps.revoke(app_id))
    return {"ok": True}


@app.get("/healthz", include_in_schema=False)
def healthz():
    return {"ok": True, "state": core.state()}


@app.get("/docs", include_in_schema=False)
def docs():
    return FileResponse(STATIC / "docs.html")


@app.get("/setup", include_in_schema=False)
def setup_page():
    return FileResponse(STATIC / "setup.html")


@app.get("/", include_in_schema=False)
def index():
    return FileResponse(STATIC / "index.html")


app.mount("/static", StaticFiles(directory=STATIC), name="static")
