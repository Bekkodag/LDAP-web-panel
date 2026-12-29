"""AD web-panel: HTTP API va statik interfeys."""
import logging
import secrets
from pathlib import Path

import ldap
from fastapi import Depends, FastAPI, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field

from . import config, kerberos
from .audit import Audit
from .directory import Directory
from .errors import PanelError
from .sessions import LoginLimiter, Session, Sessions

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("adpanel")

settings = config.load()
kerberos.configure(settings)
directory = Directory(settings)
audit = Audit(settings.audit_file)
sessions = Sessions(settings.idle_minutes * 60, settings.max_hours * 3600)
limiter = LoginLimiter(settings.login_attempts)

COOKIE = "__Host-adpanel"
STATIC = Path(__file__).parent / "static"
app = FastAPI(title="AD panel", docs_url=None, redoc_url=None, openapi_url=None)


@app.middleware("http")
async def headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.update({
        "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
                                   "connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
        "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
        "Strict-Transport-Security": "max-age=31536000", "Cache-Control": "no-store",
    })
    return response


def error(message: str, status: int) -> JSONResponse:
    return JSONResponse({"error": message}, status)


@app.exception_handler(PanelError)
def on_panel_error(_, exc: PanelError):
    return error(exc.message, exc.status)


@app.exception_handler(RequestValidationError)
def on_invalid(_, __):
    return error("So'rov maydonlari noto'g'ri to'ldirilgan.", 422)


@app.exception_handler(ldap.LDAPError)
def on_ldap_error(_, exc: ldap.LDAPError):
    log.error("LDAP xatosi: %r", exc)
    return error(*ldap_message(exc))


def ldap_message(exc: ldap.LDAPError) -> tuple[str, int]:
    if isinstance(exc, ldap.INSUFFICIENT_ACCESS):
        return "AD ruxsat bermadi: servis akkauntga bu OU da huquq berilmagan.", 403
    if isinstance(exc, (ldap.SERVER_DOWN, ldap.TIMEOUT, ldap.CONNECT_ERROR)):
        return "DC bilan aloqa uzildi.", 503
    return "AD so'rovni rad etdi. Server logini ko'ring.", 502


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "?"


def current(request: Request) -> Session:
    session = sessions.get(request.cookies.get(COOKIE))
    if session is None:
        raise PanelError("Sessiya tugagan, qayta kiring.", 401)
    return session


def writer(request: Request, session: Session = Depends(current)) -> Session:
    if not secrets.compare_digest(request.headers.get("x-csrf-token", "").encode(), session.csrf.encode()):
        raise PanelError("CSRF tekshiruvidan o'tmadi, sahifani yangilang.", 403)
    return session


class Body(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class LoginBody(BaseModel):
    username: str = Field(min_length=1, max_length=256)
    password: str = Field(max_length=256)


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
            "base_dn": settings.base_dn, "managed_ous": settings.managed_ous,
            "domain": settings.realm.lower(), "upn_suffix": settings.upn_suffix}


@app.post("/api/login")
def login(body: LoginBody, request: Request, response: Response):
    ip, typed = client_ip(request), body.username.strip()
    name = typed.split("\\", 1)[-1]
    if not limiter.reserve(name, ip):
        audit.write(typed, "login", "", "rad etildi", ip, "urinishlar ko'p")
        raise PanelError("Urinishlar ko'p. 15 daqiqadan keyin qayta urining.", 429)
    try:
        with directory.connect() as ad:
            entry = ad.find_login(name)
            sam = entry.get("sAMAccountName") if entry else None
            if not sam or not kerberos.check_password(settings, sam, body.password):
                raise PanelError("Login yoki parol noto'g'ri.", 401)
            limiter.success(name, ip)
            if not ad.is_panel_admin(entry.dn):
                raise PanelError(f"Sizda ruxsat yo'q: {settings.admin_group} guruhiga a'zo emassiz.", 403)
    except PanelError as exc:
        audit.write(typed, "login", "", "rad etildi", ip, exc.message)
        raise
    token, session = sessions.create(username=sam, display_name=entry.get("displayName") or sam, dn=entry.dn)
    audit.write(sam, "login", "", "ok", ip)
    response.set_cookie(COOKIE, token, secure=True, httponly=True, samesite="strict", path="/")
    return me_payload(session)


@app.post("/api/logout")
def logout(request: Request, response: Response, session: Session = Depends(writer)):
    sessions.drop(request.cookies.get(COOKIE))
    audit.write(session.username, "logout", "", "ok", client_ip(request))
    response.delete_cookie(COOKIE, secure=True, httponly=True, samesite="strict", path="/")
    return {"ok": True}


@app.get("/api/me")
def me(session: Session = Depends(current)):
    return me_payload(session)


@app.get("/api/tree")
def tree(dn: str, _: Session = Depends(current)):
    with directory.connect() as ad:
        return ad.tree(dn)


@app.get("/api/objects")
def objects(dn: str, _: Session = Depends(current)):
    with directory.connect() as ad:
        return ad.objects(dn)


@app.get("/api/search")
def search(q: str, _: Session = Depends(current)):
    q = q.strip()
    if not 2 <= len(q) <= 100:
        raise PanelError("Qidiruv uchun kamida 2 belgi yozing.")
    with directory.connect() as ad:
        return ad.find(q)


@app.get("/api/object")
def details(dn: str, session: Session = Depends(current)):
    with directory.connect() as ad:
        return ad.details(dn, session.dn)


@app.get("/api/password-policy")
def policy(_: Session = Depends(current)):
    with directory.connect() as ad:
        return ad.password_policy()


@app.get("/api/audit")
def audit_tail(_: Session = Depends(current)):
    return audit.tail(200)


def change(request: Request, session: Session, action: str, target: str, work):
    """Ruxsatni AD dan qayta tekshiradi, amalni bajaradi va natijani logga yozadi."""
    ip = client_ip(request)
    # Avval niyat yoziladi: log yozilmasa, AD ga tegilmaydi.
    audit.write(session.username, action, target, "boshlandi", ip)
    try:
        with directory.connect() as ad:
            if not ad.is_panel_admin(session.dn):
                sessions.drop(request.cookies.get(COOKIE))
                raise PanelError("Panelga ruxsatingiz olib tashlangan.", 401)
            result = work(ad)
    except PanelError as exc:
        audit.write(session.username, action, target, "xato", ip, exc.message)
        raise
    except ldap.LDAPError as exc:
        audit.write(session.username, action, target, "xato", ip, ldap_message(exc)[0])
        raise
    except Exception:
        audit.write(session.username, action, target, "xato", ip, "ichki xato, server logini ko'ring")
        raise
    audit.write(session.username, action, target, "ok", ip)
    return result


@app.post("/api/users")
def create_user(body: NewUser, request: Request, session: Session = Depends(writer)):
    clean = {k: v.strip() for k, v in body.model_dump(exclude={"password", "must_change"}).items()}
    extra = {k: clean[k] for k in ("mail", "title", "department", "description")}
    return change(request, session, "user yaratish", f"{clean['login']} ({clean['ou']})", lambda ad: ad.create_user(
        clean["ou"], clean["first_name"], clean["last_name"], clean["login"], body.password, body.must_change, extra))


@app.post("/api/users/disable")
def disable_user(body: DnBody, request: Request, session: Session = Depends(writer)):
    return change(request, session, "disable", body.dn, lambda ad: ad.set_disabled(body.dn, True, session.dn))


@app.post("/api/users/enable")
def enable_user(body: DnBody, request: Request, session: Session = Depends(writer)):
    return change(request, session, "enable", body.dn, lambda ad: ad.set_disabled(body.dn, False, session.dn))


@app.get("/healthz")
def healthz():
    return {"ok": True}


@app.get("/")
def index():
    return FileResponse(STATIC / "index.html")


app.mount("/static", StaticFiles(directory=STATIC), name="static")
