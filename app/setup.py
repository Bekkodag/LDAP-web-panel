"""Sozlash sahifasi (/setup) uchun so'rovlar.

Birinchi marta server logidagi bir martalik kod bilan, keyin master-parol bilan ochiladi. AD login ataylab
ishlatilmaydi: sozlama xato bo'lib AD ga ulanib bo'lmasa ham, uni shu yerdan tuzatish mumkin bo'lishi kerak.
"""
import base64
import binascii
import secrets
import threading
import time
from typing import Literal

from fastapi import APIRouter, Request
from pydantic import BaseModel, ConfigDict, Field

from . import check, config, core
from .errors import PanelError
from .vault import WrongPassword

router = APIRouter(prefix="/api/setup", include_in_schema=False)
EDIT_SECONDS = 15 * 60
_lock = threading.Lock()  # Argon2 har safar 64 MB xotira oladi: bittadan ortiq parallel ishlamasin
_edit = {"token": "", "until": 0.0, "password": "", "content": {}}


class Chosen(BaseModel):
    """Daraxtdan tanlangan OU, guruh yoki user. Tanib olish guid bo'yicha, qolgani ko'rsatish uchun."""
    model_config = ConfigDict(extra="forbid")
    guid: str = Field(pattern=r"^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$")
    kind: Literal["ou", "container", "group", "user"]
    name: str = Field(max_length=256)
    dn: str = Field(max_length=2048)


class Connect(BaseModel):
    """AD ga ulanish uchun yetarli maydonlar."""
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    auth: Literal["keytab", "password"] = "keytab"
    domain: str = Field(max_length=253)
    dc_hosts: list[str] = Field(max_length=20)
    service_user: str = Field("", max_length=256)


class Browse(BaseModel):
    model_config = ConfigDict(extra="forbid")
    code: str = Field("", max_length=100)
    values: Connect
    keytab: str | None = Field(None, max_length=200_000)
    service_password: str | None = Field(None, max_length=256)
    dn: str | None = Field(None, max_length=2048)
    text: str | None = Field(None, min_length=2, max_length=100)


class Values(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    auth: Literal["keytab", "password"] = "keytab"
    service_user: str = Field("", max_length=256)
    domain: str = Field(max_length=253)
    dc_hosts: list[str] = Field(max_length=20)
    panel_host: str = Field(max_length=253)
    admin_group: str = Field(max_length=256)
    viewer_group: str = Field("AD-Panel-Viewers", max_length=256)
    admins: list[Chosen] = Field([], max_length=100)
    viewers: list[Chosen] = Field([], max_length=100)
    totp: Literal["optional", "admins", "all"] = "optional"
    managed_ous: list[str] = Field(max_length=100)
    upn_suffix: str = Field(max_length=253)
    idle_minutes: int = Field(ge=1, le=1440)
    max_hours: int = Field(ge=1, le=168)
    login_attempts: int = Field(ge=1, le=100)
    api_rate: int = Field(ge=1, le=100000)


class Create(BaseModel):
    model_config = ConfigDict(extra="forbid")
    code: str = Field(max_length=100)
    master_password: str = Field(max_length=1024)
    values: Values
    keytab: str | None = Field(None, max_length=200_000)
    service_password: str | None = Field(None, max_length=256)
    force: bool = False


class Open(BaseModel):
    model_config = ConfigDict(extra="forbid")
    master_password: str = Field(max_length=1024)


class Save(BaseModel):
    model_config = ConfigDict(extra="forbid")
    values: Values
    keytab: str | None = Field(None, max_length=200_000)
    service_password: str | None = Field(None, max_length=256)
    new_master_password: str | None = Field(None, max_length=1024)
    force: bool = False


def attempt(request: Request) -> str:
    source = f"setup:{core.client_ip(request)}"
    if not core.limiter.reserve("source", source, 5):
        raise PanelError("Urinishlar ko'p. 15 daqiqadan keyin qayta urining.", 429, "too_many_attempts")
    return source


def strong(password: str) -> str:
    if len(password) < 12:
        raise PanelError("Master-parol kamida 12 belgi bo'lishi kerak.")
    return password


def read_keytab(text: str) -> bytes:
    try:
        data = base64.b64decode(text, validate=True)
    except binascii.Error:
        data = b""
    if data[:2] != b"\x05\x02" or len(data) < 20:
        raise PanelError("Bu keytab fayli emas.")
    return data


def store(password: str, values: dict, keytab: bytes, service_password: str, force: bool, data_key: str) -> None:
    """Tanlangan usulga tegishli sirgina saqlanadi, ikkinchisi o'chiriladi."""
    config.build(values, "")
    if values["auth"] == "password":
        keytab = b""
        if not service_password:
            raise PanelError("AD akkaunt parolini kiriting.")
    else:
        service_password = ""
        if not keytab:
            raise PanelError("Keytab faylini tanlang.")
    if not force and (error := check.run(values, keytab, service_password)):
        raise PanelError(f"AD bilan tekshiruv o'tmadi. {error}", 400, "directory_error")
    content = {"values": values, "keytab": base64.b64encode(keytab).decode(), "password": service_password,
               "data_key": data_key}
    core.vault.save(password, content)
    core.activate_content(content)


@router.get("/state")
def state():
    return {"state": core.state(), "defaults": config.DEFAULTS}


@router.post("/create")
def create(body: Create, request: Request):
    ip = core.client_ip(request)
    with _lock:
        if core.state() != "setup":
            raise PanelError("Panel allaqachon sozlangan.", 409, "conflict")
        check_code(request, body.code)
        store(strong(body.master_password), body.values.model_dump(), read_keytab(body.keytab) if body.keytab else b"",
              body.service_password or "", body.force, core.new_data_key())
        core.totp.clear()  # eski TOTP sirlari oldingi kalit bilan shifrlangan, ularni ochib bo'lmaydi
    core.audit.write("sozlash", "birinchi sozlash", "", "ok", ip)
    return {"state": core.state()}


def check_code(request: Request, code: str) -> None:
    source = attempt(request)
    if not secrets.compare_digest(code.strip().encode(), core.setup_code.encode()):
        core.audit.write("sozlash", "birinchi sozlash", "", "rad etildi", core.client_ip(request), "kod noto'g'ri")
        raise PanelError("Sozlash kodi noto'g'ri. U server logida yozilgan.", 403)
    core.limiter.forget("source", source)


def check_token(request: Request) -> None:
    given = request.headers.get("x-setup-token", "").encode()
    if not _edit["token"] or time.monotonic() > _edit["until"]:
        _edit.update(token="", password="", content={})
    if not _edit["token"] or not secrets.compare_digest(given, _edit["token"].encode()):
        raise PanelError("Tahrirlash vaqti tugagan. Master-parolni qayta kiriting.", 401, "unauthorized")
    _edit["until"] = time.monotonic() + EDIT_SECONDS


@router.post("/browse")
def browse(body: Browse, request: Request):
    """Tanlash oynasi uchun AD daraxti. Hali saqlanmagan ulanish maydonlari bilan ishlaydi, faqat o'qiydi."""
    with _lock:
        if core.state() == "setup":
            check_code(request, body.code)
            stored = {}
        else:
            check_token(request)
            stored = _edit["content"]
    values = body.values.model_dump()
    keytab, password = b"", ""
    if values["auth"] == "keytab":
        keytab = read_keytab(body.keytab) if body.keytab else base64.b64decode(stored.get("keytab", ""))
        if not keytab:
            raise PanelError("Avval keytab faylini tanlang.")
    else:
        password = body.service_password or stored.get("password", "")
        if not password:
            raise PanelError("Avval AD akkaunt parolini kiriting.")
    return check.look(values, keytab, password, body.dn, body.text)


@router.post("/open")
def open_settings(body: Open, request: Request):
    """Qulflangan panelni ochadi va sozlamalarni tahrirlash uchun qaytaradi. Keytab hech qachon qaytarilmaydi."""
    ip, source = core.client_ip(request), attempt(request)
    with _lock:
        before = core.state()
        if before == "setup":
            raise PanelError("Panel hali sozlanmagan.", 409, "conflict")
        try:
            content = core.open_vault(body.master_password)
        except WrongPassword:
            core.audit.write("sozlash", "sozlamalarni ochish", "", "rad etildi", ip, "master-parol noto'g'ri")
            raise PanelError("Master-parol noto'g'ri.", 403) from None
        core.limiter.forget("source", source)
        if before == "locked":
            core.activate_content(content)
        _edit.update(token=secrets.token_urlsafe(32), until=time.monotonic() + EDIT_SECONDS, password=body.master_password,
                     content=content)
        token = _edit["token"]
    core.audit.write("sozlash", "qulfdan ochish" if before == "locked" else "sozlamalarni ochish", "", "ok", ip)
    return {"was_locked": before == "locked", "token": token, "values": content["values"]}


@router.post("/save")
def save(body: Save, request: Request):
    with _lock:
        check_token(request)
        old = core.open_vault(_edit["password"])
        password = strong(body.new_master_password) if body.new_master_password else _edit["password"]
        values = body.values.model_dump()
        keytab = read_keytab(body.keytab) if body.keytab else base64.b64decode(old["keytab"])
        service_password = body.service_password or old.get("password", "")
        store(password, values, keytab, service_password, body.force, old["data_key"])
        _edit.update(token="", password="", content={})
    changed = sorted(k for k in values if values[k] != old["values"].get(k))
    changed += ["keytab"] * bool(body.keytab) + ["AD paroli"] * bool(body.service_password) + ["master-parol"] * bool(body.new_master_password)
    core.audit.write("sozlash", "sozlamalarni saqlash", ", ".join(changed), "ok", core.client_ip(request))
    return {"state": core.state()}
