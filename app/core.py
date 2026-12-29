"""Panel va API uchun umumiy holat: sozlamalar, AD, audit, cheklovlar."""
import base64
import logging
import os
import secrets
import shutil
import tempfile

import ldap
from fastapi import Request

from . import config, kerberos, tls
from .apps import Apps
from .audit import Audit
from .directory import Connection, Directory, Entry
from .errors import PanelError
from .sessions import LoginLimiter, RateLimiter, Sessions
from .totp import Totp
from .vault import Vault, WrongPassword

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("adpanel")

DATA_DIR = os.environ.get("DATA_DIR", "/data")
MASTER_FILE = os.environ.get("MASTER_PASSWORD_FILE", "/run/adpanel/master-password")

os.makedirs(DATA_DIR, exist_ok=True)
vault = Vault(f"{DATA_DIR}/settings.enc")
audit = Audit(f"{DATA_DIR}/audit.log")
apps = Apps(f"{DATA_DIR}/apps.db")
totp = Totp(f"{DATA_DIR}/totp.db")
sessions = Sessions(30 * 60, 8 * 3600)
limiter = LoginLimiter(4)
api_rate = RateLimiter(300)
setup_code = secrets.token_hex(8)

# Sozlamalar ochilguncha None. Boshqa modullar bularni har safar core.settings deb o'qiydi.
settings: config.Settings | None = None
directory: Directory | None = None
_runtime: str | None = None


def state() -> str:
    """setup: hali sozlanmagan, locked: master-parol kerak, ready: ishlayapti."""
    return "ready" if settings else "locked" if vault.exists() else "setup"


def open_vault(password: str) -> dict:
    """Shifrlangan sozlamalar. TOTP kaliti yo'q eski faylga (v1.3 va oldingi) kalit qo'shiladi."""
    content = vault.load(password)
    if "data_key" not in content:
        content["data_key"] = new_data_key()
        vault.save(password, content)
    return content


def new_data_key() -> str:
    return base64.b64encode(secrets.token_bytes(32)).decode()


def activate_content(content: dict) -> None:
    activate(content["values"], base64.b64decode(content["keytab"]), content.get("password", ""))
    totp.key = base64.b64decode(content["data_key"])


def activate(values: dict, keytab: bytes, password: str = "") -> None:
    """Sozlamalarni ishga tushiradi. Keytab faqat xotiradagi /tmp ga (konteynerda tmpfs) yoziladi."""
    global settings, directory, _runtime
    folder = tempfile.mkdtemp(prefix="adpanel-")
    path = f"{folder}/keytab"
    with open(os.open(path, os.O_WRONLY | os.O_CREAT, 0o600), "wb") as f:
        f.write(keytab)
    new = config.build(values, path, password)
    kerberos.configure(new, folder)
    old, _runtime = _runtime, folder
    settings, directory = new, Directory(new)
    sessions.configure(new.idle_minutes * 60, new.max_hours * 3600)
    limiter.per_user, api_rate.per_minute = new.login_attempts, new.api_rate
    if new.panel_host:
        tls.use(DATA_DIR, new.panel_host)
    if old:
        shutil.rmtree(old, ignore_errors=True)


def start() -> None:
    """Ishga tushganda: qulfni fayldagi parol bilan ochadi yoki nima qilish kerakligini logga yozadi."""
    if state() == "setup":
        log.warning("Panel sozlanmagan. Brauzerda /setup ni oching. Sozlash kodi: %s", setup_code)
    elif os.path.isfile(MASTER_FILE):
        try:
            with open(MASTER_FILE, encoding="utf-8") as f:
                content = open_vault(f.read().rstrip("\r\n"))
            activate_content(content)
            log.info("Sozlamalar master-password fayli bilan ochildi")
        except (WrongPassword, OSError, PanelError) as exc:
            log.error("master-password fayli bilan ochilmadi (%s). Brauzerda /setup ni oching.", type(exc).__name__)
    else:
        log.warning("Panel qulflangan. Brauzerda /setup ni ochib, master-parolni kiriting.")


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "?"


def ldap_problem(exc: ldap.LDAPError) -> PanelError:
    if isinstance(exc, ldap.INSUFFICIENT_ACCESS):
        return PanelError("AD ruxsat bermadi: servis akkauntga bu OU da huquq berilmagan.", 403, "directory_denied")
    if isinstance(exc, (ldap.SERVER_DOWN, ldap.TIMEOUT, ldap.CONNECT_ERROR)):
        return PanelError("DC bilan aloqa uzildi.", 503, "directory_unavailable")
    return PanelError("AD so'rovni rad etdi. Server logini ko'ring.", 502, "directory_error")


def verify_login(ad: Connection, typed: str, password: str, source: str, source_limit: int, allowed=None) -> Entry | None:
    """Login-parol to'g'ri bo'lsa userni, aks holda None qaytaradi.

    Urinishlar AD dagi login bo'yicha sanaladi: "bek", "DOMAIN\\bek" va "bek@domain" bitta hisob.
    allowed: ilova ko'ra oladigan userni tekshiruvchi funksiya.
    """
    blocked = PanelError("Urinishlar ko'p. 15 daqiqadan keyin qayta urining.", 429, "too_many_attempts")
    if not limiter.reserve("source", source, source_limit):
        raise blocked
    entry = ad.find_login(typed.strip().split("\\", 1)[-1])
    sam = entry.get("sAMAccountName") if entry else None
    if not sam or (allowed and not allowed(entry)):
        return None
    if not limiter.reserve("user", sam):
        raise blocked
    if not kerberos.check_password(settings, sam, password):
        return None
    limiter.success(sam, source)
    return entry


def audited(actor: str, action: str, target: str, ip: str, work):
    """Amalni bajaradi va jurnalga yozadi. Avval niyat yoziladi: log yozilmasa, AD ga tegilmaydi."""
    audit.write(actor, action, target, "boshlandi", ip)
    try:
        with directory.connect() as ad:
            result = work(ad)
    except PanelError as exc:
        audit.write(actor, action, target, "xato", ip, exc.message)
        raise
    except ldap.LDAPError as exc:
        audit.write(actor, action, target, "xato", ip, ldap_problem(exc).message)
        raise
    except Exception:
        audit.write(actor, action, target, "xato", ip, "ichki xato, server logini ko'ring")
        raise
    audit.write(actor, action, target, "ok", ip)
    return result
