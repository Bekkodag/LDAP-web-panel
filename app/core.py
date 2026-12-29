"""Panel va API uchun umumiy holat: sozlamalar, AD, audit, cheklovlar."""
import logging

import ldap
from fastapi import Request

from . import config, kerberos
from .apps import Apps
from .audit import Audit
from .directory import Connection, Directory, Entry
from .errors import PanelError
from .sessions import LoginLimiter, RateLimiter, Sessions

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("adpanel")

settings = config.load()
kerberos.configure(settings)
directory = Directory(settings)
audit = Audit(settings.audit_file)
apps = Apps(settings.apps_file)
sessions = Sessions(settings.idle_minutes * 60, settings.max_hours * 3600)
limiter = LoginLimiter(settings.login_attempts)
api_rate = RateLimiter(settings.api_rate)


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
