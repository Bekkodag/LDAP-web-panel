"""Kerberos: krb5 sozlamasi va userning parolini tekshirish.

Parol LDAP simple bind bilan emas, KDC orqali tekshiriladi va tarmoqqa chiqmaydi.
Ticket panelning o'z keytab'i bilan ochiladi. Shu sabab soxta KDC "parol to'g'ri"
deb aldab o'ta olmaydi: u panel kalitini bilmaydi.
"""
import logging
import os
import secrets
import threading
import time

import gssapi
import gssapi.raw

from .config import Settings
from .errors import PanelError

log = logging.getLogger("adpanel")
KRB5 = gssapi.MechType.kerberos
_BASE = -1765328384  # krb5 xato kodlari shu sondan boshlanadi
_BAD_LOGIN = {6, 24, 31}  # user yo'q, parol noto'g'ri, shifr ochilmadi
_REVOKED = 18
_EXPIRED = 23
_SKEW = 37
_lock = threading.Lock()
_ticket = {"folder": "", "until": 0.0, "rejected": False}


def write_config(settings: Settings, path: str) -> None:
    kdcs = "\n".join(f"        kdc = {host}" for host in settings.dc_hosts)
    aes = "aes256-cts-hmac-sha1-96 aes128-cts-hmac-sha1-96"
    with open(path, "w") as f:
        f.write(f"""[libdefaults]
    default_realm = {settings.realm}
    dns_lookup_kdc = false
    dns_lookup_realm = false
    dns_canonicalize_hostname = false
    rdns = false
    permitted_enctypes = {aes}
[realms]
    {settings.realm} = {{
{kdcs}
    }}
[domain_realm]
    .{settings.realm.lower()} = {settings.realm}
    {settings.realm.lower()} = {settings.realm}
""")


def configure(settings: Settings, folder: str) -> None:
    """Servis akkaunt ticketi keytab'dan avtomatik olinadi va yangilanadi."""
    if not settings.read_only and not os.access(settings.keytab, os.R_OK):
        raise PanelError(f"Keytab o'qilmadi: {settings.keytab}", 503, "directory_unavailable")
    path = f"{folder}/krb5.conf"
    write_config(settings, path)
    os.environ["KRB5_CONFIG"] = path
    os.environ["KRB5RCACHENAME"] = "none:"
    _ticket.update(folder=folder, until=0.0, rejected=False)
    if settings.read_only:
        os.environ.pop("KRB5_CLIENT_KTNAME", None)
        return
    os.environ["KRB5_CLIENT_KTNAME"] = f"FILE:{settings.keytab}"
    os.environ["KRB5CCNAME"] = f"MEMORY:{folder}"  # eski sozlamaning ticketi qayta ishlatilmasin


def _acquire(settings: Settings, sam: str, password: str) -> gssapi.Credentials:
    return gssapi.Credentials(gssapi.raw.acquire_cred_with_password(
        _principal(f"{_escape(sam)}@{settings.realm}"), password.encode(), usage="initiate", mechs=[KRB5]).creds)


def _rejected() -> PanelError:
    return PanelError("AD panel akkauntining parolini qabul qilmadi. Sozlamalar sahifasida yangi parolni kiriting.", 503,
                      "directory_unavailable")


def refresh(settings: Settings) -> None:
    """Sinov rejimida servis ticketini parol bilan oladi va muddati tugashidan oldin yangilaydi."""
    if not settings.read_only:
        return
    with _lock:
        if time.monotonic() < _ticket["until"]:
            return
        if _ticket["rejected"]:
            raise _rejected()
        try:
            creds = _acquire(settings, settings.service_user, settings.service_password)
            cache = f"MEMORY:{_ticket['folder']}-{secrets.token_hex(4)}"
            gssapi.raw.store_cred_into({b"ccache": cache.encode()}, creds, usage="initiate", mech=KRB5, overwrite=True)
            lifetime = creds.lifetime or 0
        except gssapi.exceptions.GSSError as exc:
            log.error("Servis akkaunt ticket ololmadi: %s", exc)
            _ticket["until"] = 0.0
            if _krb_code(exc) in _BAD_LOGIN | {_EXPIRED}:
                _ticket["rejected"] = True  # eski parol bilan qayta urinish akkauntni AD da bloklab qo'yadi
                raise _rejected() from exc
            raise PanelError("AD ga ulanib bo'lmadi. Server logini ko'ring.", 503, "directory_unavailable") from exc
        os.environ["KRB5CCNAME"] = cache
        _ticket["until"] = time.monotonic() + lifetime / 2


def _escape(name: str) -> str:
    return name.replace("\\", "\\\\").replace("/", "\\/").replace("@", "\\@")


def _principal(text: str) -> gssapi.Name:
    return gssapi.Name(text, gssapi.NameType.kerberos_principal)


def check_password(settings: Settings, sam: str, password: str) -> bool:
    """Parol to'g'ri bo'lsa True, noto'g'ri bo'lsa False. Boshqa holatda PanelError."""
    if not password or "\0" in password:
        return False
    if settings.read_only:
        # Keytab yo'q, soxta KDC ni ticket orqali sezib bo'lmaydi. Shuning uchun faqat paroli panelga ma'lum akkaunt kiradi.
        if sam.lower() != settings.service_user.lower():
            raise PanelError("Sinov rejimida panelga faqat sozlamadagi AD akkaunt kira oladi.", 403)
        if not secrets.compare_digest(password.encode(), settings.service_password.encode()):
            return False
    principal = f"{_escape(sam)}@{settings.realm}"
    try:
        creds = _acquire(settings, sam, password)
        if settings.read_only:
            return True
        client = gssapi.SecurityContext(
            name=_principal(settings.service_principal), creds=creds, usage="initiate", mech=KRB5)
        token = client.step()
    except gssapi.exceptions.GSSError as exc:
        code = _krb_code(exc)
        if code in _BAD_LOGIN:
            return False
        if code == _REVOKED:
            raise PanelError("Akkaunt o'chirilgan yoki bloklangan.", 403, "account_disabled_or_locked") from exc
        if code == _EXPIRED:
            raise PanelError("Parol muddati tugagan. Avval Windows'da parolni yangilang.", 403, "password_expired") from exc
        log.error("Kerberos xatosi: %s", exc)
        if code == _SKEW:
            raise PanelError("Panel serverining vaqti DC bilan mos emas (NTP ni tekshiring).", 503,
                             "directory_unavailable") from exc
        raise PanelError("Kerberos orqali tekshirib bo'lmadi. Server logini ko'ring.", 503, "directory_unavailable") from exc
    try:
        server = gssapi.SecurityContext(
            creds=gssapi.Credentials(usage="accept", store={"keytab": f"FILE:{settings.keytab}"}),
            usage="accept")
        server.step(token)
        confirmed = str(server.initiator_name)
    except gssapi.exceptions.GSSError as exc:
        log.error("Ticket panel keytab'i bilan ochilmadi: %s", exc)
        raise PanelError("Panel keytab'i AD dagi kalitga mos emas. Keytab'ni qayta yarating.", 503,
                         "directory_unavailable") from exc
    return confirmed.lower() == principal.lower()


def keytab_hosts(path: str) -> list[str]:
    """Keytab ichidagi HTTP/<nom> lar. Format: MIT keytab 0x0502, uzunligi bilan yozilgan qatorlar."""
    with open(path, "rb") as f:
        data = f.read()
    found, pos = set(), 2
    try:
        while pos + 4 <= len(data):
            size = int.from_bytes(data[pos:pos + 4], "big", signed=True)
            pos += 4
            if size > 0:
                count, at, parts = int.from_bytes(data[pos:pos + 2], "big"), pos + 2, []
                for _ in range(count + 1):  # avval realm, keyin nom qismlari
                    length = int.from_bytes(data[at:at + 2], "big")
                    parts.append(data[at + 2:at + 2 + length].decode())
                    at += 2 + length
                if count == 2 and parts[1].upper() == "HTTP":
                    found.add(parts[2].lower())
            pos += abs(size)
    except UnicodeDecodeError:
        return []
    return sorted(found)


def check_keytab(settings: Settings) -> None:
    """Panel o'ziga ticket olib, uni keytab bilan ocha olishini tekshiradi (SPN va kalit mosligi)."""
    client = gssapi.SecurityContext(name=_principal(settings.service_principal), usage="initiate", mech=KRB5)
    server = gssapi.SecurityContext(
        creds=gssapi.Credentials(usage="accept", store={"keytab": f"FILE:{settings.keytab}"}), usage="accept")
    server.step(client.step())


def _krb_code(exc: gssapi.exceptions.GSSError) -> int:
    minor = exc.min_code
    if minor >= 2**31:
        minor -= 2**32
    return minor - _BASE
