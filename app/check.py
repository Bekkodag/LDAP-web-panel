"""Yangi sozlamalarni saqlashdan oldin sinash. Alohida jarayonda ishlaydi: Kerberos muhiti panelnikiga aralashmasin.

stdin: {"values": {...}, "keytab": "base64", "password": "..."}, stdout: {"error": "..." yoki null}
"""
import base64
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import gssapi
import ldap

from . import config, kerberos
from .directory import Directory, log
from .errors import PanelError

HINTS = {
    "Cannot contact any KDC": "DC ga ulanib bo'lmadi: DC nomi, DNS va 88-portni tekshiring.",
    "Cannot find KDC": "DC ga ulanib bo'lmadi: DC nomi, DNS va 88-portni tekshiring.",
    "Can't contact LDAP server": "DC ning 389-portiga ulanib bo'lmadi: DC nomi, DNS va portni tekshiring.",
    "Clock skew": "Panel serverining vaqti DC bilan mos emas: NTP ni sozlang.",
    "Server not found in Kerberos database": "DC nomi noto'g'ri: uning AD dagi to'liq nomini kiriting.",
    "not found in Kerberos database": "Keytab'dagi akkaunt AD da topilmadi: setup-ad.ps1 yaratgan oxirgi faylni yuklang.",
    "Cannot find key": "Keytab bu domen uchun yaratilmagan yoki eskirgan.",
    "Preauthentication failed": "Keytab eskirgan: setup-ad.ps1 yaratgan oxirgi faylni yuklang.",
}


PASSWORD_HINTS = {
    "not found in Kerberos database": "Bunday AD login topilmadi.",
    "Preauthentication failed": "AD login yoki parol noto'g'ri.",
    "Password incorrect": "AD login yoki parol noto'g'ri.",
    "credentials have been revoked": "AD akkaunt o'chirilgan yoki bloklangan.",
    "Password has expired": "AD akkaunt parolining muddati tugagan.",
    "no support for encryption type": "Akkauntda AES kaliti yo'q: AD da parolini bir marta almashtiring.",
}


def explain(exc: BaseException, with_password: bool = False) -> str:
    texts, current = [], exc
    while current:
        texts.append(str(current))
        current = current.__cause__
    everything = " ".join(texts)
    server = "Server not found in Kerberos database"  # DC nomi haqida: loginnikidan oldin tekshiriladi
    hints = {server: HINTS[server]} | HINTS | PASSWORD_HINTS if with_password else HINTS
    for sign, hint in hints.items():
        if sign.lower() in everything.lower():
            return hint
    return texts[-1][:300] if isinstance(exc, PanelError) and len(texts) > 1 else everything[:300]


def probe(values: dict, keytab: bytes, password: str = "") -> None:
    with tempfile.TemporaryDirectory() as folder:
        path = os.path.join(folder, "keytab")
        Path(path).write_bytes(keytab)
        settings = config.build(values, path, password)
        kerberos.configure(settings, folder)
        with Directory(settings).connect() as ad:
            if settings.read_only:
                ad.read(settings.base_dn, ["objectClass"])
                return
            try:
                kerberos.check_keytab(settings)
            except gssapi.exceptions.GSSError as exc:
                log.error("Keytab tekshiruvi: %s", exc)
                known = kerberos.keytab_hosts(path)
                if known and settings.panel_host not in known:
                    raise PanelError(f"Panel manzili keytab'ga mos emas: keytab '{', '.join(known)}' uchun yaratilgan, "
                                     "shu nomni yozing.") from None
                raise PanelError(f"Panel manzili to'g'ri, lekin AD bergan ticket keytab bilan ochilmadi: {exc}") from None
            if not ad.admin_group():
                raise PanelError(f"AD da '{settings.admin_group}' guruhi topilmadi.")
            custom = settings.viewer_group and settings.viewer_group != config.DEFAULTS["viewer_group"]
            if custom and not ad.viewer_group():  # odatdagi guruh keyin yaratilsa ham bo'ladi
                raise PanelError(f"AD da '{settings.viewer_group}' guruhi topilmadi.")
            for ou in settings.managed_ous:
                try:
                    ad.read(ou, ["objectClass"])
                except (PanelError, ldap.LDAPError):
                    raise PanelError(f"AD da bu OU topilmadi: {ou}") from None


def run(values: dict, keytab: bytes, password: str = "") -> str | None:
    """Xato matnini yoki None qaytaradi."""
    request = json.dumps({"values": values, "keytab": base64.b64encode(keytab).decode(), "password": password})
    try:
        done = subprocess.run([sys.executable, "-m", "app.check"], input=request, capture_output=True, text=True,
                              timeout=45, cwd=Path(__file__).parent.parent)
        return json.loads(done.stdout)["error"]
    except subprocess.TimeoutExpired:
        return "DC 45 soniyada javob bermadi: DC nomi, DNS va portlarni tekshiring."
    except (ValueError, KeyError):
        return "Tekshiruv kutilmaganda to'xtadi: " + done.stderr.strip()[-300:]


if __name__ == "__main__":
    asked = json.load(sys.stdin)
    error = None
    try:
        probe(asked["values"], base64.b64decode(asked["keytab"]), asked["password"])
    except Exception as exc:  # noqa: BLE001 - har qanday xato sozlash sahifasida ko'rsatiladi
        error = explain(exc, asked["values"].get("auth") == "password")
    print(json.dumps({"error": error}))
