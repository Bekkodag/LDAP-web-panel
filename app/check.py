"""Yangi sozlamalarni saqlashdan oldin sinash. Alohida jarayonda ishlaydi: Kerberos muhiti panelnikiga aralashmasin.

stdin: {"values": {...}, "keytab": "base64"}, stdout: {"error": "..." yoki null}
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


def explain(exc: BaseException) -> str:
    texts, current = [], exc
    while current:
        texts.append(str(current))
        current = current.__cause__
    everything = " ".join(texts)
    for sign, hint in HINTS.items():
        if sign.lower() in everything.lower():
            return hint
    return texts[-1][:300] if isinstance(exc, PanelError) and len(texts) > 1 else everything[:300]


def probe(values: dict, keytab: bytes) -> None:
    with tempfile.TemporaryDirectory() as folder:
        path = os.path.join(folder, "keytab")
        Path(path).write_bytes(keytab)
        settings = config.build(values, path)
        kerberos.configure(settings, folder)
        with Directory(settings).connect() as ad:
            try:
                kerberos.check_keytab(settings)
            except gssapi.exceptions.GSSError as exc:
                log.error("Keytab tekshiruvi: %s", exc)
                raise PanelError("Panel manzili keytab'ga mos emas: u setup-ad.ps1 dagi -PanelHost bilan "
                                 "bir xil bo'lsin.") from None
            if not ad.admin_group():
                raise PanelError(f"AD da '{settings.admin_group}' guruhi topilmadi.")
            for ou in settings.managed_ous:
                try:
                    ad.read(ou, ["objectClass"])
                except (PanelError, ldap.LDAPError):
                    raise PanelError(f"AD da bu OU topilmadi: {ou}") from None


def run(values: dict, keytab: bytes) -> str | None:
    """Xato matnini yoki None qaytaradi."""
    request = json.dumps({"values": values, "keytab": base64.b64encode(keytab).decode()})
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
        probe(asked["values"], base64.b64decode(asked["keytab"]))
    except Exception as exc:  # noqa: BLE001 - har qanday xato sozlash sahifasida ko'rsatiladi
        error = explain(exc)
    print(json.dumps({"error": error}))
