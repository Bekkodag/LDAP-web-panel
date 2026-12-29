"""Yangi sozlamalarni saqlashdan oldin sinash. Alohida jarayonda ishlaydi: Kerberos muhiti panelnikiga aralashmasin.

stdin: {"values": {...}, "keytab": "base64", "password": "...", "browse": {...}}, stdout: {"error": "..." yoki null, "result": ...}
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
    # DNS vaqtincha javob bermasa, krb5 xatoni EAGAIN deb qaytaradi
    "Resource temporarily unavailable": "DC ga ulanib bo'lmadi: DC nomi, DNS va 88-portni tekshiring.",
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
            for role, name, picked in (("superadmin", settings.admin_group, "admins"), ("viewer", settings.viewer_group, "viewers")):
                found = ad.access(role)
                optional = role == "viewer" and name == config.DEFAULTS["viewer_group"]  # keyin yaratilsa ham bo'ladi
                if name and not optional and name.lower() not in [(e.get("sAMAccountName") or "").lower() for e in found]:
                    raise PanelError(f"AD da '{name}' guruhi topilmadi.")
                gone = [e["name"] for e in values.get(picked, []) if e["guid"] not in [f.guid for f in found]]
                if gone:
                    raise PanelError(f"AD da topilmadi: {', '.join(gone)}. Uni ro'yxatdan olib tashlang.")
            for ou in settings.managed_ous:
                try:
                    ad.read(ou, ["objectClass"])
                except (PanelError, ldap.LDAPError):
                    raise PanelError(f"AD da bu OU topilmadi: {ou}") from None
            denied = [ou for ou in settings.managed_ous if not ad.can_create_in(ou)]
            if denied:
                raise PanelError("AD da panelga bu OU larda huquq berilmagan: " + "; ".join(denied) +
                                 ". DC da setup-ad.ps1 ni -GrantOnly bilan ishga tushiring.")


def browse(values: dict, keytab: bytes, password: str, dn: str | None, text: str | None) -> dict:
    """Sozlash sahifasidagi tanlash oynasi uchun: butun daraxt, bitta OU ichidagilar yoki qidiruv."""
    connection = {k: values[k] for k in ("auth", "domain", "dc_hosts", "service_user")}
    with tempfile.TemporaryDirectory() as folder:
        path = os.path.join(folder, "keytab")
        Path(path).write_bytes(keytab)
        settings = config.build(connection | {"panel_host": f"panel.{values['domain'].strip()}"}, path, password)
        kerberos.configure(settings, folder)
        with Directory(settings).connect() as ad:
            if dn is None and text is None:
                return ad.tree()
            found = ad.find(text) if text is not None else ad.objects(dn)
            return found | {"items": [i for i in found["items"] if i["kind"] in ("user", "group")]}


def _call(request: dict, keytab: bytes) -> dict:
    request = json.dumps(request | {"keytab": base64.b64encode(keytab).decode()})
    try:
        done = subprocess.run([sys.executable, "-m", "app.check"], input=request, capture_output=True, text=True,
                              timeout=45, cwd=Path(__file__).parent.parent)
        return json.loads(done.stdout)
    except subprocess.TimeoutExpired:
        return {"error": "DC 45 soniyada javob bermadi: DC nomi, DNS va portlarni tekshiring."}
    except ValueError:
        return {"error": "Tekshiruv kutilmaganda to'xtadi: " + done.stderr.strip()[-300:]}


def run(values: dict, keytab: bytes, password: str = "") -> str | None:
    """Xato matnini yoki None qaytaradi."""
    return _call({"values": values, "password": password}, keytab)["error"]


def look(values: dict, keytab: bytes, password: str, dn: str | None, text: str | None) -> dict:
    answer = _call({"values": values, "password": password, "browse": {"dn": dn, "text": text}}, keytab)
    if answer["error"]:
        raise PanelError(f"AD ga ulanib bo'lmadi. {answer['error']}", 400, "directory_error")
    return answer["result"]


if __name__ == "__main__":
    asked = json.load(sys.stdin)
    answer = {"error": None}
    try:
        access = asked["values"], base64.b64decode(asked["keytab"]), asked["password"]
        if "browse" in asked:
            answer["result"] = browse(*access, **asked["browse"])
        else:
            probe(*access)
    except Exception as exc:  # noqa: BLE001 - har qanday xato sozlash sahifasida ko'rsatiladi
        answer = {"error": explain(exc, asked["values"].get("auth") == "password")}
    print(json.dumps(answer))
