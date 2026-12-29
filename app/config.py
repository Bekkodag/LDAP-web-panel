"""Sozlamalar modeli. Qiymatlar panelning /setup sahifasida kiritiladi va shifrlangan holda saqlanadi (vault.py)."""
import ipaddress
import re
from dataclasses import dataclass, field

import ldap.dn

from .errors import PanelError

HOST_RE = re.compile(r"(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")

# /setup sahifasidagi maydonlar va ularning boshlang'ich qiymatlari
DEFAULTS = {
    "auth": "keytab", "service_user": "", "domain": "", "dc_hosts": [], "panel_host": "", "admin_group": "AD-Panel-Admins", "viewer_group": "AD-Panel-Viewers",
    "admins": [], "viewers": [],
    "totp": "optional", "managed_ous": [],
    "upn_suffix": "", "idle_minutes": 30, "max_hours": 8, "login_attempts": 4, "api_rate": 300,
}


@dataclass(frozen=True)
class Settings:
    realm: str
    dc_hosts: tuple[str, ...]
    base_dn: str
    panel_host: str
    service_principal: str
    keytab: str
    # Kim kiradi: nomi bilan bitta guruh va daraxtdan tanlangan OU, guruh, userlar (objectGUID, ko'chirilsa ham topiladi)
    admin_group: str
    viewer_group: str
    admins: tuple[str, ...]
    viewers: tuple[str, ...]
    totp: str  # optional, admins, all: kimga majburiy
    managed_ous: tuple[str, ...]
    upn_suffix: str
    idle_minutes: int
    max_hours: int
    login_attempts: int
    api_rate: int
    # Sinov rejimi: keytab o'rniga oddiy AD akkaunt. Panel faqat ko'rsatadi, hech narsani o'zgartirmaydi.
    read_only: bool = False
    service_user: str = ""
    service_password: str = field(default="", repr=False)


def _host(label: str, value: str) -> str:
    """Faqat DNS nomi: bu qiymatlar krb5.conf ga yoziladi, qator ko'chirish o'tib ketmasin."""
    value = value.strip().strip(".").lower()
    try:
        ipaddress.ip_address(value)
        is_ip = True
    except ValueError:
        is_ip = False
    if is_ip or not HOST_RE.fullmatch(value):
        raise PanelError(f"{label}: '{value}' to'liq DNS nomi bo'lishi kerak, IP emas.")
    return value


def build(values: dict, keytab: str, password: str = "") -> Settings:
    values = DEFAULTS | values
    domain = _host("AD domeni", values["domain"])
    hosts = tuple(_host("DC nomlari", h) for h in values["dc_hosts"] if h.strip())
    if not hosts:
        raise PanelError("Kamida bitta DC nomini kiriting.")
    base_dn = ",".join(f"DC={part}" for part in domain.split("."))
    managed = tuple(o.strip() for o in values["managed_ous"] if o.strip())
    for ou in managed:
        if not ldap.dn.is_dn(ou) or not ou.lower().endswith("," + base_dn.lower()):
            raise PanelError(f"OU lar: '{ou}' {base_dn} ichidagi OU emas.")
    read_only = values["auth"] == "password"
    user = values["service_user"].strip().split("\\", 1)[-1].split("@", 1)[0]
    if read_only and not user:
        raise PanelError("AD login kiriting.")
    panel_host = values["panel_host"].strip()
    if panel_host or not read_only:
        panel_host = _host("Panel manzili", panel_host)
    group = values["admin_group"].strip()
    admins = tuple(e["guid"] for e in values["admins"])
    if not group and not admins and not read_only:
        raise PanelError("Kamida bitta superadmin tanlang.")
    suffix = values["upn_suffix"].strip().lstrip("@")
    return Settings(
        realm=domain.upper(), dc_hosts=hosts, base_dn=base_dn,
        panel_host=panel_host, service_principal=f"HTTP/{panel_host}@{domain.upper()}",
        keytab=keytab, admin_group=group, viewer_group=values["viewer_group"].strip(),
        admins=admins, viewers=tuple(e["guid"] for e in values["viewers"]),
        totp=values["totp"], managed_ous=() if read_only else managed,
        read_only=read_only, service_user=user, service_password=password if read_only else "",
        upn_suffix=_host("UPN qo'shimchasi", suffix) if suffix else domain,
        **{k: values[k] for k in ("idle_minutes", "max_hours", "login_attempts", "api_rate")})
