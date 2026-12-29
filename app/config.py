"""Sozlamalar: hammasi muhit o'zgaruvchilaridan (.env) o'qiladi."""
import os
from dataclasses import dataclass

import ldap.dn


class ConfigError(Exception):
    pass


def _need(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise ConfigError(f"{name} ko'rsatilmagan (.env faylini tekshiring)")
    return value


def _int(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    try:
        value = int(raw) if raw else default
    except ValueError:
        raise ConfigError(f"{name} butun son bo'lishi kerak") from None
    if value < 1:
        raise ConfigError(f"{name} 1 dan kichik bo'lmasin")
    return value


@dataclass(frozen=True)
class Settings:
    realm: str
    dc_hosts: tuple[str, ...]
    base_dn: str
    service_principal: str
    keytab: str
    admin_group: str
    managed_ous: tuple[str, ...]
    upn_suffix: str
    audit_file: str
    idle_minutes: int
    max_hours: int
    login_attempts: int
    apps_file: str
    api_rate: int


def load() -> Settings:
    domain = _need("AD_DOMAIN").lower().strip(".")
    hosts = tuple(h.strip().lower() for h in _need("DC_HOSTS").split(",") if h.strip())
    for host in hosts:
        if "." not in host or host.replace(".", "").isdigit():
            raise ConfigError(f"DC_HOSTS: '{host}' to'liq nom (FQDN) bo'lishi kerak, IP emas")
    base_dn = ",".join(f"DC={part}" for part in domain.split("."))
    managed = tuple(o.strip() for o in os.environ.get("MANAGED_OUS", "").split(";") if o.strip())
    for ou in managed:
        if not ldap.dn.is_dn(ou) or not ou.lower().endswith(base_dn.lower()):
            raise ConfigError(f"MANAGED_OUS: '{ou}' {base_dn} ichidagi DN emas")
    realm = domain.upper()
    return Settings(
        realm=realm,
        dc_hosts=hosts,
        base_dn=base_dn,
        service_principal=f"HTTP/{_need('PANEL_HOST').lower()}@{realm}",
        keytab=os.environ.get("KEYTAB_FILE", "/run/adpanel/adpanel.keytab"),
        admin_group=os.environ.get("ADMIN_GROUP", "").strip() or "AD-Panel-Admins",
        managed_ous=managed,
        upn_suffix=(os.environ.get("UPN_SUFFIX", "").strip() or domain).lstrip("@"),
        audit_file=os.environ.get("AUDIT_FILE", "/data/audit.log"),
        idle_minutes=_int("SESSION_IDLE_MINUTES", 30),
        max_hours=_int("SESSION_MAX_HOURS", 8),
        login_attempts=_int("LOGIN_ATTEMPTS", 4),
        apps_file=os.environ.get("APPS_FILE", "/data/apps.db"),
        api_rate=_int("API_RATE_PER_MINUTE", 300),
    )
