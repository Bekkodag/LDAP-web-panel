"""API ilovalari: kalitlar, huquqlar (scope), OU va IP cheklovlari. SQLite faylda saqlanadi.

Kalitning o'zi saqlanmaydi, faqat SHA-256 xeshi. Kalit 256 bit tasodifiy bo'lgani uchun
sekin parol xeshi (bcrypt va h.k.) kerak emas.
"""
import hashlib
import hmac
import ipaddress
import json
import re
import secrets
import sqlite3
import threading
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from .errors import PanelError

SCOPES = {
    "users:read": "Userlar va OU larni ko'rish",
    "users:create": "User yaratish",
    "users:update": "User ma'lumotlarini o'zgartirish",
    "users:status": "Disable va enable qilish",
    "users:password": "Parolni almashtirish va blokdan chiqarish",
    "groups:read": "Guruhlar va a'zolarini ko'rish",
    "groups:write": "Guruhga qo'shish va chiqarish",
    "auth:verify": "User login-parolini tekshirish",
}
KEY_RE = re.compile(r"adp_([0-9a-f]{12})_([A-Za-z0-9_-]{43})")


@dataclass(frozen=True)
class App:
    id: str
    name: str
    scopes: tuple[str, ...]
    ous: tuple[str, ...]
    networks: tuple[str, ...]
    created_at: str
    created_by: str
    expires_at: str | None
    revoked_at: str | None
    last_used_at: str | None

    @property
    def active(self) -> bool:
        return not self.revoked_at and (not self.expires_at or self.expires_at > now())

    def allows_ip(self, ip: str) -> bool:
        if not self.networks:
            return True
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            return False
        address = getattr(address, "ipv4_mapped", None) or address
        return any(address in ipaddress.ip_network(n) for n in self.networks)


def now(plus: timedelta = timedelta()) -> str:
    return (datetime.now(timezone.utc) + plus).isoformat(timespec="seconds")


def _hash(secret: str) -> str:
    return hashlib.sha256(secret.encode()).hexdigest()


class Apps:
    COLUMNS = "id, name, scopes, ous, networks, created_at, created_by, expires_at, revoked_at, last_used_at"

    def __init__(self, path: str):
        self.path = path
        self._lock = threading.Lock()
        with self._lock, closing(self._open()) as db, db:
            db.execute("""CREATE TABLE IF NOT EXISTS apps (
                id TEXT PRIMARY KEY, name TEXT NOT NULL, key_hash TEXT NOT NULL,
                scopes TEXT NOT NULL, ous TEXT NOT NULL, networks TEXT NOT NULL,
                created_at TEXT NOT NULL, created_by TEXT NOT NULL,
                expires_at TEXT, revoked_at TEXT, last_used_at TEXT)""")

    def _open(self) -> sqlite3.Connection:
        return sqlite3.connect(self.path, timeout=10)

    @staticmethod
    def _app(row) -> App:
        return App(row[0], row[1], *(tuple(json.loads(v)) for v in row[2:5]), *row[5:])

    def list(self) -> list[App]:
        with closing(self._open()) as db:
            rows = db.execute(f"SELECT {self.COLUMNS} FROM apps ORDER BY revoked_at IS NOT NULL, name").fetchall()
        return [self._app(r) for r in rows]

    def get(self, app_id: str) -> App:
        with closing(self._open()) as db:
            row = db.execute(f"SELECT {self.COLUMNS} FROM apps WHERE id = ?", (app_id,)).fetchone()
        if not row:
            raise PanelError("Ilova topilmadi.", 404, "not_found")
        return self._app(row)

    def create(self, name: str, scopes, ous, networks, expires_days: int | None, by: str) -> tuple[App, str]:
        app_id, secret = secrets.token_hex(6), secrets.token_urlsafe(32)
        expires = now(timedelta(days=expires_days)) if expires_days else None
        with self._lock, closing(self._open()) as db, db:
            if db.execute("SELECT 1 FROM apps WHERE name = ? AND revoked_at IS NULL", (name,)).fetchone():
                raise PanelError("Bu nomli ilova bor.", 409, "conflict")
            db.execute("INSERT INTO apps VALUES (?,?,?,?,?,?,?,?,?,NULL,NULL)",
                       (app_id, name, _hash(secret), json.dumps(list(scopes)), json.dumps(list(ous)),
                        json.dumps(list(networks)), now(), by, expires))
        return self.get(app_id), f"adp_{app_id}_{secret}"

    def rotate(self, app_id: str) -> str:
        """Yangi kalit beradi, eskisi shu zahoti ishlamay qoladi."""
        secret = secrets.token_urlsafe(32)
        with self._lock, closing(self._open()) as db, db:
            changed = db.execute("UPDATE apps SET key_hash = ? WHERE id = ? AND revoked_at IS NULL",
                                 (_hash(secret), app_id)).rowcount
        if not changed:
            raise PanelError("Faol ilova topilmadi.", 404, "not_found")
        return f"adp_{app_id}_{secret}"

    def revoke(self, app_id: str) -> None:
        with self._lock, closing(self._open()) as db, db:
            changed = db.execute("UPDATE apps SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
                                 (now(), app_id)).rowcount
        if not changed:
            raise PanelError("Faol ilova topilmadi.", 404, "not_found")

    def authenticate(self, key: str) -> App | None:
        match = KEY_RE.fullmatch(key)
        if not match:
            return None
        app_id, secret = match.groups()
        with closing(self._open()) as db:
            row = db.execute(f"SELECT {self.COLUMNS}, key_hash FROM apps WHERE id = ?", (app_id,)).fetchone()
        if not row or not hmac.compare_digest(row[-1], _hash(secret)):
            return None
        app = self._app(row[:-1])
        if not app.active:
            return None
        if not app.last_used_at or app.last_used_at < now(-timedelta(minutes=1)):
            with self._lock, closing(self._open()) as db, db:
                db.execute("UPDATE apps SET last_used_at = ? WHERE id = ?", (now(), app_id))
        return app
