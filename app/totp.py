"""Ikkinchi bosqich: telefon ilovasidagi 6 xonali kod (TOTP, RFC 6238).

Sirlar AES-256-GCM bilan shifrlangan holda /data/totp.db da turadi. Kaliti shifrlangan sozlamalar ichida.
Telefon yo'qolsa: boshqa superadmin panelda tiklaydi yoki serverda: python -m app.totp reset LOGIN
"""
import base64
import hashlib
import hmac
import os
import secrets
import sqlite3
import struct
import sys
import threading
import time
from contextlib import closing
from datetime import datetime, timezone
from urllib.parse import quote

import segno
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

STEP = 30


def code_at(secret: bytes, step: int) -> str:
    digest = hmac.new(secret, struct.pack(">Q", step), hashlib.sha1).digest()
    at = digest[-1] & 15
    return f"{(int.from_bytes(digest[at:at + 4], 'big') & 0x7FFFFFFF) % 10**6:06d}"


def matching_step(secret: bytes, code: str, after: int = 0) -> int | None:
    """Kod qaysi 30 soniyaga tegishli. Telefon soati 30 soniyagacha farq qilishi mumkin."""
    now, code, match = int(time.time()) // STEP, code.replace(" ", ""), None
    for step in (now - 1, now, now + 1):
        if hmac.compare_digest(code_at(secret, step).encode(), code.encode()) and step > after:
            match = step
    return match


def enrollment(secret: bytes, username: str, domain: str) -> dict:
    text = base64.b32encode(secret).decode()
    label = quote(f"AD panel:{username}@{domain}")
    uri = f"otpauth://totp/{label}?secret={text}&issuer={quote('AD panel')}"
    return {"secret": text, "qr": ["".join("1" if cell else "0" for cell in row) for row in segno.make(uri, error="m", micro=False).matrix]}


class Totp:
    def __init__(self, path: str):
        self.path = path
        self.key = secrets.token_bytes(32)  # panel ochilganda sozlamalardagi doimiy kalit bilan almashadi
        self._lock = threading.Lock()
        with self._db() as db, db:
            db.execute("CREATE TABLE IF NOT EXISTS totp (guid TEXT PRIMARY KEY, username TEXT NOT NULL, "
                       "secret BLOB NOT NULL, created_at TEXT NOT NULL, last_step INTEGER NOT NULL)")
        os.chmod(path, 0o600)

    def _db(self):
        return closing(sqlite3.connect(self.path, timeout=10))

    def enabled(self) -> set[str]:
        with self._db() as db:
            return {guid for guid, in db.execute("SELECT guid FROM totp")}

    def enable(self, guid: str, username: str, secret: bytes, code: str) -> bool:
        step = matching_step(secret, code)
        if step is None:
            return False
        nonce = secrets.token_bytes(12)
        blob = nonce + AESGCM(self.key).encrypt(nonce, secret, guid.encode())
        with self._lock, self._db() as db, db:
            db.execute("INSERT INTO totp VALUES (?, ?, ?, ?, ?)",
                       (guid, username, blob, datetime.now(timezone.utc).isoformat(timespec="seconds"), step))
        return True

    def verify(self, guid: str, code: str) -> bool:
        """Har bir kod bir marta o'tadi. Sirni ochib bo'lmasa ham rad etiladi."""
        with self._lock, self._db() as db, db:
            row = db.execute("SELECT secret, last_step FROM totp WHERE guid = ?", (guid,)).fetchone()
            if row is None:
                return False
            try:
                secret = AESGCM(self.key).decrypt(row[0][:12], row[0][12:], guid.encode())
            except InvalidTag:
                return False
            step = matching_step(secret, code, row[1])
            if step is None:
                return False
            db.execute("UPDATE totp SET last_step = ? WHERE guid = ?", (step, guid))
            return True

    def remove(self, guid: str) -> None:
        with self._lock, self._db() as db, db:
            db.execute("DELETE FROM totp WHERE guid = ?", (guid,))

    def remove_login(self, username: str) -> int:
        with self._lock, self._db() as db, db:
            return db.execute("DELETE FROM totp WHERE lower(username) = lower(?)", (username,)).rowcount

    def clear(self) -> None:
        with self._lock, self._db() as db, db:
            db.execute("DELETE FROM totp")


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] != "reset":
        sys.exit("Ishlatish: python -m app.totp reset LOGIN")
    done = Totp(f"{os.environ.get('DATA_DIR', '/data')}/totp.db").remove_login(sys.argv[2])
    print("TOTP o'chirildi, endi faqat parol bilan kiriladi." if done else "Bu loginda TOTP yoqilmagan.")
