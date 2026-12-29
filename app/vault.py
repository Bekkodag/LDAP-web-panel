"""Sozlamalar va keytab uchun shifrlangan fayl.

Argon2id master-paroldan 256 bitli kalit yasaydi, shu kalit bilan AES-256-GCM hamma qiymatni shifrlaydi.
Argon2 ning o'zi bir tomonlama: u bilan xeshlangan qiymatni qayta o'qib bo'lmaydi, panelga esa DC nomi va
keytab'ning asl qiymati kerak. Master-parol ham, kalit ham diskka yozilmaydi.
"""
import base64
import json
import os
import secrets

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

KDF = {"name": "argon2id", "iterations": 3, "lanes": 4, "memory_kib": 65536}


class WrongPassword(Exception):
    pass


def _key(password: str, header: dict) -> bytes:
    kdf = header["kdf"]
    return Argon2id(salt=base64.b64decode(header["salt"]), length=32, iterations=kdf["iterations"],
                    lanes=kdf["lanes"], memory_cost=kdf["memory_kib"]).derive(password.encode())


def _aad(header: dict) -> bytes:
    return json.dumps(header, sort_keys=True).encode()


class Vault:
    def __init__(self, path: str):
        self.path = path

    def exists(self) -> bool:
        return os.path.exists(self.path)

    def save(self, password: str, content: dict) -> None:
        """Har safar yangi salt va nonce. Yozish uzilib qolsa, eski fayl butun qoladi."""
        header = {"version": 1, "kdf": KDF, "salt": base64.b64encode(secrets.token_bytes(16)).decode(),
                  "nonce": base64.b64encode(secrets.token_bytes(12)).decode()}
        data = AESGCM(_key(password, header)).encrypt(
            base64.b64decode(header["nonce"]), json.dumps(content).encode(), _aad(header))
        temporary = self.path + ".new"
        with open(os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
            json.dump(header | {"data": base64.b64encode(data).decode()}, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(temporary, self.path)

    def load(self, password: str) -> dict:
        with open(self.path) as f:
            header = json.load(f)
        data = base64.b64decode(header.pop("data"))
        try:
            return json.loads(AESGCM(_key(password, header)).decrypt(base64.b64decode(header["nonce"]), data, _aad(header)))
        except InvalidTag:
            raise WrongPassword from None
