"""Shifrlangan sozlamalar fayli. AD kerak emas."""
import json
import os
import stat

import pytest

from app import config
from app.errors import PanelError
from app.vault import Vault, WrongPassword

CONTENT = {"values": {"domain": "maxfiy.local"}, "keytab": "S0VZVEFC"}


def test_round_trip_and_no_plaintext(tmp_path):
    vault = Vault(str(tmp_path / "settings.enc"))
    assert not vault.exists()
    vault.save("juda-uzun-parol", CONTENT)
    first = open(vault.path).read()
    assert vault.load("juda-uzun-parol") == CONTENT
    assert "maxfiy" not in first and "S0VZ" not in first and "parol" not in first
    assert stat.S_IMODE(os.stat(vault.path).st_mode) == 0o600
    assert json.loads(first)["kdf"]["name"] == "argon2id"
    vault.save("juda-uzun-parol", CONTENT)
    assert json.loads(first)["salt"] != json.load(open(vault.path))["salt"]


def test_wrong_password_and_tampering(tmp_path):
    vault = Vault(str(tmp_path / "settings.enc"))
    vault.save("juda-uzun-parol", CONTENT)
    with pytest.raises(WrongPassword):
        vault.load("boshqa-parol")
    raw = json.load(open(vault.path))
    raw["version"] = 2
    json.dump(raw, open(vault.path, "w"))
    with pytest.raises(WrongPassword):
        vault.load("juda-uzun-parol")


GOOD = {"domain": "a.local", "dc_hosts": ["dc.a.local"], "panel_host": "p.a.local", "managed_ous": ["OU=X,DC=a,DC=local"]}


@pytest.mark.parametrize("change", [
    {"domain": "a.local\nkdc = evil"}, {"dc_hosts": ["10.0.0.1"]}, {"dc_hosts": ["dc.a.local\n}"]}, {"dc_hosts": []},
    {"panel_host": "panel"}, {"managed_ous": ["OU=X,DC=b,DC=local"]}, {"managed_ous": ["DC=a,DC=local"]},
    {"admin_group": " "}, {"upn_suffix": "a b"}])
def test_bad_settings(change):
    assert config.build(GOOD, "").base_dn == "DC=a,DC=local"
    with pytest.raises(PanelError):
        config.build(GOOD | change, "")
